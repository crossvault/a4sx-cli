package status

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTakeInDirKeepsLastGoodMeshPeersAndReportsIncompleteOnError(t *testing.T) {
	resetLastGoodMeshPeers()
	t.Cleanup(resetLastGoodMeshPeers)

	const mid = "msh_0123456789abcdef0123456789abcdef"

	oldJSON := snapshotJSONFn
	oldH := snapshotHarnessesFn
	oldW := snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn = oldJSON
		snapshotHarnessesFn = oldH
		snapshotWatchdogFn = oldW
	})
	snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus { return WatchdogStatus{} }

	var peersErr, membersErr error
	snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "list" {
			return map[string]any{"meshes": []any{map[string]any{"mesh_id": mid, "name": "testmesh"}}}, nil
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "peers" {
			if peersErr != nil {
				return nil, peersErr
			}
			return map[string]any{
				"v": 1, "mesh_id": mid,
				"peers": []any{
					map[string]any{"instance_id": "ins_own", "name": "mine", "own": true, "presence": "online"},
					map[string]any{"instance_id": "ins_other", "name": "bob-1", "own": false, "presence": "online"},
				},
			}, nil
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "members" {
			if membersErr != nil {
				return nil, membersErr
			}
			return map[string]any{
				"members": []any{
					map[string]any{
						"member_id":    "mbr_other",
						"display_name": "Colleague",
						"instances":    []any{map[string]any{"instance_id": "ins_other"}},
					},
				},
			}, nil
		}
		return map[string]any{}, nil
	}

	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	a := Amdx{Bin: "/fake/a4sx"}

	// 1. Healthy fetch populates MeshPeers with both peers + owner
	s1 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	if len(s1.MeshPeersIncomplete) != 0 {
		t.Fatalf("expected complete peers on healthy fetch, got %v", s1.MeshPeersIncomplete)
	}
	arr1, ok := s1.MeshPeers[mid].([]any)
	if !ok || len(arr1) != 2 {
		t.Fatalf("expected 2 peers, got %#v", s1.MeshPeers[mid])
	}
	if arr1[1].(map[string]any)["owner"] != "Colleague" {
		t.Fatalf("expected owner Colleague, got %#v", arr1[1])
	}

	// 2. Next fetch fails on `mesh peers` -> keeps last good 2-peer list, marks incomplete, logs error
	peersErr = errors.New("mesh peers failed: exit 2")
	s2 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	arr2, ok := s2.MeshPeers[mid].([]any)
	if !ok || len(arr2) != 2 {
		t.Fatalf("expected cached 2 peers to be kept on error, got %#v", s2.MeshPeers[mid])
	}
	if s2.Errors["mesh_peers:"+mid] == "" {
		t.Fatalf("expected mesh_peers error in s.Errors, got %v", s2.Errors)
	}
	if s2.MeshPeersIncomplete[mid] == "" {
		t.Fatalf("expected MeshPeersIncomplete[%s] to be set", mid)
	}

	// 3. `mesh peers` recovers, `mesh members` fails -> still marks incomplete + logs error + keeps owner
	peersErr = nil
	membersErr = errors.New("mesh members failed: timeout")
	s3 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	if s3.Errors["mesh_members:"+mid] == "" {
		t.Fatalf("expected mesh_members error in s.Errors, got %v", s3.Errors)
	}
	if s3.MeshPeersIncomplete[mid] != "" {
		t.Fatalf("expected MeshPeersIncomplete[%s] to be empty when only members failed, got %q", mid, s3.MeshPeersIncomplete[mid])
	}
	if s3.MeshMembersIncomplete[mid] == "" {
		t.Fatalf("expected MeshMembersIncomplete[%s] to be set on members failure", mid)
	}
	arr3, ok := s3.MeshPeers[mid].([]any)
	if !ok || len(arr3) != 2 || arr3[1].(map[string]any)["owner"] != "Colleague" {
		t.Fatalf("expected cached owner to survive members failure, got %#v", s3.MeshPeers[mid])
	}
}

func TestTakeInDirMarksSkippedMeshesBeyondLimitIncomplete(t *testing.T) {
	resetLastGoodMeshPeers()
	t.Cleanup(resetLastGoodMeshPeers)

	oldJSON := snapshotJSONFn
	oldH := snapshotHarnessesFn
	oldW := snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn = oldJSON
		snapshotHarnessesFn = oldH
		snapshotWatchdogFn = oldW
	})
	snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus { return WatchdogStatus{} }

	const total = 20
	mids := make([]string, total)
	meshRows := make([]any, total)
	for i := 0; i < total; i++ {
		mid := fmt.Sprintf("msh_%032x", i+1)
		mids[i] = mid
		meshRows[i] = map[string]any{"mesh_id": mid, "name": fmt.Sprintf("mesh-%02d", i+1)}
	}

	snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "list" {
			return map[string]any{"meshes": meshRows}, nil
		}
		if len(args) >= 3 && args[0] == "mesh" && args[1] == "peers" {
			return map[string]any{"v": 1, "mesh_id": args[2], "peers": []any{}}, nil
		}
		if len(args) >= 3 && args[0] == "mesh" && args[1] == "members" {
			return map[string]any{"members": []any{}}, nil
		}
		return map[string]any{}, nil
	}

	snap := TakeInDir(Amdx{Bin: "/fake/a4sx"}, t.TempDir(), t.TempDir(), &http.Client{})
	if len(snap.MeshPeers) != maxMeshPeersFetch {
		t.Fatalf("expected %d fetched mesh_peers, got %d", maxMeshPeersFetch, len(snap.MeshPeers))
	}
	for i := 0; i < maxMeshPeersFetch; i++ {
		if _, ok := snap.MeshPeers[mids[i]]; !ok {
			t.Fatalf("expected mesh %d (%s) in MeshPeers", i+1, mids[i])
		}
		if snap.MeshPeersIncomplete[mids[i]] != "" {
			t.Fatalf("expected mesh %d (%s) complete, got %q", i+1, mids[i], snap.MeshPeersIncomplete[mids[i]])
		}
	}
	for i := maxMeshPeersFetch; i < total; i++ {
		reason := snap.MeshPeersIncomplete[mids[i]]
		if reason == "" {
			t.Fatalf("expected skipped mesh %d (%s) to be recorded in MeshPeersIncomplete", i+1, mids[i])
		}
		if !strings.Contains(reason, "16") {
			t.Fatalf("expected skipped mesh reason to mention limit 16, got %q", reason)
		}
	}
}
