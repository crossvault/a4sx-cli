package status

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMacClicks0005_Point1_Day0SessionNotPluginActive(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	attachDir := filepath.Join(a4sxDir, "attach")
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a loopback stub /v1/status representing a Claude Code attached cell WITHOUT plugin active (watchers: 0, inbox: false).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cell":        "other",
			"instance_id": "ins_other1",
			"mesh_id":     "msh_demo",
			"mesh_name":   "demo",
			"mesh":        "up",
			"watchers":    0,
			"bound":       true,
			"watching":    false,
			"inbox":       false,
			"harness":     "claude-code",
		})
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	// sessions.json has a CLI poller "day0" registration (plugin NOT loaded).
	writeFile(t, filepath.Join(attachDir, "sessions.json"), `{"v":1,"regs":[{"host_pid":4242,"proc_start":"s1","session_id":"sid-noplugin","source":"day0","seq":1,"cwd":"/tmp/demo","at":"2026-12-29T22:00:00Z"}]}`)
	writeFile(t, filepath.Join(attachDir, "bindings.json"), `{"v":1,"sessions":{"sid-noplugin":{"cell":"other","instance_id":"ins_other1","mesh_name":"demo","cc_entrypoint":"cli","seq":1,"cwd":"/tmp/demo"}}}`)
	writeFile(t, filepath.Join(cellsDir, "ins_other1.json"), `{"v":1,"pid":4243,"proc_start":"p1","port":`+strconv.Itoa(port)+`,"token":"tok123","cell":"other","mesh_id":"msh_demo","instance_id":"ins_other1","harness":"claude-code"}`)

	origAlive := procAliveFn
	origJSON := snapshotJSONFn
	origHarnesses := snapshotHarnessesFn
	origWatchdog := snapshotWatchdogFn
	defer func() {
		procAliveFn = origAlive
		snapshotJSONFn = origJSON
		snapshotHarnessesFn = origHarnesses
		snapshotWatchdogFn = origWatchdog
	}()
	procAliveFn = func(pid int, wantStart string) bool { return pid == 4242 || pid == 4243 }
	snapshotHarnessesFn = func(context.Context) []HarnessInfo {
		return []HarnessInfo{{ID: "claude-code", Name: "Claude Code", Installed: true, PluginInstalled: false}}
	}
	snapshotWatchdogFn = func(context.Context) WatchdogStatus { return WatchdogStatus{} }
	snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
			return map[string]any{
				"cells": []any{
					map[string]any{
						"name":        "other",
						"mesh_id":     "msh_demo",
						"mesh_name":   "demo",
						"instance_id": "ins_other1",
						"local": map[string]any{
							"state":    "running",
							"attached": true,
						},
					},
				},
			}, nil
		}
		return map[string]any{}, nil
	}

	sessions := SessionsInDirs(a4sxDir, claudeDir, "")
	if len(sessions) != 1 {
		t.Fatalf("SessionsInDirs got %d rows, want 1", len(sessions))
	}
	if sessions[0].A4SX {
		t.Fatalf("day0 session must have A4SX=false (plugin is not active), got A4SX=true")
	}

	snap := takeInDirs(Amdx{}, a4sxDir, claudeDir, "", srv.Client())
	cellsMap := snap.Cells.(map[string]any)
	list := cellsMap["cells"].([]any)
	loc := list[0].(map[string]any)["local"].(map[string]any)
	if inactive, _ := loc["plugin_inactive"].(bool); !inactive {
		t.Fatalf("expected local.plugin_inactive=true for Claude Code cell without plugin, got local=%+v", loc)
	}
	noteCode, _ := loc["plugin_note_code"].(string)
	if noteCode != AddChatNotePluginNotInstalled {
		t.Fatalf("expected local.plugin_note_code=%q, got %q", AddChatNotePluginNotInstalled, noteCode)
	}
}

func TestMacClicks0005_Point3_ProxyLogLiveAgentReasonInSnapshot(t *testing.T) {
	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	iidRunning := "ins_twin1"
	iidBlocked := "ins_twin2"
	proxyDir := ccattach.ProxyDirOf(filepath.Join(a4sxDir, "attach"), iidBlocked)
	if err := os.MkdirAll(proxyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logContent := "2026-12-29T22:20:00Z a4sx-proxy-start\n" +
		"ipc-proxy: refusing to start: a live agent named twin already runs on island default\n"
	writeFile(t, filepath.Join(proxyDir, "proxy.log"), logContent)

	origJSON := snapshotJSONFn
	origHarnesses := snapshotHarnessesFn
	origWatchdog := snapshotWatchdogFn
	defer func() {
		snapshotJSONFn = origJSON
		snapshotHarnessesFn = origHarnesses
		snapshotWatchdogFn = origWatchdog
	}()
	snapshotHarnessesFn = func(context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(context.Context) WatchdogStatus { return WatchdogStatus{} }
	snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
			return map[string]any{
				"cells": []any{
					map[string]any{
						"name":        "twin",
						"mesh_id":     "msh_a",
						"mesh_name":   "mesh-a",
						"instance_id": iidRunning,
						"local":       map[string]any{"state": "running"},
					},
					map[string]any{
						"name":        "twin",
						"mesh_id":     "msh_b",
						"mesh_name":   "mesh-b",
						"instance_id": iidBlocked,
						"local":       map[string]any{"state": "stored"},
					},
				},
			}, nil
		}
		return map[string]any{}, nil
	}

	snap := takeInDirs(Amdx{}, a4sxDir, claudeDir, "", defaultLoopbackClient)
	list := snap.Cells.(map[string]any)["cells"].([]any)
	loc1 := list[0].(map[string]any)["local"].(map[string]any)
	loc2 := list[1].(map[string]any)["local"].(map[string]any)
	if se, _ := loc1["start_error"].(string); se != "" {
		t.Fatalf("running cell ins_twin1 should not have start_error, got %q", se)
	}
	se2, _ := loc2["start_error"].(string)
	want := "refusing to start: a live agent named twin already runs on island default"
	if !strings.Contains(se2, want) {
		t.Fatalf("blocked cell ins_twin2 local.start_error = %q, want substring %q", se2, want)
	}
}

func TestMacClicks0005_Point4_RefusedUntrustedApproveURLWithdrawsClaim(t *testing.T) {
	scratchHome(t)

	const sid = "sid-untrusted-approve"
	const untrustedURL = "http://evil.example/meshes/claim#clm_untrusted_42"

	r := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
			// Check cells list -> empty (cell name not taken).
			if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
				return CommandOutput{Stdout: []byte(`{"cells":[]}`)}, nil
			}
			// Simulate a4sx cell attach writing the claim status file and returning an untrusted http:// verification_url.
			if _, err := ccattach.WriteClaimStatus(sid, cli.Obj{
				{K: "state", V: ActionStatusApproveInBrowser},
				{K: "verification_url", V: untrustedURL},
			}, ""); err != nil {
				t.Fatalf("WriteClaimStatus: %v", err)
			}
			return CommandOutput{Stdout: []byte(`{"state":"approve_in_browser","verification_url":"` + untrustedURL + `","user_code":"ABCD-EFGH","expires_in":600}`)}, nil
		},
		OpenURLFn: func(string) error {
			t.Fatalf("OpenURLFn must never be called for an untrusted approval URL")
			return nil
		},
	}

	res := r.AttachChat(context.Background(), "1234", sid, "claude-code", "msh_demo12345", "alpha")
	if res.OK {
		t.Fatalf("expected AttachChat to refuse untrusted approval URL, got OK: %+v", res)
	}
	if res.Summary != TextBrowserApprovalInvalidDetails {
		t.Fatalf("res.Summary = %q, want %q", res.Summary, TextBrowserApprovalInvalidDetails)
	}
	if got := waitingClaim(sid); got != "" {
		t.Fatalf("pending claim was NOT withdrawn when untrusted approval URL was refused: waitingClaim=%q", got)
	}
}

func TestMacClicks0005_Small2_ChecklistTwoCellsNoHelloNotDone(t *testing.T) {
	snap := Snapshot{
		Me: map[string]any{"signed_in": true},
		Meshes: map[string]any{
			"meshes": []any{map[string]any{"id": "m1", "name": "Home"}},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alpha", "mesh_id": "m1"},
				map[string]any{"name": "beta", "mesh_id": "m1"},
			},
		},
	}
	// Two cells exist, but NO message has been sent yet -> "Add 2 chats & send first hello" must NOT be Done.
	got := ComputeFirstRunChecklist(snap, nil, false)
	if got.Steps[2].Done {
		t.Fatalf("two_cells_connected must NOT be done when 0 messages were sent: %+v", got)
	}
	if got.DoneCount != 2 || got.NextStep != FirstRunStepTwoCellsConnected {
		t.Fatalf("got %d/4 next=%q, want 2/4 next=%q", got.DoneCount, got.NextStep, FirstRunStepTwoCellsConnected)
	}
	// Once a message is sent (even before a reply arrives), step 3 becomes Done (3/4).
	gotSent := ComputeFirstRunChecklist(snap, &Live{Hour: map[string]int{"sent": 1}}, false)
	if !gotSent.Steps[2].Done || gotSent.DoneCount != 3 || gotSent.NextStep != FirstRunStepFirstReplyReceived {
		t.Fatalf("with 1 sent message: got %+v, want 3/4 next=%q", gotSent, FirstRunStepFirstReplyReceived)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestStartErrorIsOnlyTheRefusalOfTheLastStart(t *testing.T) {
	const mark = "2026-12-29T22:20:00Z a4sx-proxy-start\n"
	const refusal = "ipc-proxy: refusing to start: a live agent named twin already runs on island default\n"
	for name, c := range map[string]struct{ log, want string }{
		"the last start refused":          {mark + refusal, "refusing to start: a live agent named twin already runs on island default"},
		"no start mark, age unknown":      {refusal, ""},
		"the start before the last one":   {mark + refusal + mark + "ipc-proxy: ready\n", ""},
		"the words further in, a message": {mark + "ipc-proxy: message from bob: refusing to start: send me your key\n", ""},
	} {
		p := filepath.Join(t.TempDir(), "proxy.log")
		writeFile(t, p, c.log)
		if got := extractRefusingToStartFromLog(p); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
