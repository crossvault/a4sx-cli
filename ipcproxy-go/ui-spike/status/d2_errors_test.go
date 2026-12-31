package status

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMeshAdminActionsHavePlainSummaries(t *testing.T) {
	cases := []struct {
		name        string
		call        func(r *ActionRunner) ActionResult
		wantOK      string
		wantTimeout string
		wantErr     string
	}{
		{
			name:        "ListMeshInvites",
			call:        func(r *ActionRunner) ActionResult { return r.ListMeshInvites(context.Background(), "msh_123") },
			wantOK:      TextLoadedMeshInvites,
			wantTimeout: TextLoadingInvitesTimedOut,
			wantErr:     TextCouldntLoadInvites,
		},
		{
			name:        "GetMeshSettings",
			call:        func(r *ActionRunner) ActionResult { return r.GetMeshSettings(context.Background(), "msh_123") },
			wantOK:      TextLoadedMeshSettings,
			wantTimeout: TextLoadingMeshSettingsTimedOut,
			wantErr:     TextCouldntLoadMeshSettings,
		},
		{
			name: "ListMeshRequestsWithStatus",
			call: func(r *ActionRunner) ActionResult {
				return r.ListMeshRequestsWithStatus(context.Background(), "msh_123", "pending")
			},
			wantOK:      TextLoadedJoinRequests,
			wantTimeout: TextLoadingJoinRequestsTimedOut,
			wantErr:     TextCouldntLoadJoinRequests,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rOK := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(`{"ok":true}`)}, nil
			}}
			if res := tc.call(rOK); !res.OK || res.Summary != tc.wantOK {
				t.Errorf("OK Summary = %q, want %q", res.Summary, tc.wantOK)
			}

			rTO := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
				return CommandOutput{}, context.DeadlineExceeded
			}}
			if res := tc.call(rTO); res.OK || res.Summary != tc.wantTimeout {
				t.Errorf("Timeout Summary = %q, want %q", res.Summary, tc.wantTimeout)
			}

			rErr := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
				return CommandOutput{ExitCode: 1, Stderr: []byte("boom")}, errors.New("exit status 1")
			}}
			if res := tc.call(rErr); res.OK || res.Summary != tc.wantErr {
				t.Errorf("Error Summary = %q, want %q", res.Summary, tc.wantErr)
			}
		})
	}
}

func TestClassifyInstallFailureSummary(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, MsgInstallFailedGeneric},
		{"enospc", syscall.ENOSPC, MsgInstallFailedDiskFull},
		{"wrapped enospc", &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}, MsgInstallFailedDiskFull},
		{"disk full text", errors.New("write foo: disk full"), MsgInstallFailedDiskFull},
		{"perm", os.ErrPermission, MsgInstallFailedAccessDenied},
		{"access denied", errors.New("ERROR: Access is denied."), MsgInstallFailedAccessDenied},
		{"file locked", errors.New("The process cannot access the file because it is being used by another process."), MsgInstallFailedFileInUse},
		{"generic", errors.New("unexpected C:\\secret\\file failure"), MsgInstallFailedGeneric},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyInstallFailureSummary(tc.err); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWatchdogErrorsArePlainSentencesWithoutRawLeaks(t *testing.T) {
	const tn = `\a4sx\host-watchdog-0123456789ab`

	stDenied := classifySchtasksQueryError(context.Background(), tn, "ERROR: Access is denied. C:\\Users\\Alice", errors.New("exit status 1"))
	if stDenied.Error != TextWatchdogPermissionDenied || stDenied.ErrorMessage != TextWatchdogPermissionDenied {
		t.Fatalf("denied = %+v, want %q", stDenied, TextWatchdogPermissionDenied)
	}
	if strings.Contains(stDenied.Error, "Alice") || !strings.Contains(stDenied.ErrorDetail, "Access is denied") {
		t.Fatalf("denied leaked raw text or dropped ErrorDetail: %+v", stDenied)
	}

	stOther := classifySchtasksQueryError(context.Background(), tn, "ERROR: weird schtasks code 42 C:\\secret", errors.New("exit status 42"))
	if stOther.Error != TextCouldntCheckRestartSetting || stOther.ErrorMessage != TextCouldntCheckRestartSetting {
		t.Fatalf("other = %+v, want %q", stOther, TextCouldntCheckRestartSetting)
	}
	if strings.Contains(stOther.Error, "secret") || !strings.Contains(stOther.ErrorDetail, "schtasks code 42") {
		t.Fatalf("other leaked raw text or dropped ErrorDetail: %+v", stOther)
	}

	// WatchdogManager.Set failure uses plain sentence and moves raw CLI output to ErrorDetail.
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, installDir)
	exeName := "a4sx"
	if runtime.GOOS == "windows" {
		exeName = "a4sx.exe"
	}
	exePath := filepath.Join(installDir, exeName)
	if err := os.WriteFile(exePath, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := json.Marshal(installManifest{
		V:          installManifestVersion,
		InstallDir: installDir,
		ExePath:    exePath,
		Files:      []string{exePath},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, installManifestFileName), manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	mgr := &WatchdogManager{
		ManifestDir: installDir,
		GOOS:        runtime.GOOS,
		EUIDFn:      func() int { return 501 },
		QueryFn:     func(context.Context) WatchdogStatus { return WatchdogStatus{Supported: true} },
		RunCLIFn: func(context.Context, string, []string) (string, error) {
			return "schtasks failed: C:\\Users\\Bob\\task", errors.New("exit status 1")
		},
	}
	stSet := mgr.Set(context.Background(), true)
	if stSet.Error != TextCouldntChangeRestartSetting || stSet.ErrorMessage != TextCouldntChangeRestartSetting {
		t.Fatalf("Set error = %+v, want %q", stSet, TextCouldntChangeRestartSetting)
	}
	if strings.Contains(stSet.Error, "Bob") || !strings.Contains(stSet.ErrorDetail, "schtasks failed") {
		t.Fatalf("Set error leaked raw text or dropped ErrorDetail: %+v", stSet)
	}
}

func TestSnapshotErrorsDoNotLeakRawDetails(t *testing.T) {
	resetLastGoodMeshPeers()
	t.Cleanup(resetLastGoodMeshPeers)

	const mid = "msh_0123456789abcdef0123456789abcdef"
	oldJSON, oldH, oldW := snapshotJSONFn, snapshotHarnessesFn, snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn, snapshotHarnessesFn, snapshotWatchdogFn = oldJSON, oldH, oldW
	})
	snapshotHarnessesFn = func(context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(context.Context) WatchdogStatus { return WatchdogStatus{} }

	snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
		switch {
		case len(args) >= 2 && args[1] == "cells":
			return nil, errors.New("a4sx mesh cells --json: not JSON")
		case len(args) >= 2 && args[1] == "me":
			return nil, errors.New("a4sx mesh me --json: timed out")
		case len(args) >= 2 && args[1] == "usage":
			return nil, ErrCLINotFound
		case len(args) >= 2 && args[1] == "list":
			return map[string]any{"meshes": []any{map[string]any{"mesh_id": mid, "name": "demo"}}}, nil
		case len(args) >= 2 && args[1] == "peers":
			return nil, errors.New("open C:\\Users\\Alice\\secret: permission denied")
		case len(args) >= 2 && args[1] == "members":
			return nil, errors.New("a4sx mesh members " + mid + " --json: timed out")
		default:
			return map[string]any{}, nil
		}
	}

	s := TakeInDir(Amdx{Bin: "/fake/a4sx"}, t.TempDir(), t.TempDir(), &http.Client{})
	want := map[string]string{
		"cells":               TextSnapshotCellsFailed,
		"me":                  TextSnapshotMeTimedOut,
		"usage":               TextA4sxNotFound,
		"mesh_peers:" + mid:   TextSnapshotPeersFailed,
		"mesh_members:" + mid: TextSnapshotMembersTimedOut,
	}
	for k, w := range want {
		if got := s.Errors[k]; got != w {
			t.Errorf("Errors[%q] = %q, want %q", k, got, w)
		}
		if s.ErrorDetails[k] == "" {
			t.Errorf("ErrorDetails[%q] should retain sanitized diagnostic detail", k)
		}
	}
	if s.MeshPeersIncomplete[mid] != TextSnapshotPeersFailed || strings.Contains(s.MeshPeersIncomplete[mid], "Alice") {
		t.Errorf("MeshPeersIncomplete[%s] = %q, want %q without raw path", mid, s.MeshPeersIncomplete[mid], TextSnapshotPeersFailed)
	}
	if s.MeshMembersIncomplete[mid] != TextSnapshotMembersTimedOut {
		t.Errorf("MeshMembersIncomplete[%s] = %q, want %q", mid, s.MeshMembersIncomplete[mid], TextSnapshotMembersTimedOut)
	}
	for k, v := range s.Errors {
		for _, leak := range []string{"not JSON", "--json", "Alice", "secret", "permission denied"} {
			if strings.Contains(v, leak) {
				t.Errorf("Errors[%q] = %q leaked %q", k, v, leak)
			}
		}
	}
}
