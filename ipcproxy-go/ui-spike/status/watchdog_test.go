package status

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestComputeCellRebootRecovery(t *testing.T) {
	cases := []struct {
		name            string
		watchdogEnabled bool
		stoppedByUser   bool
		want            string
	}{
		{"watchdog_on_not_stopped", true, false, RebootRecoveryYes},
		{"watchdog_on_stopped_by_user", true, true, RebootRecoveryStoppedByUser},
		{"watchdog_off_not_stopped", false, false, RebootRecoveryWatchdogOff},
		{"watchdog_off_stopped_by_user", false, true, RebootRecoveryWatchdogOff},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeCellRebootRecovery(tc.watchdogEnabled, tc.stoppedByUser)
			if got != tc.want {
				t.Fatalf("ComputeCellRebootRecovery(%v, %v) = %q, want %q", tc.watchdogEnabled, tc.stoppedByUser, got, tc.want)
			}
		})
	}
}

func TestComputeCellRebootRecoveryFromStatusUnknown(t *testing.T) {
	// Unknown state when watchdog query returned an error or is unsupported: must never claim watchdog_off.
	if got := ComputeCellRebootRecoveryFromStatus(WatchdogStatus{Supported: true, Error: "schtasks failed"}, false); got != RebootRecoveryUnknown {
		t.Fatalf("expected %q when watchdog error present, got %q", RebootRecoveryUnknown, got)
	}
	if got := ComputeCellRebootRecoveryFromStatus(WatchdogStatus{Supported: false}, false); got != RebootRecoveryUnknown {
		t.Fatalf("expected %q when watchdog unsupported, got %q", RebootRecoveryUnknown, got)
	}
	if got := ComputeCellRebootRecoveryFromStatus(WatchdogStatus{Supported: true, Enabled: true}, false); got != RebootRecoveryYes {
		t.Fatalf("expected %q, got %q", RebootRecoveryYes, got)
	}
	if got := ComputeCellRebootRecoveryFromStatus(WatchdogStatus{Supported: true, Enabled: false}, false); got != RebootRecoveryWatchdogOff {
		t.Fatalf("expected %q, got %q", RebootRecoveryWatchdogOff, got)
	}
}

func TestIsCellStoppedByUser(t *testing.T) {
	tmp := t.TempDir()
	iid := "ins_abc123456789"
	if IsCellStoppedByUser(tmp, iid) {
		t.Fatalf("expected false when stopped marker is absent")
	}

	sum := sha256.Sum256([]byte(iid))
	hash16 := hex.EncodeToString(sum[:])[:16]
	stopFile := filepath.Join(tmp, "attach", "p", hash16, "stopped")
	if err := os.MkdirAll(filepath.Dir(stopFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stopFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsCellStoppedByUser(tmp, iid) {
		t.Fatalf("expected true when stopped marker exists at %s", stopFile)
	}
}

func TestWatchdogTaskNameAndLocaleIndependentXMLParsing(t *testing.T) {
	tn, err := WatchdogTaskNameForSID("S-1-5-21-100-200-300-1001")
	if err != nil {
		t.Fatalf("WatchdogTaskNameForSID failed: %v", err)
	}
	if !watchdogTaskNameRx.MatchString(tn) {
		t.Fatalf("task name %q did not match expected pattern", tn)
	}
	if _, err := WatchdogTaskNameForSID(""); err == nil {
		t.Fatalf("expected error for empty SID")
	}

	// Locale-independent Task Scheduler XML parsing (works on German/French/Japanese Windows too).
	xmlEnabled := `<?xml version="1.0" encoding="UTF-16"?><Task version="1.2"><Settings><Enabled>true</Enabled></Settings></Task>`
	if en, ok := parseSchtasksXMLEnabled(xmlEnabled); !ok || !en {
		t.Fatalf("expected enabled=true, ok=true; got enabled=%v ok=%v", en, ok)
	}
	xmlDisabled := `<?xml version="1.0" encoding="UTF-16"?><Task version="1.2"><Settings><Enabled>false</Enabled></Settings></Task>`
	if en, ok := parseSchtasksXMLEnabled(xmlDisabled); !ok || en {
		t.Fatalf("expected enabled=false, ok=true; got enabled=%v ok=%v", en, ok)
	}
	xmlDefault := `<Task version="1.2"><Settings></Settings></Task>`
	if en, ok := parseSchtasksXMLEnabled(xmlDefault); !ok || !en {
		t.Fatalf("expected omitted <Enabled> to default to true, got enabled=%v ok=%v", en, ok)
	}
	if _, ok := parseSchtasksXMLEnabled("not xml"); ok {
		t.Fatalf("expected malformed XML to return ok=false")
	}
}

func TestClassifySchtasksQueryErrorUnknownVsOff(t *testing.T) {
	const tn = `\a4sx\host-watchdog-0123456789ab`

	// Timeout -> must set Error so UI renders "Unknown (couldn't read the setting)", never "off".
	tCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	stTimeout := classifySchtasksQueryError(tCtx, tn, "", context.DeadlineExceeded)
	if stTimeout.Error == "" || stTimeout.Enabled {
		t.Fatalf("expected unknown/error on timeout, got %+v", stTimeout)
	}
	if got := ComputeCellRebootRecoveryFromStatus(stTimeout, false); got != RebootRecoveryUnknown {
		t.Fatalf("timeout must map to %q, got %q", RebootRecoveryUnknown, got)
	}

	// Access denied -> must set Error (unknown), never "off".
	stDenied := classifySchtasksQueryError(context.Background(), tn, "ERROR: Access is denied.", errors.New("exit status 1"))
	if stDenied.Error == "" || stDenied.Enabled {
		t.Fatalf("expected unknown/error on access denied, got %+v", stDenied)
	}
	if got := ComputeCellRebootRecoveryFromStatus(stDenied, false); got != RebootRecoveryUnknown {
		t.Fatalf("access denied must map to %q, got %q", RebootRecoveryUnknown, got)
	}

	// Genuine task-not-found (English & German) -> cleanly off with empty Error.
	for _, msg := range []string{
		"ERROR: The system cannot find the file specified.",
		"FEHLER: Das System kann die angegebene Datei nicht finden.",
		"ERROR: 0x80070002",
	} {
		stOff := classifySchtasksQueryError(context.Background(), tn, msg, errors.New("exit status 1"))
		if stOff.Error != "" || stOff.Enabled {
			t.Fatalf("task-not-found (%q) must map to clean off, got %+v", msg, stOff)
		}
		if got := ComputeCellRebootRecoveryFromStatus(stOff, false); got != RebootRecoveryWatchdogOff {
			t.Fatalf("task-not-found (%q) must map to %q, got %q", msg, RebootRecoveryWatchdogOff, got)
		}
	}
}

func TestWatchdogManagerDelegatesToManifestVerifiedCLI(t *testing.T) {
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

	var calls [][]string
	var usedExe string
	wdEnabled := false
	mgr := &WatchdogManager{
		// Deliberately pass an untrusted CLI override to prove Set() ignores it and uses the manifest-verified binary.
		CLI:         Amdx{Bin: filepath.Join(tmp, "untrusted-override.exe")},
		ManifestDir: installDir,
		GOOS:        runtime.GOOS,
		EUIDFn:      func() int { return 501 },
		QueryFn: func(ctx context.Context) WatchdogStatus {
			return WatchdogStatus{Enabled: wdEnabled, Supported: true}
		},
		RunCLIFn: func(ctx context.Context, exe string, args []string) (string, error) {
			usedExe = exe
			calls = append(calls, append([]string(nil), args...))
			if len(args) >= 2 && args[1] == "--autostart" {
				wdEnabled = true
			} else {
				wdEnabled = false
			}
			return "ok\n", nil
		},
	}

	stOn := mgr.Set(context.Background(), true)
	if !stOn.Enabled || stOn.Error != "" {
		t.Fatalf("Set(true) failed: %+v", stOn)
	}
	stOff := mgr.Set(context.Background(), false)
	if stOff.Enabled || stOff.Error != "" {
		t.Fatalf("Set(false) failed: %+v", stOff)
	}
	if usedExe != filepath.Clean(exePath) {
		t.Fatalf("expected manifest-verified exe %q, got %q", exePath, usedExe)
	}
	wantCalls := [][]string{
		{"install", "--autostart", "--yes"},
		{"install", "--no-autostart", "--yes"},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("CLI argv mismatch:\n got: %#v\nwant: %#v", calls, wantCalls)
	}
}

func TestWatchdogManagerRefusesRootAndUnverifiedManifest(t *testing.T) {
	// Root refusal on darwin uses exact verbatim texts-3439-1 string.
	var called bool
	mgrRoot := &WatchdogManager{
		GOOS:   "darwin",
		EUIDFn: func() int { return 0 },
		QueryFn: func(ctx context.Context) WatchdogStatus {
			return WatchdogStatus{Enabled: false, Supported: true}
		},
		RunCLIFn: func(ctx context.Context, exe string, args []string) (string, error) {
			called = true
			return "", nil
		},
	}
	st := mgrRoot.Set(context.Background(), true)
	if called {
		t.Fatalf("root refusal must not execute CLI")
	}
	if st.Error != MsgLaunchAgentRefusedAsRoot {
		t.Fatalf("root refusal error = %q, want verbatim texts-3439-1 %q", st.Error, MsgLaunchAgentRefusedAsRoot)
	}

	// Missing manifest refuses without executing CLI.
	mgrNoManifest := &WatchdogManager{
		ManifestDir: t.TempDir(),
		GOOS:        runtime.GOOS,
		EUIDFn:      func() int { return 501 },
		QueryFn: func(ctx context.Context) WatchdogStatus {
			return WatchdogStatus{Enabled: false, Supported: true}
		},
		RunCLIFn: func(ctx context.Context, exe string, args []string) (string, error) {
			called = true
			return "", nil
		},
	}
	st2 := mgrNoManifest.Set(context.Background(), true)
	if called || st2.Error == "" || st2.Error != TextCouldntCheckInstalledA4sx {
		t.Fatalf("expected manifest verification refusal, got called=%v st=%+v", called, st2)
	}
	if err := checkNonRootEUID(0); !errors.Is(err, ErrWatchdogRefused) {
		t.Fatalf("expected ErrWatchdogRefused for euid=0, got %v", err)
	}
}

func TestTakeInDirPopulatesHostSetupAndRebootRecovery(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	stoppedIID := "ins_stopped001"
	sum := sha256.Sum256([]byte(stoppedIID))
	stopPath := filepath.Join(a4sxDir, "attach", "p", hex.EncodeToString(sum[:])[:16], "stopped")
	if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origJSON := snapshotJSONFn
	origH := snapshotHarnessesFn
	origWD := snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn = origJSON
		snapshotHarnessesFn = origH
		snapshotWatchdogFn = origWD
	})

	snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
			return map[string]any{
				"cells": []any{
					map[string]any{"name": "cell-active", "instance_id": "ins_active001", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "cell-stopped", "instance_id": stoppedIID, "local": map[string]any{"state": "stopped"}},
				},
			}, nil
		}
		return map[string]any{}, nil
	}
	snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo {
		return []HarnessInfo{{ID: "antigravity", Name: "Antigravity", Installed: true, Version: "1.0.0", PluginInstalled: true}}
	}

	// Case 1: watchdog ON -> cell-active is "yes", cell-stopped is "stopped_by_user"
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus {
		return WatchdogStatus{Enabled: true, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
	}
	sOn := TakeInDir(Amdx{Bin: "fake"}, a4sxDir, filepath.Join(tmp, "sessions"), &http.Client{Timeout: time.Second})
	if sOn.HostSetup == nil || !sOn.HostSetup.Watchdog.Enabled || len(sOn.HostSetup.Harnesses) != 1 {
		t.Fatalf("unexpected HostSetup when watchdog on: %+v", sOn.HostSetup)
	}
	if sOn.RebootRecovery["cell-active"] != RebootRecoveryYes {
		t.Errorf("cell-active reboot recovery = %q, want %q", sOn.RebootRecovery["cell-active"], RebootRecoveryYes)
	}
	if sOn.RebootRecovery["cell-stopped"] != RebootRecoveryStoppedByUser {
		t.Errorf("cell-stopped reboot recovery = %q, want %q", sOn.RebootRecovery["cell-stopped"], RebootRecoveryStoppedByUser)
	}

	// Case 2: watchdog OFF -> both cells report "watchdog_off"
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus {
		return WatchdogStatus{Enabled: false, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
	}
	sOff := TakeInDir(Amdx{Bin: "fake"}, a4sxDir, filepath.Join(tmp, "sessions"), &http.Client{Timeout: time.Second})
	if sOff.RebootRecovery["cell-active"] != RebootRecoveryWatchdogOff || sOff.RebootRecovery["cell-stopped"] != RebootRecoveryWatchdogOff {
		t.Fatalf("expected watchdog_off for all cells when watchdog disabled, got %+v", sOff.RebootRecovery)
	}

	// Case 3: watchdog query error -> both cells report "unknown" (never falsely claiming watchdog_off)
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus {
		return WatchdogStatus{Enabled: false, Supported: true, Error: "query failed"}
	}
	sUnk := TakeInDir(Amdx{Bin: "fake"}, a4sxDir, filepath.Join(tmp, "sessions"), &http.Client{Timeout: time.Second})
	if sUnk.RebootRecovery["cell-active"] != RebootRecoveryUnknown || sUnk.RebootRecovery["cell-stopped"] != RebootRecoveryUnknown {
		t.Fatalf("expected unknown for all cells when watchdog query errored, got %+v", sUnk.RebootRecovery)
	}
}

// schtasks prints "J\x94rg" for Jörg (OEM code page 437/850). The app then showed "Unknown (couldn't read the setting)"
// and reported a failed change, although it had worked.
func TestParseSchtasksXMLEnabledWithOEMLetters(t *testing.T) {
	for enabled, want := range map[string]bool{"true": true, "false": false} {
		out := "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\"><Settings><Enabled>" + enabled +
			"</Enabled></Settings><Actions><Exec><Command>C:\\Users\\J\x94rg M\x81ller\\a4sx-watchdog.exe</Command></Exec></Actions></Task>"
		if on, ok := parseSchtasksXMLEnabled(out); !ok || on != want {
			t.Errorf("Enabled=%s: (%v, %v), want (%v, true)", enabled, on, ok, want)
		}
	}
}
