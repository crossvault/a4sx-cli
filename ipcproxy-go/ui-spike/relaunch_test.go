package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

var visibleTerminalTestEnabled bool

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") == "1" {
		ms, _ := strconv.Atoi(os.Getenv("A4SX_HELPER_SLEEP_MS"))
		if ms > 0 {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		os.Exit(0)
	}
	visibleTerminalTestEnabled = os.Getenv("A4SX_TEST_VISIBLE_TERMINAL") == "1"
	testiso.KeepGoDirs()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		os.Exit(1)
	}
	install.GuardSideEffectsForTest(testiso.Root(), append(testiso.RealDirs(), testiso.RealHome())...)
	launch.NoSystemPolicyForTest()
	code := m.Run()
	done()
	os.Exit(code)
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, status.A4SX())
	defer func() {
		if msg := fmt.Sprint(recover()); !strings.Contains(msg, "install test guard") {
			t.Errorf("the guard is off (%s)", msg)
		}
	}()
	install.BlockRealInTests("anything")
}

func spawnHelperSleepProcess(t *testing.T, d time.Duration) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(),
		"GO_WANT_HELPER_PROCESS=1",
		"A4SX_HELPER_SLEEP_MS="+strconv.Itoa(int(d.Milliseconds())),
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper subprocess: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	return cmd
}

func TestRelauncherRestartPreservesFlagsAndPassesWaitPID(t *testing.T) {
	var gotExe string
	var gotArgs []string
	var exited atomic.Int32

	r := &Relauncher{
		ExecPath: func() (string, error) { return `/opt/a4sx/a4sx-mesh`, nil },
		ExecSelf: func(exe string, args []string) error {
			gotExe = exe
			gotArgs = append([]string(nil), args...)
			return nil
		},
		ExitFunc: func() { exited.Add(1) },
		GetPID:   func() int { return 4242 },
		Flags: RelaunchFlags{
			A4SXBin:        `/opt/a4sx/a4sx`,
			ReleaseWebView: true,
		},
	}

	if err := r.Restart(); err != nil {
		t.Fatalf("Restart failed: %v", err)
	}
	if gotExe != `/opt/a4sx/a4sx-mesh` {
		t.Fatalf("unexpected exe: %q", gotExe)
	}
	wantArgs := []string{"--a4sx-bin", `/opt/a4sx/a4sx`, "--release-webview", "--relaunch-wait-pid", "4242"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args mismatch:\n got: %#v\nwant: %#v", gotArgs, wantArgs)
	}
	if exited.Load() != 1 {
		t.Fatalf("expected ExitFunc called once, got %d", exited.Load())
	}
}

func TestRelauncherRestartFailureDoesNotExit(t *testing.T) {
	var exited atomic.Int32
	r := &Relauncher{
		ExecPath: func() (string, error) { return `/opt/a4sx/a4sx-mesh`, nil },
		ExecSelf: func(exe string, args []string) error { return errors.New("spawn denied") },
		ExitFunc: func() { exited.Add(1) },
		GetPID:   func() int { return 100 },
	}
	if err := r.Restart(); err == nil {
		t.Fatalf("expected Restart error")
	}
	if exited.Load() != 0 {
		t.Fatalf("ExitFunc must not be called when ExecSelf fails, got %d", exited.Load())
	}
}

func TestRelauncherUpdateAndRestartOutcomes(t *testing.T) {
	cases := []struct {
		name        string
		out         status.CommandOutput
		err         error
		wantRestart bool
		wantShowUI  bool
		wantStatus  string
	}{
		{
			name:        "updated_restarts",
			out:         status.CommandOutput{Stdout: []byte("Updated a4sx to 0.861.0\n")},
			wantRestart: true,
			wantShowUI:  false,
			wantStatus:  status.ActionStatusOK,
		},
		{
			name:        "already_up_to_date_does_not_restart",
			out:         status.CommandOutput{Stdout: []byte("a4sx 0.860.0 is already up-to-date\n")},
			wantRestart: false,
			wantShowUI:  true,
			wantStatus:  status.ActionStatusUpToDate,
		},
		{
			name:        "platform_not_served_does_not_restart",
			out:         status.CommandOutput{Stderr: []byte("ErrPlatformNotServed (windows/arm64)\n"), ExitCode: 1},
			err:         errors.New("exit status 1"),
			wantRestart: false,
			wantShowUI:  true,
			wantStatus:  status.ActionStatusNotServed,
		},
		{
			name:        "error_does_not_restart",
			out:         status.CommandOutput{Stderr: []byte("network unreachable\n"), ExitCode: 1},
			err:         errors.New("exit status 1"),
			wantRestart: false,
			wantShowUI:  true,
			wantStatus:  status.ActionStatusError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var spawned, exited, shown atomic.Int32
			r := &Relauncher{
				ExecPath: func() (string, error) { return `/fake/a4sx-mesh`, nil },
				ExecSelf: func(exe string, args []string) error { spawned.Add(1); return nil },
				ExitFunc: func() { exited.Add(1) },
				ShowUI:   func() { shown.Add(1) },
				GetPID:   func() int { return 777 },
			}
			runner := &status.ActionRunner{
				CLI: status.Amdx{Bin: "fake"},
				RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
					return tc.out, tc.err
				},
			}

			res := r.UpdateAndRestart(context.Background(), runner)
			if res.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (res=%+v)", res.Status, tc.wantStatus, res)
			}
			if tc.wantRestart && (spawned.Load() != 1 || exited.Load() != 1) {
				t.Fatalf("expected restart (spawned=1, exited=1), got spawned=%d exited=%d", spawned.Load(), exited.Load())
			}
			if !tc.wantRestart && (spawned.Load() != 0 || exited.Load() != 0) {
				t.Fatalf("must not restart on %s, got spawned=%d exited=%d", tc.name, spawned.Load(), exited.Load())
			}
			if tc.wantShowUI && shown.Load() != 1 {
				t.Fatalf("expected ShowUI called once, got %d", shown.Load())
			}
		})
	}
}

func TestWaitForPreviousPID(t *testing.T) {
	var checks atomic.Int32
	start := time.Now()
	waitForPreviousPID("99999", 2*time.Second, func(pid int) bool {
		if pid != 99999 {
			t.Errorf("unexpected pid %d", pid)
		}
		return checks.Add(1) < 3 // alive for 2 checks, then exited
	})
	if checks.Load() != 3 {
		t.Fatalf("expected 3 checks until exit, got %d", checks.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("waitForPreviousPID took too long after process exited: %v", time.Since(start))
	}

	// Invalid PID string returns immediately without calling aliveFn.
	var called atomic.Int32
	waitForPreviousPID("not-a-pid", time.Second, func(int) bool { called.Add(1); return true })
	if called.Load() != 0 {
		t.Fatalf("invalid pid must not invoke aliveFn")
	}
}

func TestUIUpdateAndRestartFromTrayQueuesNotice(t *testing.T) {
	var shown, exited atomic.Int32
	ui := newUI(status.Amdx{}, nil, false)
	ui.desktopUpdater = &status.DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.3-beta" },
		GOOS:            "windows",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`, nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		StateDir:        t.TempDir(),
		ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
			return nil, release.ErrAlreadyCurrent
		},
	}
	ui.updates = status.NewDesktopUpdateChecker(ui.desktopUpdater)
	ui.relauncher = &Relauncher{
		ExecPath: func() (string, error) { return `/fake/a4sx-mesh`, nil },
		ExecSelf: func(exe string, args []string) error { return nil },
		ExitFunc: func() { exited.Add(1) },
		ShowUI:   func() { shown.Add(1) },
		GetPID:   func() int { return 555 },
	}

	ui.UpdateAndRestartFromTray()
	if exited.Load() != 0 || shown.Load() != 1 {
		t.Fatalf("expected ShowUI without exit, got shown=%d exited=%d", shown.Load(), exited.Load())
	}
	notice := ui.PopNotice()
	if notice == nil || notice.Status != status.ActionStatusUpToDate {
		t.Fatalf("expected queued up_to_date notice, got %+v", notice)
	}
	if second := ui.PopNotice(); second != nil {
		t.Fatalf("PopNotice must clear after read, got %+v", second)
	}
}

func TestRelauncherDarwinAppBundleAtomicSwapAndWaitPID(t *testing.T) {
	dir := t.TempDir()
	appDir := filepath.Join(dir, "a4sx Mesh.app")
	macOSDir := filepath.Join(appDir, "Contents", "MacOS")
	exePath := filepath.Join(macOSDir, "a4sx-mesh")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Capture canonical .app/Contents/MacOS/a4sx-mesh before the atomic swap.
	initial := captureInitialBundleExecPath(func() (string, error) { return exePath, nil })
	if initial != exePath {
		t.Fatalf("captureInitialBundleExecPath = %q, want %q", initial, exePath)
	}

	// Simulate an atomic .app bundle swap: stage v2 bundle, move v1 out, swap v2 in, remove v1.
	newAppDir := filepath.Join(dir, "a4sx Mesh.app.new")
	newMacOSDir := filepath.Join(newAppDir, "Contents", "MacOS")
	if err := os.MkdirAll(newMacOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newMacOSDir, "a4sx-mesh"), []byte("#!/bin/sh\necho v2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldAppDir := filepath.Join(dir, "a4sx Mesh.app.old")
	if err := os.Rename(appDir, oldAppDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newAppDir, appDir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(oldAppDir); err != nil {
		t.Fatal(err)
	}

	// Case 1: os.Executable() fails because the running binary's old inode was unlinked.
	var gotExe string
	var gotArgs []string
	var exited atomic.Int32
	r := &Relauncher{
		ExecPath: func() (string, error) { return "", errors.New("lstat: stale unlinked inode") },
		ExecSelf: func(exe string, args []string) error {
			gotExe = exe
			gotArgs = append([]string(nil), args...)
			return nil
		},
		ExitFunc:        func() { exited.Add(1) },
		GetPID:          func() int { return 8181 },
		InitialExecPath: initial,
		GOOS:            "darwin",
		Flags: RelaunchFlags{
			ReleaseWebView: true,
		},
	}

	if err := r.Restart(); err != nil {
		t.Fatalf("Restart across atomic .app swap failed: %v", err)
	}
	if gotExe != exePath {
		t.Fatalf("relaunch exe = %q, want canonical %q", gotExe, exePath)
	}
	gotContent, err := os.ReadFile(gotExe)
	if err != nil || string(gotContent) != "#!/bin/sh\necho v2\n" {
		t.Fatalf("expected relaunch target to be new v2 binary, got %q (err=%v)", string(gotContent), err)
	}
	wantArgs := []string{"--release-webview", "--relaunch-wait-pid", "8181"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args mismatch:\n got: %#v\nwant: %#v", gotArgs, wantArgs)
	}
	if exited.Load() != 1 {
		t.Fatalf("expected ExitFunc called once, got %d", exited.Load())
	}

	// Case 2: os.Executable() returns a renamed stale path; InitialExecPath still wins cleanly.
	gotExe = ""
	r2 := &Relauncher{
		ExecPath: func() (string, error) {
			return filepath.Join(oldAppDir, "Contents", "MacOS", "a4sx-mesh"), nil
		},
		ExecSelf: func(exe string, args []string) error {
			gotExe = exe
			return nil
		},
		ExitFunc:        func() { exited.Add(1) },
		GetPID:          func() int { return 8181 },
		InitialExecPath: initial,
		GOOS:            "darwin",
		Flags: RelaunchFlags{
			ReleaseWebView: true,
		},
	}
	if err := r2.Restart(); err != nil {
		t.Fatalf("Restart with stale moved ExecPath failed: %v", err)
	}
	if gotExe != exePath {
		t.Fatalf("relaunch exe = %q, want canonical %q", gotExe, exePath)
	}
}

func TestRelauncherDarwinAppBundleRefusesSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	macOSDir := filepath.Join(dir, "a4sx Mesh.app", "Contents", "MacOS")
	outsideDir := filepath.Join(dir, "outside")
	for _, d := range []string{macOSDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outsideBin := filepath.Join(outsideDir, "evil-mesh")
	if err := os.WriteFile(outsideBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(macOSDir, "a4sx-mesh")
	if err := os.Symlink(outsideBin, escapeLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows host: %v", err)
		}
		t.Fatalf("os.Symlink: %v", err)
	}

	var spawned, exited atomic.Int32
	r := &Relauncher{
		ExecPath:        func() (string, error) { return escapeLink, nil },
		ExecSelf:        func(exe string, args []string) error { spawned.Add(1); return nil },
		ExitFunc:        func() { exited.Add(1) },
		GetPID:          func() int { return 9090 },
		InitialExecPath: escapeLink,
		GOOS:            "darwin",
	}

	err := r.Restart()
	if !errors.Is(err, status.ErrBundleSymlinkEscape) {
		t.Fatalf("expected ErrBundleSymlinkEscape, got %v", err)
	}
	if spawned.Load() != 0 || exited.Load() != 0 {
		t.Fatalf("must not spawn or exit when symlink escapes bundle (spawned=%d exited=%d)", spawned.Load(), exited.Load())
	}
}

func TestBuildRelaunchCommandDarwinAppBundleAndNonBundle(t *testing.T) {
	bundleExe := filepath.Join(string(filepath.Separator), "Applications", "a4sx Mesh.app", "Contents", "MacOS", "a4sx-mesh")
	wantBundle := filepath.Join(string(filepath.Separator), "Applications", "a4sx Mesh.app")
	if runtime.GOOS == "windows" {
		// On Windows filepath.Abs inside ResolveMacAppBundleFromExec resolves relative to current drive.
		absBundle, err := filepath.Abs(wantBundle)
		if err == nil {
			wantBundle = absBundle
		}
	}

	// macOS inside .app bundle with flags -> `/usr/bin/open -n <bundle> --args ...`
	cmdExe, cmdArgs := buildRelaunchCommand(bundleExe, []string{"--release-webview", "--relaunch-wait-pid", "4242"}, "darwin")
	if cmdExe != "/usr/bin/open" {
		t.Fatalf("darwin bundle cmdExe = %q, want /usr/bin/open", cmdExe)
	}
	wantArgs := []string{"-n", wantBundle, "--args", "--release-webview", "--relaunch-wait-pid", "4242"}
	if !reflect.DeepEqual(cmdArgs, wantArgs) {
		t.Fatalf("darwin bundle cmdArgs = %#v, want %#v", cmdArgs, wantArgs)
	}

	// macOS inside .app bundle with no args -> `/usr/bin/open -n <bundle>` (no dangling --args).
	cmdExe2, cmdArgs2 := buildRelaunchCommand(bundleExe, nil, "darwin")
	if cmdExe2 != "/usr/bin/open" || !reflect.DeepEqual(cmdArgs2, []string{"-n", wantBundle}) {
		t.Fatalf("darwin bundle no-args = (%q, %#v)", cmdExe2, cmdArgs2)
	}

	// macOS bare binary outside .app bundle -> direct exec.
	bareExe := `/usr/local/bin/a4sx-mesh`
	cmdExe3, cmdArgs3 := buildRelaunchCommand(bareExe, []string{"--relaunch-wait-pid", "10"}, "darwin")
	if cmdExe3 != bareExe || !reflect.DeepEqual(cmdArgs3, []string{"--relaunch-wait-pid", "10"}) {
		t.Fatalf("darwin non-bundle = (%q, %#v)", cmdExe3, cmdArgs3)
	}

	// Windows -> direct exec.
	winExe := `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`
	cmdExe4, cmdArgs4 := buildRelaunchCommand(winExe, []string{"--relaunch-wait-pid", "11"}, "windows")
	if cmdExe4 != winExe || !reflect.DeepEqual(cmdArgs4, []string{"--relaunch-wait-pid", "11"}) {
		t.Fatalf("windows = (%q, %#v)", cmdExe4, cmdArgs4)
	}

	// Linux -> direct exec.
	linExe := `/home/alice/.local/bin/a4sx-mesh`
	cmdExe5, cmdArgs5 := buildRelaunchCommand(linExe, []string{"--relaunch-wait-pid", "12"}, "linux")
	if cmdExe5 != linExe || !reflect.DeepEqual(cmdArgs5, []string{"--relaunch-wait-pid", "12"}) {
		t.Fatalf("linux = (%q, %#v)", cmdExe5, cmdArgs5)
	}
}

func TestRelauncherWindowsPostSwapPrefersInitialExecPath(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "a4sx-mesh.exe")
	oldPath := exePath + ".old.0123456789abcdef"

	// Simulate post-swap state: old running exe moved aside to .old.<hex>, new v2 moved to canonical path.
	if err := os.WriteFile(oldPath, []byte("v1-old"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exePath, []byte("v2-new"), 0o700); err != nil {
		t.Fatal(err)
	}

	var gotExe string
	var exited atomic.Int32
	r := &Relauncher{
		// Simulate os.Executable() returning the renamed .old.<hex> path after Windows rename-aside.
		ExecPath:        func() (string, error) { return oldPath, nil },
		InitialExecPath: exePath,
		GOOS:            "windows",
		ExecSelf: func(exe string, args []string) error {
			gotExe = exe
			return nil
		},
		ExitFunc: func() { exited.Add(1) },
		GetPID:   func() int { return 3030 },
	}
	if err := r.Restart(); err != nil {
		t.Fatalf("Windows post-swap Restart() failed: %v", err)
	}
	if gotExe != exePath {
		t.Fatalf("Windows post-swap relaunched %q, want canonical new %q", gotExe, exePath)
	}
	data, err := os.ReadFile(gotExe)
	if err != nil || string(data) != "v2-new" {
		t.Fatalf("expected v2-new binary at relaunch path, got %q (err=%v)", string(data), err)
	}
	if exited.Load() != 1 {
		t.Fatalf("expected ExitFunc called once, got %d", exited.Load())
	}
}

func TestCleanupOldDesktopFilesOnStartup(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "a4sx-mesh.exe")
	oldExe16 := exePath + ".old.0123456789abcdef"
	oldCLI8 := filepath.Join(dir, "a4sx.exe.old.20261222")
	keepFile := filepath.Join(dir, "taxes.xlsx.old.20251231")

	for _, p := range []string{exePath, oldExe16, oldCLI8, keepFile} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	msg := cleanupOldDesktopFiles(func() (string, error) { return exePath, nil }, func(ep, _ string) error {
		return status.RecoverAndCleanupDesktopOldFiles(ep, "windows")
	})
	if msg != "old-file cleanup done" {
		t.Fatalf("unexpected cleanup message: %q", msg)
	}
	if _, err := os.Stat(oldExe16); !os.IsNotExist(err) {
		t.Fatalf("expected 16-hex backup %q to be removed, stat err=%v", oldExe16, err)
	}
	for _, kept := range []string{exePath, oldCLI8, keepFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %q to be preserved untouched, stat err=%v", kept, err)
		}
	}
}

func TestHealDesktopAutostartWrapper(t *testing.T) {
	if got := healDesktopAutostart(func() (string, error) { return "", errors.New("boom") }, nil); !strings.Contains(got, "skipped") {
		t.Fatalf("unexpected skipped msg: %q", got)
	}
	if got := healDesktopAutostart(func() (string, error) { return "/app/a4sx-mesh", nil }, func(string) (bool, error) {
		return true, nil
	}); got != "autostart self-heal updated" {
		t.Fatalf("unexpected updated msg: %q", got)
	}
	if got := healDesktopAutostart(func() (string, error) { return "/app/a4sx-mesh", nil }, func(string) (bool, error) {
		return false, nil
	}); got != "autostart self-heal unchanged" {
		t.Fatalf("unexpected unchanged msg: %q", got)
	}
	if got := healDesktopAutostart(func() (string, error) { return "/app/a4sx-mesh", nil }, func(string) (bool, error) {
		return false, errors.New("access denied")
	}); !strings.Contains(got, "best-effort error") {
		t.Fatalf("unexpected error msg: %q", got)
	}
}

// TestWaitForPreviousPIDRealProcess10SecondSlowExit spawns a real helper subprocess that stays alive
// for 10 seconds and verifies waitForPreviousPID waits on the real OS handle (exceeding the legacy 3s cap)
// and returns true ONLY AFTER the process has actually exited.
func TestWaitForPreviousPIDRealProcess10SecondSlowExit(t *testing.T) {
	if relaunchWaitTimeout != 60*time.Second {
		t.Fatalf("relaunchWaitTimeout = %v, want 60s", relaunchWaitTimeout)
	}
	cmd := spawnHelperSleepProcess(t, 10*time.Second)
	pid := cmd.Process.Pid
	reaped := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(reaped)
	}()
	t.Cleanup(func() { <-reaped })

	start := time.Now()
	exited := waitForPreviousPID(strconv.Itoa(pid), relaunchWaitTimeout, nil)
	elapsed := time.Since(start)

	if !exited {
		t.Fatalf("waitForPreviousPID returned false (timed out) after %v for 10s helper pid %d", elapsed, pid)
	}
	if elapsed < 9*time.Second {
		t.Fatalf("waitForPreviousPID returned too early (%v < 9s) for 10s helper pid %d", elapsed, pid)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("waitForPreviousPID took too long after 10s helper exit: %v", elapsed)
	}
	<-reaped
	if status.ProcessAlive(pid) {
		t.Fatalf("helper pid %d is still alive after waitForPreviousPID returned", pid)
	}
}

func TestShuttingDownMarkerCoordinationAndTimeoutAlert(t *testing.T) {
	dir := t.TempDir()
	markerPath := shuttingDownMarkerPath(dir, uniqueID)

	// 1. Live shutting-down marker delays startup (even without --relaunch-wait-pid) until PID exits.
	cmd := spawnHelperSleepProcess(t, 700*time.Millisecond)
	pid := cmd.Process.Pid
	reaped := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(reaped)
	}()
	t.Cleanup(func() { <-reaped })
	if err := writeShuttingDownMarker(markerPath, pid, time.Now()); err != nil {
		t.Fatalf("writeShuttingDownMarker: %v", err)
	}
	var alertCalled atomic.Int32
	var waitedPID atomic.Int32
	start := time.Now()
	ok := coordinateStartupWait(startupWaitOpts{
		MarkerPath: markerPath,
		MaxWait:    10 * time.Second,
		MarkerAge:  shuttingDownMarkerMaxAge,
		OnTimeout:  func(title, body string) { alertCalled.Add(1) },
		OnWaited:   func(p int, _ time.Duration) { waitedPID.Store(int32(p)) },
	})
	elapsed := time.Since(start)
	<-reaped
	if !ok {
		t.Fatalf("coordinateStartupWait timed out unexpectedly after %v", elapsed)
	}
	if alertCalled.Load() != 0 {
		t.Fatalf("OnTimeout must not fire when shutting-down PID exits in time")
	}
	if int(waitedPID.Load()) != pid {
		t.Fatalf("expected wait on shutting-down pid %d, got %d", pid, waitedPID.Load())
	}
	if elapsed < 450*time.Millisecond {
		t.Fatalf("expected coordinateStartupWait to wait for live marker pid (%v)", elapsed)
	}

	// 2. Stale/dead-PID marker is ignored immediately.
	if err := writeShuttingDownMarker(markerPath, pid, time.Now()); err != nil {
		t.Fatalf("writeShuttingDownMarker(dead): %v", err)
	}
	startDead := time.Now()
	okDead := coordinateStartupWait(startupWaitOpts{
		MarkerPath: markerPath,
		MaxWait:    5 * time.Second,
		MarkerAge:  shuttingDownMarkerMaxAge,
		OnTimeout:  func(title, body string) { alertCalled.Add(1) },
	})
	if !okDead || alertCalled.Load() != 0 || time.Since(startDead) > 500*time.Millisecond {
		t.Fatalf("dead-PID marker should be ignored immediately: ok=%v alerts=%d elapsed=%v", okDead, alertCalled.Load(), time.Since(startDead))
	}

	// 3. Stale (> 2 min old) marker is ignored immediately even if PID reports alive.
	if err := writeShuttingDownMarker(markerPath, 77777, time.Now().Add(-3*time.Minute)); err != nil {
		t.Fatalf("writeShuttingDownMarker(old): %v", err)
	}
	okOld := coordinateStartupWait(startupWaitOpts{
		MarkerPath: markerPath,
		MaxWait:    5 * time.Second,
		MarkerAge:  shuttingDownMarkerMaxAge,
		AliveFn:    func(int) bool { return true },
		OnTimeout:  func(title, body string) { alertCalled.Add(1) },
	})
	if !okOld || alertCalled.Load() != 0 {
		t.Fatalf("expired (>2m) marker should be ignored immediately: ok=%v alerts=%d", okOld, alertCalled.Load())
	}

	// 4. Hitting timeout invokes visible alert callback with verbatim texts-desktop-restart-1 instead of silent exit.
	slowCmd := spawnHelperSleepProcess(t, 5*time.Second)
	slowPID := slowCmd.Process.Pid
	if err := writeShuttingDownMarker(markerPath, slowPID, time.Now()); err != nil {
		t.Fatalf("writeShuttingDownMarker(slow): %v", err)
	}
	var gotTitle, gotBody string
	okTimeout := coordinateStartupWait(startupWaitOpts{
		MarkerPath: markerPath,
		MaxWait:    250 * time.Millisecond,
		MarkerAge:  shuttingDownMarkerMaxAge,
		GOOS:       "windows",
		OnTimeout: func(title, body string) {
			alertCalled.Add(1)
			gotTitle = title
			gotBody = body
		},
	})
	if okTimeout {
		t.Fatalf("expected coordinateStartupWait to return false on timeout")
	}
	if alertCalled.Load() != 1 {
		t.Fatalf("expected OnTimeout called exactly once, got %d", alertCalled.Load())
	}
	wantTitle, wantBody := restartTimeoutAlertText("windows")
	if gotTitle != wantTitle || gotBody != wantBody {
		t.Fatalf("timeout alert mismatch:\n got: %q / %q\nwant: %q / %q", gotTitle, gotBody, wantTitle, wantBody)
	}

	// 5. removeShuttingDownMarker only removes marker owned by matching PID.
	removeShuttingDownMarker(markerPath, slowPID+1)
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("removeShuttingDownMarker must not delete another PID's marker: %v", err)
	}
	removeShuttingDownMarker(markerPath, slowPID)
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("removeShuttingDownMarker should delete own PID marker, stat err=%v", err)
	}
}

func TestRestartTimeoutAlertTextsVerbatim(t *testing.T) {
	cases := []struct {
		goos      string
		wantTitle string
		wantBody  string
	}{
		{
			goos:      "windows",
			wantTitle: "a4sx Mesh couldn't restart",
			wantBody:  `The old a4sx Mesh is still closing. Wait a moment, then open a4sx Mesh again. If it doesn't open, end "a4sx-mesh.exe" in Task Manager first.`,
		},
		{
			goos:      "darwin",
			wantTitle: "a4sx Mesh couldn't restart",
			wantBody:  `The old a4sx Mesh is still closing. Wait a moment, then open a4sx Mesh again. If it doesn't open, quit "a4sx Mesh" in Activity Monitor first.`,
		},
		{
			goos:      "linux",
			wantTitle: "a4sx Mesh couldn't restart",
			wantBody:  "The old a4sx Mesh is still closing. Wait a moment, then open a4sx Mesh again.",
		},
	}
	for _, tc := range cases {
		title, body := restartTimeoutAlertText(tc.goos)
		if title != tc.wantTitle || body != tc.wantBody {
			t.Errorf("restartTimeoutAlertText(%q) = (%q, %q), want (%q, %q)", tc.goos, title, body, tc.wantTitle, tc.wantBody)
		}
	}
}

func TestRelauncherPreservesWindowVisibilityAcrossRestart(t *testing.T) {
	// 1. Visible window + start_hidden=true -> passes --show and shouldStartHidden returns false.
	var visibleArgs []string
	rVisible := &Relauncher{
		ExecPath:  func() (string, error) { return `/opt/a4sx/a4sx-mesh`, nil },
		ExecSelf:  func(exe string, args []string) error { visibleArgs = append([]string(nil), args...); return nil },
		ExitFunc:  func() {},
		GetPID:    func() int { return 1234 },
		IsVisible: func() bool { return true },
	}
	if err := rVisible.Restart(); err != nil {
		t.Fatalf("visible Restart failed: %v", err)
	}
	if _, hasShow := hasFlagIn(visibleArgs, "--show"); !hasShow {
		t.Fatalf("visible restart must pass --show, got %#v", visibleArgs)
	}
	if _, hasHidden := hasFlagIn(visibleArgs, "--hidden"); hasHidden {
		t.Fatalf("visible restart must not pass --hidden, got %#v", visibleArgs)
	}
	if shouldStartHidden(visibleArgs, uiPrefs{StartHidden: true}, runtime.GOOS) {
		t.Fatalf("shouldStartHidden must return false when relaunched with --show even if start_hidden=true")
	}

	// 2. Hidden tray restart + start_hidden=false -> passes --hidden and stays hidden.
	var hiddenArgs []string
	rHidden := &Relauncher{
		ExecPath:  func() (string, error) { return `/opt/a4sx/a4sx-mesh`, nil },
		ExecSelf:  func(exe string, args []string) error { hiddenArgs = append([]string(nil), args...); return nil },
		ExitFunc:  func() {},
		GetPID:    func() int { return 5678 },
		IsVisible: func() bool { return false },
	}
	if err := rHidden.Restart(); err != nil {
		t.Fatalf("hidden Restart failed: %v", err)
	}
	if _, hasHidden := hasFlagIn(hiddenArgs, "--hidden"); !hasHidden {
		t.Fatalf("hidden tray restart must pass --hidden, got %#v", hiddenArgs)
	}
	if _, hasShow := hasFlagIn(hiddenArgs, "--show"); hasShow {
		t.Fatalf("hidden tray restart must not pass --show, got %#v", hiddenArgs)
	}
	if !shouldStartHidden(hiddenArgs, uiPrefs{StartHidden: false}, runtime.GOOS) {
		t.Fatalf("shouldStartHidden must return true when relaunched from hidden tray")
	}
}

func TestAdversarialCorruptShuttingDownMarkersSafe(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "truncated_json", data: []byte(`{"pid":1234,"started_at_`)},
		{name: "garbage_bytes", data: []byte{0x00, 0xff, 0xfe, 'x', 'y'}},
		{name: "zero_pid", data: []byte(`{"pid":0,"started_at_unix":1700000000}`)},
		{name: "negative_pid", data: []byte(`{"pid":-5,"started_at_unix":1700000000}`)},
		{name: "missing_timestamp", data: []byte(`{"pid":9999}`)},
		{name: "far_future_timestamp", data: []byte(`{"pid":9999,"started_at_unix":` + strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10) + `}`)},
		{name: "oversized_file", data: []byte(strings.Repeat("A", shuttingDownMarkerMaxLen+512))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			var alertCalled atomic.Int32
			ok := coordinateStartupWait(startupWaitOpts{
				MarkerPath: p,
				MaxWait:    2 * time.Second,
				MarkerAge:  shuttingDownMarkerMaxAge,
				AliveFn:    func(int) bool { return true },
				OnTimeout:  func(string, string) { alertCalled.Add(1) },
			})
			if !ok || alertCalled.Load() != 0 {
				t.Fatalf("corrupt marker %s must be treated safely as expired: ok=%v alerts=%d", tc.name, ok, alertCalled.Load())
			}
		})
	}
}

func TestAdversarialConcurrentRestartsSingleFlight(t *testing.T) {
	dir := t.TempDir()
	markerPath := shuttingDownMarkerPath(dir, uniqueID)

	// 1. Two concurrent Restart() calls at once -> only one spawns, no duplicate zombies.
	enteredSpawn := make(chan struct{})
	releaseSpawn := make(chan struct{})
	var spawnCount, beforeCount, exitCount atomic.Int32

	r := &Relauncher{
		ExecPath: func() (string, error) { return `/opt/a4sx/a4sx-mesh`, nil },
		OnBeforeSpawn: func(pid int) {
			beforeCount.Add(1)
			_ = writeShuttingDownMarker(markerPath, pid, time.Now())
		},
		ExecSelf: func(exe string, args []string) error {
			// Verify marker was written BEFORE spawning the replacement.
			if _, ok := readRawShuttingDownMarker(markerPath); !ok {
				t.Errorf("shutting-down marker must be written BEFORE ExecSelf")
			}
			if spawnCount.Add(1) == 1 {
				close(enteredSpawn)
				<-releaseSpawn
			}
			return nil
		},
		ExitFunc: func() { exitCount.Add(1) },
		GetPID:   func() int { return 43210 },
	}

	var wg sync.WaitGroup
	var err1, err2 error
	wg.Add(1)
	go func() {
		defer wg.Done()
		err1 = r.Restart()
	}()
	<-enteredSpawn
	err2 = r.Restart()
	close(releaseSpawn)
	wg.Wait()

	if err1 != nil {
		t.Fatalf("first Restart failed: %v", err1)
	}
	if !errors.Is(err2, ErrRestartInProgress) {
		t.Fatalf("second concurrent Restart = %v, want ErrRestartInProgress", err2)
	}
	// Back-to-back third Restart after success must also be rejected (exit is already scheduled).
	if err3 := r.Restart(); !errors.Is(err3, ErrRestartInProgress) {
		t.Fatalf("back-to-back Restart after success = %v, want ErrRestartInProgress", err3)
	}
	if spawnCount.Load() != 1 || beforeCount.Load() != 1 || exitCount.Load() != 1 {
		t.Fatalf("single-flight violation: spawn=%d before=%d exit=%d", spawnCount.Load(), beforeCount.Load(), exitCount.Load())
	}

	// 2. UI.RestartApp surfaces ErrRestartInProgress as pending without erroring or duplicating.
	ui := newUI(status.Amdx{}, nil, false)
	ui.relauncher = r
	res := ui.RestartApp()
	if res.Status != status.ActionStatusPending || spawnCount.Load() != 1 {
		t.Fatalf("duplicate UI.RestartApp expected pending & spawn=1, got res=%+v spawn=%d", res, spawnCount.Load())
	}

	// 3. Failed ExecSelf rolls back single-flight lock and calls OnSpawnFailed so a retry succeeds.
	var failRollbacks, retrySpawns atomic.Int32
	failFirst := true
	rRetry := &Relauncher{
		ExecPath: func() (string, error) { return `/opt/a4sx/a4sx-mesh`, nil },
		OnBeforeSpawn: func(pid int) {
			_ = writeShuttingDownMarker(markerPath, pid, time.Now())
		},
		OnSpawnFailed: func(pid int) {
			failRollbacks.Add(1)
			removeShuttingDownMarker(markerPath, pid)
		},
		ExecSelf: func(exe string, args []string) error {
			retrySpawns.Add(1)
			if failFirst {
				failFirst = false
				return errors.New("temporary spawn failure")
			}
			return nil
		},
		ExitFunc: func() {},
		GetPID:   func() int { return 54321 },
	}
	if err := rRetry.Restart(); err == nil {
		t.Fatalf("expected first spawn failure")
	}
	if failRollbacks.Load() != 1 {
		t.Fatalf("expected OnSpawnFailed called once, got %d", failRollbacks.Load())
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("marker should be removed on spawn failure, stat err=%v", err)
	}
	if err := rRetry.Restart(); err != nil {
		t.Fatalf("retry Restart after failure should succeed, got %v", err)
	}
	if retrySpawns.Load() != 2 {
		t.Fatalf("expected 2 total spawn attempts (1 failed + 1 retry), got %d", retrySpawns.Load())
	}
}

func TestBuildDarwinRestartTimeoutAlertCommand(t *testing.T) {
	title, body := restartTimeoutAlertText("darwin")
	exe, args := buildDarwinRestartTimeoutAlertCommand(title, body)
	if exe != "/usr/bin/osascript" {
		t.Fatalf("darwin alert exe = %q, want /usr/bin/osascript", exe)
	}
	wantArgs := []string{"-e", darwinRestartTimeoutScript, "--", title, body}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("darwin alert args mismatch:\n got: %#v\nwant: %#v", args, wantArgs)
	}
	script := args[1]
	for _, wantSnippet := range []string{
		"on run argv",
		`display alert (item 1 of argv) message (item 2 of argv) as warning buttons {"OK"} default button "OK"`,
		"end run",
	} {
		if !strings.Contains(script, wantSnippet) {
			t.Errorf("darwin constant AppleScript missing %q: %q", wantSnippet, script)
		}
	}
	if strings.Contains(script, title) || strings.Contains(script, body) {
		t.Fatalf("title/body must NEVER be interpolated into the -e AppleScript: %q", script)
	}

	// Adversarial inputs with quotes, backslashes, newlines, AppleScript injection, and leading dashes:
	// the -e script MUST remain bit-for-bit constant and untrusted inputs stay strictly in positional argv after --.
	evilTitle := `-e "evil" & do shell script "id"` + "\nline2\\path"
	evilBody := "quote 'single' \"double\" \\backslash\\\r\n\" & do shell script \"whoami\" & \""
	exe2, args2 := buildDarwinRestartTimeoutAlertCommand(evilTitle, evilBody)
	if exe2 != "/usr/bin/osascript" {
		t.Fatalf("adversarial darwin alert exe = %q, want /usr/bin/osascript", exe2)
	}
	if len(args2) != 5 || args2[0] != "-e" || args2[1] != darwinRestartTimeoutScript || args2[2] != "--" || args2[3] != evilTitle || args2[4] != evilBody {
		t.Fatalf("adversarial darwin alert args mismatch: %#v", args2)
	}
	if strings.Contains(args2[1], "whoami") || strings.Contains(args2[1], "do shell script") {
		t.Fatalf("adversarial input leaked into -e script: %q", args2[1])
	}
}

func TestBuildLinuxRestartTimeoutAlertCommand(t *testing.T) {
	title, body := restartTimeoutAlertText("linux")

	// 1. zenity preferred when available, with --no-markup and --title=/--text= arg separation (never shell).
	exe, args, ok := buildLinuxRestartTimeoutAlertCommand(title, body, func(name string) (string, error) {
		if name == "zenity" {
			return "/usr/bin/zenity", nil
		}
		return "", errors.New("not found")
	})
	if !ok || exe != "/usr/bin/zenity" {
		t.Fatalf("expected /usr/bin/zenity, got ok=%v exe=%q args=%#v", ok, exe, args)
	}
	wantZenity := []string{"--warning", "--no-markup", "--title=" + title, "--text=" + body}
	if !reflect.DeepEqual(args, wantZenity) {
		t.Fatalf("zenity args = %#v, want %#v", args, wantZenity)
	}

	// 2. kdialog fallback when zenity is absent.
	exeK, argsK, okK := buildLinuxRestartTimeoutAlertCommand(title, body, func(name string) (string, error) {
		if name == "kdialog" {
			return "/usr/bin/kdialog", nil
		}
		return "", errors.New("not found")
	})
	if !okK || exeK != "/usr/bin/kdialog" {
		t.Fatalf("expected /usr/bin/kdialog, got ok=%v exe=%q args=%#v", okK, exeK, argsK)
	}
	wantKDialog := []string{"--title", title, "--sorry", body}
	if !reflect.DeepEqual(argsK, wantKDialog) {
		t.Fatalf("kdialog args = %#v, want %#v", argsK, wantKDialog)
	}

	// 3. Neither installed -> ok=false (falls back cleanly to stderr/log).
	if _, _, okNone := buildLinuxRestartTimeoutAlertCommand(title, body, func(string) (string, error) {
		return "", errors.New("not found")
	}); okNone {
		t.Fatalf("expected ok=false when neither zenity nor kdialog is installed")
	}
}

func TestShuttingDownMarkerScopedBySingleInstanceID(t *testing.T) {
	sharedDir := t.TempDir()
	idDefault := singleInstanceIDForStateHome("", `C:\Users\alice`, "windows")
	idIsolated := singleInstanceIDForStateHome(`C:\Temp\IsolatedSmoke`, `C:\Users\alice`, "windows")
	if idDefault == idIsolated {
		t.Fatalf("expected distinct singleInstanceIDs, both = %q", idDefault)
	}

	markerDefault := shuttingDownMarkerPath(sharedDir, idDefault)
	markerIsolated := shuttingDownMarkerPath(sharedDir, idIsolated)
	if markerDefault == markerIsolated {
		t.Fatalf("distinct singleInstanceIDs produced identical marker path: %q", markerDefault)
	}

	// Write a live shutting-down marker for the default instance.
	if err := writeShuttingDownMarker(markerDefault, 77777, time.Now()); err != nil {
		t.Fatalf("writeShuttingDownMarker(default): %v", err)
	}

	// Isolated instance MUST NOT wait on or collide with the default instance's marker.
	var alertCalled atomic.Int32
	var waited atomic.Int32
	start := time.Now()
	ok := coordinateStartupWait(startupWaitOpts{
		MarkerPath: markerIsolated,
		MaxWait:    5 * time.Second,
		MarkerAge:  shuttingDownMarkerMaxAge,
		AliveFn:    func(int) bool { return true },
		OnTimeout:  func(string, string) { alertCalled.Add(1) },
		OnWaited:   func(int, time.Duration) { waited.Add(1) },
	})
	if !ok || alertCalled.Load() != 0 || waited.Load() != 0 || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("isolated instance must not wait on default instance marker: ok=%v alerts=%d waited=%d elapsed=%v",
			ok, alertCalled.Load(), waited.Load(), time.Since(start))
	}

	// Verify main.go keys shuttingDownMarkerPath by singleInstanceID (instanceID), not hardcoded uniqueID.
	mainSrc, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	if !strings.Contains(string(mainSrc), "shuttingDownMarkerPath(status.A4SX(), instanceID)") {
		t.Fatalf("main.go must pass instanceID (from singleInstanceID()) to shuttingDownMarkerPath")
	}
	if strings.Contains(string(mainSrc), "shuttingDownMarkerPath(status.A4SX(), uniqueID)") {
		t.Fatalf("main.go must not hardcode uniqueID in shuttingDownMarkerPath")
	}
}

func TestRelauncherRefusesMissingOrSymlinkBinaryAndHandlesSpaces(t *testing.T) {
	t.Run("missing_initial_exec_path_fails_closed_without_exiting_or_relaunching_backup", func(t *testing.T) {
		dir := t.TempDir()
		missingCanonical := filepath.Join(dir, "a4sx-mesh.exe")
		backupOld := missingCanonical + ".prev.0123456789abcdef"
		if err := os.WriteFile(backupOld, []byte("old-v1"), 0o700); err != nil {
			t.Fatal(err)
		}

		var spawned, exited atomic.Int32
		r := &Relauncher{
			ExecPath:        func() (string, error) { return backupOld, nil },
			InitialExecPath: missingCanonical,
			GOOS:            "windows",
			ExecSelf:        func(string, []string) error { spawned.Add(1); return nil },
			ExitFunc:        func() { exited.Add(1) },
			GetPID:          func() int { return 5050 },
		}
		if err := r.Restart(); err == nil {
			t.Fatalf("Restart must fail closed when InitialExecPath is missing after a failed swap")
		}
		if spawned.Load() != 0 || exited.Load() != 0 {
			t.Fatalf("failed Restart must never spawn backup or exit current app (spawned=%d exited=%d)", spawned.Load(), exited.Load())
		}
	})

	t.Run("symlink_initial_or_candidate_refused_without_exiting", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real-bin")
		if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "a4sx-mesh")
		if err := os.Symlink(target, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on this Windows host: %v", err)
			}
			t.Fatal(err)
		}

		var spawned, exited atomic.Int32
		r1 := &Relauncher{
			ExecPath:        func() (string, error) { return target, nil },
			InitialExecPath: link,
			GOOS:            "linux",
			ExecSelf:        func(string, []string) error { spawned.Add(1); return nil },
			ExitFunc:        func() { exited.Add(1) },
			GetPID:          func() int { return 6060 },
		}
		if err := r1.Restart(); err == nil {
			t.Fatalf("Restart must refuse symlink InitialExecPath")
		}
		r2 := &Relauncher{
			ExecPath: func() (string, error) { return link, nil },
			GOOS:     "linux",
			ExecSelf: func(string, []string) error { spawned.Add(1); return nil },
			ExitFunc: func() { exited.Add(1) },
			GetPID:   func() int { return 6061 },
		}
		if err := r2.Restart(); err == nil {
			t.Fatalf("Restart must refuse symlink candidate ExecPath")
		}
		if spawned.Load() != 0 || exited.Load() != 0 {
			t.Fatalf("symlink refusal must never spawn or exit (spawned=%d exited=%d)", spawned.Load(), exited.Load())
		}
	})

	t.Run("paths_with_spaces_preserved_across_windows_darwin_linux", func(t *testing.T) {
		spaceDir := filepath.Join(t.TempDir(), "Program Files", "a4sx Mesh App")
		if err := os.MkdirAll(spaceDir, 0o700); err != nil {
			t.Fatal(err)
		}
		winExe := filepath.Join(spaceDir, "a4sx-mesh.exe")
		if err := os.WriteFile(winExe, []byte("MZ-v2"), 0o700); err != nil {
			t.Fatal(err)
		}
		var gotExe string
		var gotArgs []string
		r := &Relauncher{
			ExecPath:        func() (string, error) { return winExe + ".old.0123456789abcdef", nil },
			InitialExecPath: winExe,
			GOOS:            "windows",
			Flags:           RelaunchFlags{A4SXBin: filepath.Join(spaceDir, "a4sx.exe")},
			ExecSelf: func(exe string, args []string) error {
				gotExe = exe
				gotArgs = append([]string(nil), args...)
				return nil
			},
			ExitFunc: func() {},
			GetPID:   func() int { return 7070 },
		}
		if err := r.Restart(); err != nil {
			t.Fatalf("Restart with spaces in Windows path failed: %v", err)
		}
		if gotExe != winExe {
			t.Fatalf("gotExe = %q, want %q", gotExe, winExe)
		}
		wantBin := filepath.Join(spaceDir, "a4sx.exe")
		if len(gotArgs) < 2 || gotArgs[0] != "--a4sx-bin" || gotArgs[1] != wantBin {
			t.Fatalf("spaces in --a4sx-bin arg not preserved: %#v", gotArgs)
		}
	})
}
