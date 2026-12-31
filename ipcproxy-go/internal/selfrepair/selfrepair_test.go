package selfrepair

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func assertSingleClearSentence(t *testing.T, faultID int, notice string) {
	t.Helper()
	trimmed := strings.TrimSpace(notice)
	if trimmed == "" {
		t.Fatalf("fault #%d: expected non-empty single-sentence notice, got empty", faultID)
	}
	if strings.Contains(trimmed, "\n") {
		t.Fatalf("fault #%d: notice must be a single line/sentence, got %q", faultID, trimmed)
	}
	if !strings.HasSuffix(trimmed, ".") {
		t.Fatalf("fault #%d: notice must end with a period, got %q", faultID, trimmed)
	}
	// Strip known dotted tokens (domains/filenames) before counting sentence-ending periods.
	sanitized := trimmed
	for _, tok := range []string{"session-exchange.com", "cells.json", "install-manifest.json"} {
		sanitized = strings.ReplaceAll(sanitized, tok, "TOKEN")
	}
	if strings.Count(sanitized, ".") != 1 {
		t.Fatalf("fault #%d: expected exactly ONE sentence, got %q", faultID, trimmed)
	}
}

func TestK2SelfRepair20FaultsMatrix(t *testing.T) {
	// Ensure default-ON behavior (unset env var).
	t.Setenv(EnvSelfRepair, "")
	if !Enabled() {
		t.Fatal("A4SX_SELF_REPAIR must default to ON when unset")
	}

	// Prepare real filesystem fixtures for auto-healable faults (#9, #16, #18).
	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(stateDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staleLock := filepath.Join(stateDir, "stale.run.lock")
	if err := os.WriteFile(staleLock, []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reconnected := false
	deadPID := func(int) bool { return false }

	type matrixCase struct {
		id         int
		code       string
		wantHealed bool
		wantSilent bool
		opts       FaultEvalOptions
	}

	cases := []matrixCase{
		{1, "auth_expired", false, false, FaultEvalOptions{}},
		{2, "webview2_missing", false, false, FaultEvalOptions{}},
		{3, "webview2_unsupported", false, false, FaultEvalOptions{}},
		{4, "firewall_timeout", false, false, FaultEvalOptions{}},
		{5, "proxy_auth_required", false, false, FaultEvalOptions{}},
		{6, "tls_error", false, false, FaultEvalOptions{}},
		{7, "missing_cli", false, false, FaultEvalOptions{}},
		{8, "corrupt_cells_json", false, false, FaultEvalOptions{}},
		{9, "port_in_use", true, true, FaultEvalOptions{StateDir: stateDir, ConfigDir: cfgDir, PIDAlive: deadPID}},
		{10, "opencode_outdated_or_no_plugin", false, false, FaultEvalOptions{}},
		{11, "wake_brake_active", false, false, FaultEvalOptions{}},
		{12, "disk_full", false, false, FaultEvalOptions{}},
		{13, "corrupt_manifest", false, false, FaultEvalOptions{}},
		{14, "clock_skew", false, false, FaultEvalOptions{}},
		{15, "space_non_ascii_username", true, true, FaultEvalOptions{}},
		{16, "folder_permissions_broken", true, runtime.GOOS == "windows", FaultEvalOptions{StateDir: stateDir, ConfigDir: cfgDir}},
		{17, "autostart_or_watchdog_off", false, false, FaultEvalOptions{}},
		{18, "crash_loop", true, true, FaultEvalOptions{
			StateDir:   stateDir,
			InstanceID: "ins_active01",
			ReconnectFn: func() error {
				reconnected = true
				return nil
			},
		}},
		{19, "rollback_notice_active", true, true, FaultEvalOptions{}},
		{20, "push_env_missing", false, false, FaultEvalOptions{}},
	}

	if len(cases) != 20 {
		t.Fatalf("matrix must cover all 20 faults, got %d", len(cases))
	}

	healedCount := 0
	unhealableCount := 0
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			out := EvaluateFault(tc.id, tc.opts)
			if out.FaultID != tc.id || out.Code != tc.code {
				t.Fatalf("got (%d, %q), want (%d, %q)", out.FaultID, out.Code, tc.id, tc.code)
			}
			if out.Healed != tc.wantHealed {
				t.Fatalf("fault #%d (%s): Healed=%v, want %v (action=%q notice=%q)", tc.id, tc.code, out.Healed, tc.wantHealed, out.Action, out.Notice)
			}
			if out.Silent != tc.wantSilent {
				t.Fatalf("fault #%d (%s): Silent=%v, want %v", tc.id, tc.code, out.Silent, tc.wantSilent)
			}
			if tc.wantHealed {
				healedCount++
				if tc.wantSilent && out.Notice != "" {
					t.Fatalf("fault #%d (%s): silent healed fault must have empty Notice, got %q", tc.id, tc.code, out.Notice)
				}
				if !tc.wantSilent {
					assertSingleClearSentence(t, tc.id, out.Notice)
				}
			} else {
				unhealableCount++
				assertSingleClearSentence(t, tc.id, out.Notice)
			}
		})
	}

	if healedCount != 5 || unhealableCount != 15 {
		t.Fatalf("matrix counts: healed=%d unhealable=%d, want healed=5 unhealable=15", healedCount, unhealableCount)
	}
	if !reconnected {
		t.Fatal("expected fault #18 active dropped link to reconnect silently")
	}
	if _, err := os.Stat(staleLock); !os.IsNotExist(err) {
		t.Fatalf("expected stale dead-PID lock %s to be cleaned during fault #9 heal", staleLock)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("expected stateDir permissions tightened to 0700, got %04o", fi.Mode().Perm())
		}
	}
}

func TestK2NeverDeletesUserFilesKeysOrSignIn(t *testing.T) {
	t.Setenv(EnvSelfRepair, "")

	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	keysDir := filepath.Join(stateDir, "keys")
	runDir := filepath.Join(stateDir, "run")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Protected user files, keys, sign-in, 0-byte flock anchor, live-PID lock, OS-held lock.
	protected := map[string][]byte{
		filepath.Join(stateDir, "cells.json"):            []byte(`{"cells":["alpha"]}`),
		filepath.Join(stateDir, "config.json"):           []byte(`{"base":"https://session-exchange.com"}`),
		filepath.Join(stateDir, "install-manifest.json"): []byte(`{"version":"1.0.7"}`),
		filepath.Join(stateDir, "bindings.json"):         []byte(`{"b":1}`),
		filepath.Join(stateDir, "session"):               []byte("secret-session-token"),
		filepath.Join(stateDir, "signin.json"):           []byte(`{"token":"secret"}`),
		filepath.Join(stateDir, "notes.txt"):             []byte("user notes"),
		filepath.Join(keysDir, "cell.key"):               []byte("PRIVATE KEY MATERIAL"),
		filepath.Join(keysDir, "cell.pem"):               []byte("PEM MATERIAL"),
		filepath.Join(keysDir, "weird.lock"):             []byte("999999\n"), // inside keys/ -> NEVER touched!
		filepath.Join(cfgDir, "stale-in-cfg.lock"):       []byte("999999\n"), // configDir -> NEVER deleted!
		filepath.Join(stateDir, "attach.lock"):           []byte(""),         // 0-byte flock anchor -> NEVER deleted!
		filepath.Join(stateDir, "live.run.lock"):         []byte(strconv.Itoa(os.Getpid()) + "\n"),
		filepath.Join(stateDir, "live.pid"):              []byte(strconv.Itoa(os.Getpid()) + "\n"),
		filepath.Join(stateDir, "fresh.tmp"):             []byte("in-flight write"),
	}
	for p, content := range protected {
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	// OS-locked file even with a dead PID inside -> must NOT be removed while OS lock is held.
	heldLockPath := filepath.Join(stateDir, "held.lock")
	if err := os.WriteFile(heldLockPath, []byte("999998\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	heldFile, err := pf.OpenNoFollow(heldLockPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := pf.LockNB(heldFile.Fd()); err != nil {
		_ = heldFile.Close()
		t.Fatalf("LockNB heldLock: %v", err)
	}
	protected[heldLockPath] = []byte("999998\n")

	// Clearly stale artifacts that SHOULD be cleaned silently.
	staleLock := filepath.Join(runDir, "dead-proxy.lock")
	staleJSONLock := filepath.Join(runDir, "dead-json.lock")
	stalePID := filepath.Join(runDir, "dead-proxy.pid")
	staleTmp := filepath.Join(runDir, "orphan-write.tmp")
	for _, f := range []struct {
		p string
		b []byte
	}{
		{staleLock, []byte("999991\n")},
		{staleJSONLock, []byte(`{"pid":999992}`)},
		{stalePID, []byte("999993\n")},
		{staleTmp, []byte("old temp")},
	} {
		if err := os.WriteFile(f.p, f.b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-30 * time.Minute)
	if err := os.Chtimes(staleTmp, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Live and dead Unix sockets on Unix platforms.
	var liveSockPath, deadSockPath string
	if runtime.GOOS != "windows" {
		// Use short temp dir for Unix socket path length limits on macOS/Linux.
		sockDir, err := os.MkdirTemp("", "a4sx-k2-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(sockDir)
		// Create a symlink-free state subdir? Use runDir directly if short enough.
		if len(filepath.Join(runDir, "dead.sock")) < 95 {
			liveSockPath = filepath.Join(runDir, "live.sock")
			deadSockPath = filepath.Join(runDir, "dead.sock")
			lnLive, err := net.Listen("unix", liveSockPath)
			if err != nil {
				t.Fatalf("listen live sock: %v", err)
			}
			defer lnLive.Close()

			lnDead, err := net.Listen("unix", deadSockPath)
			if err != nil {
				t.Fatalf("listen dead sock: %v", err)
			}
			// Unlink-free close: SetUnlinkOnClose(false) leaves a stale socket on disk.
			if uln, ok := lnDead.(*net.UnixListener); ok {
				uln.SetUnlinkOnClose(false)
			}
			_ = lnDead.Close()
		}
	}

	curPID := os.Getpid()
	rep := CleanStaleArtifacts(Options{
		StateDir:  stateDir,
		ConfigDir: cfgDir,
		PIDAlive: func(pid int) bool {
			return pid == curPID
		},
	})
	// Release OS lock before reading back held.lock on Windows (mandatory LockFileEx).
	if err := heldFile.Close(); err != nil {
		t.Fatal(err)
	}

	if rep.Disabled {
		t.Fatal("expected self-repair enabled")
	}

	// Every protected file MUST still exist with identical contents!
	for p, want := range protected {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("INVARIANT VIOLATION: protected user file was deleted or unreadable: %s (%v)", p, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("INVARIANT VIOLATION: protected user file was modified: %s", p)
		}
	}
	if liveSockPath != "" {
		if _, err := os.Lstat(liveSockPath); err != nil {
			t.Fatalf("INVARIANT VIOLATION: live Unix socket was deleted: %v", err)
		}
	}

	// Stale artifacts MUST be cleaned!
	for _, p := range []string{staleLock, staleJSONLock, stalePID, staleTmp} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected stale artifact %s to be removed, err=%v", p, err)
		}
	}
	if deadSockPath != "" {
		if _, err := os.Lstat(deadSockPath); !os.IsNotExist(err) {
			t.Fatalf("expected stale dead Unix socket %s to be removed, err=%v", deadSockPath, err)
		}
	}
	if len(rep.StaleLocksRemoved) != 2 || len(rep.StalePIDsRemoved) != 1 || len(rep.StaleTempsRemoved) != 1 {
		t.Fatalf("unexpected removal counts: locks=%v pids=%v temps=%v", rep.StaleLocksRemoved, rep.StalePIDsRemoved, rep.StaleTempsRemoved)
	}
}

func TestK2NeverStartsStoppedCell(t *testing.T) {
	t.Setenv(EnvSelfRepair, "")
	stateDir := t.TempDir()

	// Case 1: attach/<id>/stopped sentinel.
	attachStopDir := filepath.Join(stateDir, "attach", "ins_stopped_attach")
	if err := os.MkdirAll(attachStopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	attachStopFile := filepath.Join(attachStopDir, "stopped")
	if err := os.WriteFile(attachStopFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 2: cells/<id>/stopped sentinel.
	cellsStopDir := filepath.Join(stateDir, "cells", "ins_stopped_cells")
	if err := os.MkdirAll(cellsStopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cellsStopFile := filepath.Join(cellsStopDir, "stopped")
	if err := os.WriteFile(cellsStopFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	reconnect := func() error {
		calls++
		return nil
	}

	// Case 1
	out1 := HealDroppedLink(stateDir, "ins_stopped_attach", false, reconnect)
	if out1.Healed || !out1.SkippedStoppedByUser || !out1.Silent || out1.Notice != "" {
		t.Fatalf("Case 1 (attach stopped): unexpected outcome %+v", out1)
	}
	// Case 2
	out2 := EvaluateFault(18, FaultEvalOptions{
		StateDir:    stateDir,
		InstanceID:  "ins_stopped_cells",
		ReconnectFn: reconnect,
	})
	if out2.Healed || !out2.SkippedStoppedByUser || !out2.Silent || out2.Notice != "" {
		t.Fatalf("Case 2 (cells stopped): unexpected outcome %+v", out2)
	}
	// Case 3: explicit StoppedByUser flag without sentinel file.
	out3 := HealDroppedLink(stateDir, "ins_stopped_flag", true, reconnect)
	if out3.Healed || !out3.SkippedStoppedByUser || !out3.Silent || out3.Notice != "" {
		t.Fatalf("Case 3 (flag stopped): unexpected outcome %+v", out3)
	}

	if calls != 0 {
		t.Fatalf("INVARIANT VIOLATION: reconnect called %d times for user-stopped cells, want 0", calls)
	}
	// Stopped sentinels MUST still exist (never cleared by self-repair).
	for _, p := range []string{attachStopFile, cellsStopFile} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("INVARIANT VIOLATION: stopped sentinel %s was removed: %v", p, err)
		}
	}
}

func TestK2DisabledByEnvZero(t *testing.T) {
	for _, offVal := range []string{"0", "false", "no", "off", " OFF "} {
		t.Run("off_"+strings.TrimSpace(offVal), func(t *testing.T) {
			t.Setenv(EnvSelfRepair, offVal)
			if Enabled() {
				t.Fatalf("Enabled() = true for %s=%q, want false", EnvSelfRepair, offVal)
			}

			stateDir := t.TempDir()
			staleLock := filepath.Join(stateDir, "dead.lock")
			if err := os.WriteFile(staleLock, []byte("999999\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			rep := CleanStaleArtifacts(Options{
				StateDir: stateDir,
				PIDAlive: func(int) bool { return false },
			})
			if !rep.Disabled {
				t.Fatal("expected Report.Disabled=true")
			}
			if _, err := os.Stat(staleLock); err != nil {
				t.Fatalf("A4SX_SELF_REPAIR=%q must not touch staleLock: %v", offVal, err)
			}

			called := false
			out := HealDroppedLink(stateDir, "ins_active", false, func() error {
				called = true
				return nil
			})
			if called || out.Healed || !out.Silent || out.Action != "disabled" {
				t.Fatalf("expected disabled no-op, got called=%v out=%+v", called, out)
			}
		})
	}

	for _, onVal := range []string{"", "1", "true", "yes", "on"} {
		t.Run("on_"+onVal, func(t *testing.T) {
			t.Setenv(EnvSelfRepair, onVal)
			if !Enabled() {
				t.Fatalf("Enabled() = false for %s=%q, want true", EnvSelfRepair, onVal)
			}
		})
	}
}

func TestK2RefusesSymlinkAndUnhealableFallback(t *testing.T) {
	t.Setenv(EnvSelfRepair, "")

	stateDir := t.TempDir()
	// Simulate foreign-owned or symlink failure from TightenTree -> fault #16 becomes unhealable with 1 clear sentence.
	out := EvaluateFault(16, FaultEvalOptions{
		StateDir: stateDir,
		TightenTree: func(string) error {
			return errors.New("foreign_owner: directory owned by another user")
		},
	})
	if out.Healed || out.Silent {
		t.Fatalf("expected unhealable outcome on foreign_owner, got %+v", out)
	}
	assertSingleClearSentence(t, 16, out.Notice)

	// Failing reconnect on active cell -> fault #18 falls back to 1 clear sentence.
	out18 := HealDroppedLink(stateDir, "ins_active_fail", false, func() error {
		return errors.New("connection refused")
	})
	if out18.Healed || out18.Silent {
		t.Fatalf("expected unhealable outcome on reconnect failure, got %+v", out18)
	}
	assertSingleClearSentence(t, 18, out18.Notice)
}

func TestIsCellStoppedRejectsWindowsColonPaths(t *testing.T) {
	stateDir := t.TempDir()
	for _, badID := range []string{"ins:stream", "C:ins", `ins\sub`, "ins/sub", ".", "..", ""} {
		if IsCellStopped(stateDir, badID) {
			t.Fatalf("IsCellStopped(%q) = true, want false", badID)
		}
	}
	// Valid stopped cell still returns true.
	stopDir := filepath.Join(stateDir, "cells", "ins_valid")
	if err := os.MkdirAll(stopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stopDir, "stopped"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsCellStopped(stateDir, "ins_valid") {
		t.Fatal("IsCellStopped(ins_valid) = false, want true")
	}
}

func TestEvaluateFault16RefusesNonDirectory(t *testing.T) {
	t.Setenv(EnvSelfRepair, "")
	dir := t.TempDir()
	regFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(regFile, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	out := EvaluateFault(16, FaultEvalOptions{
		StateDir: regFile,
		TightenTree: func(string) error {
			called = true
			return nil
		},
	})
	if called {
		t.Fatal("TightenTree must NOT be called on a non-directory path")
	}
	if out.Healed || out.Silent {
		t.Fatalf("expected unhealable outcome on non-directory, got %+v", out)
	}
	assertSingleClearSentence(t, 16, out.Notice)
}

func TestReadNoFollowBoundedBounds(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pid")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNoFollowBounded(empty, 64); err == nil {
		t.Fatal("expected error for empty file")
	}
	oversized := filepath.Join(dir, "big.pid")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("1"), 65), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNoFollowBounded(oversized, 64); err == nil {
		t.Fatal("expected error for oversized file")
	}
	if _, err := readNoFollowBounded(dir, 64); err == nil {
		t.Fatal("expected error for directory")
	}
	good := filepath.Join(dir, "good.pid")
	if err := os.WriteFile(good, []byte("12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readNoFollowBounded(good, 64)
	if err != nil || string(got) != "12345\n" {
		t.Fatalf("readNoFollowBounded(good) = (%q, %v), want (\"12345\\n\", nil)", got, err)
	}
}

func TestHealQuietNeverTightensAgentHostOrCellStateDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits only")
	}
	t.Setenv(EnvSelfRepair, "")
	root := t.TempDir()
	stateDir := filepath.Join(root, "state", "a4sx")
	cfgDir := filepath.Join(root, "config", "a4sx")
	ahDir := filepath.Join(stateDir, "agent-host")
	cellDir := filepath.Join(stateDir, "cells", "ins_01")
	for _, d := range []string{stateDir, cfgDir, ahDir, cellDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	staleLock := filepath.Join(stateDir, "dead.run.lock")
	if err := os.WriteFile(staleLock, []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := CleanStaleArtifacts(Options{
		StateDir:  stateDir,
		ConfigDir: cfgDir,
		PIDAlive:  func(int) bool { return false },
	})
	if len(rep.DirsTightened) != 0 {
		t.Fatalf("CleanStaleArtifacts must not silently tighten dirs, got %v", rep.DirsTightened)
	}
	if _, err := os.Stat(staleLock); !os.IsNotExist(err) {
		t.Fatalf("expected stale dead-PID lock to be removed")
	}
	for _, d := range []string{stateDir, cfgDir, ahDir, cellDir} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode became %04o during HealQuiet/CleanStaleArtifacts, want 0755", d, fi.Mode().Perm())
		}
	}
}
