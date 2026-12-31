package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

type syncFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newSyncFakeClock() *syncFakeClock {
	return &syncFakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
}

func (c *syncFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *syncFakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

type fourBinFixture struct {
	root        string
	installDir  string
	journalPath string
	lockPath    string
	configPath  string
	prevToken   string
	names       []string
	prevBytes   map[string][]byte
	newBytes    map[string][]byte
	prevSHA     map[string]string
	targetSHA   map[string]string
	entries     []updatejournal.FileEntry
}

func buildMiniProbeExecutable(t *testing.T, exitCode int, tag string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	goMod := "module miniprobe\n\ngo 1.21\n"
	src := `package main

import "os"

var tag = "` + tag + `"

func main() {
	_ = tag
	os.Exit(` + itoaSimple(exitCode) + `)
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	outName := "probe"
	if runtime.GOOS == "windows" {
		outName += ".exe"
	}
	outPath := filepath.Join(srcDir, outName)
	cmd := exec.Command("go", "build", "-trimpath", "-o", outPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build mini probe executable: %v\n%s", err, string(out))
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func setupFourBinaryDesktopFixture(t *testing.T, mainPrev, mainNew []byte, maxAttempts int, verifyWindow time.Duration) *fourBinFixture {
	t.Helper()
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	orchDir := filepath.Join(root, "orchestrator")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(orchDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	names := []string{
		"a4sx-mesh" + ext,
		"a4sx" + ext,
		"a4sx-ipc-proxy" + ext,
		"a4sx-watchdog" + ext,
	}
	tok := "0123456789abcdef"

	fx := &fourBinFixture{
		root:        root,
		installDir:  installDir,
		journalPath: filepath.Join(orchDir, "update-state.json"),
		lockPath:    filepath.Join(orchDir, "orchestrator.lock"),
		configPath:  filepath.Join(orchDir, "host-manifest.json"),
		prevToken:   tok,
		names:       names,
		prevBytes:   make(map[string][]byte, len(names)),
		newBytes:    make(map[string][]byte, len(names)),
		prevSHA:     make(map[string]string, len(names)),
		targetSHA:   make(map[string]string, len(names)),
	}

	for i, name := range names {
		var pBytes, nBytes []byte
		if i == 0 && len(mainPrev) > 0 && len(mainNew) > 0 {
			pBytes = mainPrev
			nBytes = mainNew
		} else {
			pBytes = []byte("prev-binary-0.1.5-" + name + "\n")
			nBytes = []byte("new-binary-0.1.6-" + name + "\n")
		}
		fx.prevBytes[name] = pBytes
		fx.newBytes[name] = nBytes

		prevPath := filepath.Join(installDir, name+".prev."+tok)
		livePath := filepath.Join(installDir, name)
		if err := os.WriteFile(prevPath, pBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(livePath, nBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		pHash, err := updatejournal.HashFileNoFollow(prevPath)
		if err != nil {
			t.Fatal(err)
		}
		nHash, err := updatejournal.HashFileNoFollow(livePath)
		if err != nil {
			t.Fatal(err)
		}
		fx.prevSHA[name] = pHash
		fx.targetSHA[name] = nHash
		fx.entries = append(fx.entries, updatejournal.FileEntry{
			RelPath:      name,
			PrevRelPath:  name + ".prev." + tok,
			PrevSHA256:   pHash,
			TargetSHA256: nHash,
		})
	}

	// Write explicit 0-cell host-manifest.json.
	manifestDoc := map[string]any{
		"v":                  1,
		"install_dir":        installDir,
		"journal_path":       fx.journalPath,
		"lock_path":          fx.lockPath,
		"probe_interval_sec": 1,
		"required_soak_sec":  2,
		"targets":            []any{},
	}
	rawManifest, err := json.MarshalIndent(manifestDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.configPath, append(rawManifest, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   fx.journalPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    fx.installDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		Files:         fx.entries,
		MaxAttempts:   maxAttempts,
		VerifyWindow:  verifyWindow,
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	return fx
}

func assertAllLiveHashes(t *testing.T, fx *fourBinFixture, want map[string]string) {
	t.Helper()
	for _, name := range fx.names {
		livePath := filepath.Join(fx.installDir, name)
		got, err := updatejournal.HashFileNoFollow(livePath)
		if err != nil {
			t.Fatalf("hash live %s: %v", name, err)
		}
		if got != want[name] {
			t.Fatalf("live %s sha256 = %s, want %s", name, got, want[name])
		}
	}
}

func TestV2JournalSwitchOffPreservesV1Behavior(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "")

	fx := setupFourBinaryDesktopFixture(t, nil, nil, 3, 90*time.Second)
	v2Path := updatejournal.V2Path(fx.journalPath)
	v2Before, err := os.ReadFile(v2Path)
	if err != nil {
		t.Fatalf("read initial v2: %v", err)
	}

	// With switch OFF and autostart disabled, RunHost MUST return early with zero v2 mutations.
	res, err := RunHost(HostRunOptions{
		ConfigPath:            fx.configPath,
		ExplicitConfig:        false,
		LockPath:              fx.lockPath,
		JournalPath:           fx.journalPath,
		MachineAutostartCheck: func(string) bool { return false },
		LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
			t.Fatal("LocalHealthCheck must not run when A4SX_ROLLBACK_JOURNAL is unset")
			return LocalHealthFailed
		},
	})
	if err != nil {
		t.Fatalf("RunHost: %v", err)
	}
	if !res.AutostartDisabled || res.RolledBack {
		t.Fatalf("unexpected RunHost result with switch off: %+v", res)
	}

	v2After, err := os.ReadFile(v2Path)
	if err != nil {
		t.Fatalf("read v2 after: %v", err)
	}
	if !bytes.Equal(v2Before, v2After) {
		t.Fatal("update-state-v2.json was modified while A4SX_ROLLBACK_JOURNAL was unset")
	}
	assertAllLiveHashes(t, fx, fx.targetSHA)
}

func TestV2JournalBrokenDesktopRollsBackAll4Binaries(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	goodBin := buildMiniProbeExecutable(t, 0, "v0.1.5-good")
	crashBin := buildMiniProbeExecutable(t, 42, "v0.1.6-crash")
	fx := setupFourBinaryDesktopFixture(t, goodBin, crashBin, 3, 90*time.Second)

	clk := newSyncFakeClock()
	tickCh := make(chan time.Time)
	done := make(chan struct{})

	var (
		res *HostRunResult
		err error
	)
	go func() {
		defer close(done)
		res, err = RunHost(HostRunOptions{
			ConfigPath:     fx.configPath,
			ExplicitConfig: true,
			Now:            clk.Now,
			TickCh:         tickCh,
		})
	}()

	// Initial Step (attempt 1) + 3 ticks (attempts 2, 3, 4 > 3 -> rollback).
	for i := 0; i < 3; i++ {
		now := clk.Advance(time.Second)
		select {
		case tickCh <- now:
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out sending tick %d", i+1)
		}
	}

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("RunHost did not exit after rollback")
	}
	if err != nil {
		t.Fatalf("RunHost error: %v", err)
	}
	if !res.RolledBack {
		t.Fatalf("expected RolledBack=true, got %+v", res)
	}

	// All 4 binaries must match exact pre-swap PrevSHA256.
	assertAllLiveHashes(t, fx, fx.prevSHA)

	// Both v1 and v2 journals must record state="rolled_back" and "0.1.6" in bad_versions.
	v1, err := LoadJournal(fx.journalPath)
	if err != nil {
		t.Fatalf("LoadJournal v1: %v", err)
	}
	if v1.State != StateRolledBack || !v1.HasBadVersion("0.1.6") {
		t.Fatalf("v1 journal = %+v, want rolled_back with 0.1.6 in bad_versions", v1)
	}
	v2, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatalf("updatejournal.Load v2: %v", err)
	}
	if v2.State != updatejournal.StateRolledBack || !v2.HasBadVersion("0.1.6") {
		t.Fatalf("v2 journal = %+v, want rolled_back with 0.1.6 in bad_versions", v2)
	}
	if v2.Attempts != 4 {
		t.Fatalf("expected 4 failed attempts (> max_attempts=3), got %d", v2.Attempts)
	}
}

func TestV2JournalNetworkOutageCommitsLocallyAndCleansPrevBackups(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	t.Setenv("A4SX_REGISTRY_URL", "http://127.0.0.1:1")

	prevBin := buildMiniProbeExecutable(t, 0, "v0.1.5-prev")
	healthyBin := buildMiniProbeExecutable(t, 0, "v0.1.6-healthy-offline")
	fx := setupFourBinaryDesktopFixture(t, prevBin, healthyBin, 3, 90*time.Second)

	clk := newSyncFakeClock()
	tickCh := make(chan time.Time)
	done := make(chan struct{})

	var (
		res *HostRunResult
		err error
	)
	go func() {
		defer close(done)
		res, err = RunHost(HostRunOptions{
			ConfigPath:     fx.configPath,
			ExplicitConfig: true,
			Now:            clk.Now,
			TickCh:         tickCh,
		})
	}()

	// Step 0 starts soak; Step 1 (+1s); Step 2 (+2s >= required_soak_sec=2) commits and exits.
	for i := 0; i < 3; i++ {
		now := clk.Advance(time.Second)
		select {
		case tickCh <- now:
		case <-done:
			break
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out sending tick %d", i+1)
		}
	}

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("RunHost did not exit after commit")
	}
	if err != nil {
		t.Fatalf("RunHost error: %v", err)
	}
	if res.RolledBack {
		t.Fatalf("healthy offline update must NOT roll back: %+v", res)
	}

	// All 4 binaries must remain on v0.1.6.
	assertAllLiveHashes(t, fx, fx.targetSHA)

	// Both v1 and v2 journals must be committed with empty bad_versions.
	v1, err := LoadJournal(fx.journalPath)
	if err != nil {
		t.Fatalf("LoadJournal v1: %v", err)
	}
	if v1.State != StateCommitted || len(v1.BadVersions) != 0 {
		t.Fatalf("v1 journal = %+v, want committed with empty bad_versions", v1)
	}
	v2, err := updatejournal.Load(fx.journalPath)
	if err != nil {
		t.Fatalf("updatejournal.Load v2: %v", err)
	}
	if v2.State != updatejournal.StateCommitted || len(v2.BadVersions) != 0 {
		t.Fatalf("v2 journal = %+v, want committed with empty bad_versions", v2)
	}

	// All .prev.<16-hex> backup files must be cleaned up.
	for _, f := range fx.entries {
		prevPath := filepath.Join(fx.installDir, f.PrevRelPath)
		if _, err := os.Lstat(prevPath); !os.IsNotExist(err) {
			t.Fatalf("expected backup %s to be deleted after commit, lstat err=%v", f.PrevRelPath, err)
		}
	}
}

func TestV2JournalCleanCancelNotCountedAsFailedStart(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	fx := setupFourBinaryDesktopFixture(t, nil, nil, 3, 90*time.Second)

	clk := newFakeClock()
	sup := NewSupervisor(SupervisorConfig{
		Now:            clk.Now,
		JournalPath:    fx.journalPath,
		InstallDir:     fx.installDir,
		V2JournalStore: &updatejournal.Store{Now: clk.Now},
		RequiredSoak:   2 * time.Second,
	})

	// Simulate canceled parent context (user sign-out / normal shutdown / reboot).
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	sup.stepV2Journal(canceledCtx, mustLoadV2(t, fx.journalPath))

	v2 := mustLoadV2(t, fx.journalPath)
	if v2.State != updatejournal.StatePendingVerify {
		t.Fatalf("state=%q, want pending_verify", v2.State)
	}
	if v2.Attempts != 0 {
		t.Fatalf("clean cancel incremented attempts to %d, want 0", v2.Attempts)
	}
}

func TestV2JournalSleepSafeMonotonicVerifyWindowTimeout(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	fx := setupFourBinaryDesktopFixture(t, nil, nil, 3, 90*time.Second)

	clk := newFakeClock()
	sup := NewSupervisor(SupervisorConfig{
		Now:            clk.Now,
		JournalPath:    fx.journalPath,
		InstallDir:     fx.installDir,
		V2JournalStore: &updatejournal.Store{Now: clk.Now},
		RequiredSoak:   10 * time.Second,
		LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
			return LocalHealthPending // hung startup: neither healthy nor exited with error
		},
		ExitOnV2Rollback: true,
	})

	// Tick 0 (t=0): initializes monotonic tracker.
	sup.Step(context.Background())
	v2 := mustLoadV2(t, fx.journalPath)
	if v2.State != updatejournal.StatePendingVerify || v2.ActiveVerifySec != 0 {
		t.Fatalf("after tick 0: state=%q active=%.3f", v2.State, v2.ActiveVerifySec)
	}

	// Simulate 10-minute laptop sleep jump -> clamped to MaxActiveTickDelta (15s), MUST NOT roll back!
	clk.Advance(10 * time.Minute)
	sup.Step(context.Background())
	v2 = mustLoadV2(t, fx.journalPath)
	if v2.State != updatejournal.StatePendingVerify {
		t.Fatalf("10-min sleep jump falsely triggered state=%q", v2.State)
	}
	if v2.ActiveVerifySec != 15.0 {
		t.Fatalf("ActiveVerifySec after 10m sleep = %.3f, want 15.0", v2.ActiveVerifySec)
	}
	if sup.V2RolledBack() {
		t.Fatal("10-min sleep must NOT trigger rollback")
	}

	// Now advance steady active hung ticks (5 * 15s = 75s -> total 90s >= VerifyWindow 90s).
	for i := 0; i < 4; i++ {
		clk.Advance(15 * time.Second)
		sup.Step(context.Background())
		if sup.V2RolledBack() {
			t.Fatalf("rolled back early at active tick %d", i+1)
		}
	}
	clk.Advance(15 * time.Second)
	sup.Step(context.Background())

	if !sup.V2RolledBack() {
		t.Fatal("expected rollback once steady active hung ticks reached VerifyWindow (90s)")
	}
	assertAllLiveHashes(t, fx, fx.prevSHA)

	v2 = mustLoadV2(t, fx.journalPath)
	if v2.State != updatejournal.StateRolledBack || !v2.HasBadVersion("0.1.6") {
		t.Fatalf("v2 after timeout rollback = %+v", v2)
	}
	v1, err := LoadJournal(fx.journalPath)
	if err != nil {
		t.Fatalf("LoadJournal v1: %v", err)
	}
	if v1.State != StateRolledBack || !v1.HasBadVersion("0.1.6") {
		t.Fatalf("v1 after timeout rollback = %+v", v1)
	}
}

func TestV2JournalInterruptedRollingBackResumedAndUpdateLockDefers(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	fx := setupFourBinaryDesktopFixture(t, nil, nil, 3, 90*time.Second)

	// Simulate power cut mid-rollback: 2 of 4 files already restored, 2 still on v0.1.6,
	// and v2 journal persisted in state="rolling_back".
	for i := 0; i < 2; i++ {
		f := fx.entries[i]
		livePath := filepath.Join(fx.installDir, f.RelPath)
		prevPath := filepath.Join(fx.installDir, f.PrevRelPath)
		if err := os.Remove(livePath); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(prevPath, livePath); err != nil {
			t.Fatal(err)
		}
	}
	v2 := mustLoadV2(t, fx.journalPath)
	v2.State = updatejournal.StateRollingBack
	v2.LastReason = "interrupted_mid_swap"
	v2Raw, err := json.MarshalIndent(v2, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updatejournal.V2Path(fx.journalPath), append(v2Raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Hold <installDir>/update.lock -> RunHost MUST defer rollback cleanly (no error).
	heldLock, err := update.AcquireLock(fx.installDir)
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	ctxLocked, cancelLocked := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelLocked()
	resLocked, err := RunHost(HostRunOptions{
		ConfigPath:            fx.configPath,
		ExplicitConfig:        false,
		BaseCtx:               ctxLocked,
		LockPath:              fx.lockPath,
		JournalPath:           fx.journalPath,
		MachineAutostartCheck: func(string) bool { return false },
	})
	if err != nil {
		_ = heldLock.Release()
		t.Fatalf("RunHost while update.lock held: %v", err)
	}
	if resLocked.RolledBack {
		_ = heldLock.Release()
		t.Fatal("rollback must defer while update.lock is held")
	}
	if err := heldLock.Release(); err != nil {
		t.Fatalf("Release update.lock: %v", err)
	}

	// 2. Now update.lock is free -> next RunHost call (even with autostart OFF) resumes
	// and completes rollback of the remaining 2 files!
	res, err := RunHost(HostRunOptions{
		ConfigPath:            fx.configPath,
		ExplicitConfig:        false,
		LockPath:              fx.lockPath,
		JournalPath:           fx.journalPath,
		MachineAutostartCheck: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("RunHost resume: %v", err)
	}
	if !res.RolledBack {
		t.Fatalf("expected RolledBack=true after resume, got %+v", res)
	}
	assertAllLiveHashes(t, fx, fx.prevSHA)

	v2After := mustLoadV2(t, fx.journalPath)
	if v2After.State != updatejournal.StateRolledBack || !v2After.HasBadVersion("0.1.6") {
		t.Fatalf("v2 after resume = %+v", v2After)
	}
	v1After, err := LoadJournal(fx.journalPath)
	if err != nil {
		t.Fatalf("LoadJournal v1: %v", err)
	}
	if v1After.State != StateRolledBack || !v1After.HasBadVersion("0.1.6") {
		t.Fatalf("v1 after resume = %+v", v1After)
	}
}

func TestV2JournalRunningCellUntouchedDuringRollback(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	fx := setupFourBinaryDesktopFixture(t, nil, nil, 1, 90*time.Second)

	clk := newSyncFakeClock()
	tickCh := make(chan time.Time)
	var stopCalls atomic.Int32

	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID: "ins_liveCell000001",
			CellName:   "running-cell",
			Harness:    "antigravity",
			Autostart:  true,
		}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up"}
		}),
		Stopper: StopFunc(func(context.Context, Target) error {
			stopCalls.Add(1)
			return nil
		}),
		StoppedCheck:   func(Target) bool { return false },
		Now:            clk.Now,
		TickCh:         tickCh,
		JournalPath:    fx.journalPath,
		InstallDir:     fx.installDir,
		V2JournalStore: &updatejournal.Store{Now: clk.Now},
		LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
			return LocalHealthFailed
		},
		ExitOnV2Rollback: true,
	})

	done := make(chan error, 1)
	go func() {
		done <- sup.Run(context.Background())
	}()

	// Initial Step (attempt 1) + 1 tick (attempt 2 > maxAttempts=1 -> rollback).
	now := clk.Advance(time.Second)
	select {
	case tickCh <- now:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out sending tick")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Supervisor.Run error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Supervisor.Run did not exit on v2 rollback")
	}

	if !sup.V2RolledBack() {
		t.Fatal("expected V2RolledBack=true")
	}
	if stopCalls.Load() != 0 {
		t.Fatalf("running cell was stopped %d times during rollback, want 0", stopCalls.Load())
	}
	assertAllLiveHashes(t, fx, fx.prevSHA)
}

func TestV2JournalAutostartOffStillVerifiesAndCommitsWithoutStartingCells(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	fx := setupFourBinaryDesktopFixture(t, nil, nil, 3, 90*time.Second)

	clk := newSyncFakeClock()
	tickCh := make(chan time.Time)
	var startCalls atomic.Int32
	done := make(chan struct{})

	var (
		res *HostRunResult
		err error
	)
	go func() {
		defer close(done)
		res, err = RunHost(HostRunOptions{
			ConfigPath:            fx.configPath,
			ExplicitConfig:        false,
			LockPath:              fx.lockPath,
			JournalPath:           fx.journalPath,
			Now:                   clk.Now,
			TickCh:                tickCh,
			MachineAutostartCheck: func(string) bool { return false },
			Starter: StartFunc(func(context.Context, Target) error {
				startCalls.Add(1)
				return nil
			}),
			LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
				return LocalHealthOK
			},
		})
	}()

	for i := 0; i < 3; i++ {
		now := clk.Advance(time.Second)
		select {
		case tickCh <- now:
		case <-done:
			break
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out sending tick %d", i+1)
		}
	}

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunHost did not exit after commit with autostart off")
	}
	if err != nil {
		t.Fatalf("RunHost: %v", err)
	}
	if !res.AutostartDisabled || res.RolledBack {
		t.Fatalf("expected AutostartDisabled=true RolledBack=false, got %+v", res)
	}
	if startCalls.Load() != 0 {
		t.Fatalf("cells must not be started when autostart is off; starts=%d", startCalls.Load())
	}
	v2 := mustLoadV2(t, fx.journalPath)
	if v2.State != updatejournal.StateCommitted {
		t.Fatalf("v2 state = %q, want committed", v2.State)
	}
	for _, f := range fx.entries {
		if _, err := os.Lstat(filepath.Join(fx.installDir, f.PrevRelPath)); !os.IsNotExist(err) {
			t.Fatalf("expected backup %s cleaned up after commit", f.PrevRelPath)
		}
	}
}

func TestV2JournalDesktopBundleCommitAndRollback(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	setupBundle := func(t *testing.T) (installDir, journalPath, bundleName, prevBundleName string, prevHashes map[string]string) {
		t.Helper()
		root := t.TempDir()
		installDir = filepath.Join(root, "apps")
		orchDir := filepath.Join(root, "orchestrator")
		bundleName = "a4sx Mesh.app"
		prevBundleName = bundleName + ".prev.fedcba9876543210"
		if err := os.MkdirAll(filepath.Join(installDir, bundleName, "Contents", "MacOS"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(installDir, prevBundleName, "Contents", "MacOS"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(orchDir, 0o700); err != nil {
			t.Fatal(err)
		}
		journalPath = filepath.Join(orchDir, "update-state.json")
		prevHashes = make(map[string]string)
		rels := []string{
			"Contents/MacOS/a4sx-mesh",
			"Contents/MacOS/a4sx",
			"Contents/MacOS/a4sx-ipc-proxy",
			"Contents/MacOS/a4sx-watchdog",
		}
		var entries []updatejournal.FileEntry
		for _, rel := range rels {
			prevP := filepath.Join(installDir, prevBundleName, filepath.FromSlash(rel))
			liveP := filepath.Join(installDir, bundleName, filepath.FromSlash(rel))
			if err := os.WriteFile(prevP, []byte("prev-mac-"+rel), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(liveP, []byte("new-mac-"+rel), 0o755); err != nil {
				t.Fatal(err)
			}
			pH, err := updatejournal.HashFileNoFollow(prevP)
			if err != nil {
				t.Fatal(err)
			}
			nH, err := updatejournal.HashFileNoFollow(liveP)
			if err != nil {
				t.Fatal(err)
			}
			prevHashes[rel] = pH
			entries = append(entries, updatejournal.FileEntry{
				RelPath:      rel,
				PrevSHA256:   pH,
				TargetSHA256: nH,
			})
		}
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   journalPath,
			Kind:          updatejournal.KindDesktopBundle,
			InstallDir:    installDir,
			TargetVersion: "0.1.6",
			PrevVersion:   "0.1.5",
			TargetBundle:  bundleName,
			PrevBundle:    prevBundleName,
			Files:         entries,
			MaxAttempts:   1,
			VerifyWindow:  90 * time.Second,
		}); err != nil {
			t.Fatalf("BeginPendingSet bundle: %v", err)
		}
		return installDir, journalPath, bundleName, prevBundleName, prevHashes
	}

	t.Run("commit_cleans_prev_bundle_dir", func(t *testing.T) {
		installDir, journalPath, _, prevBundleName, _ := setupBundle(t)
		clk := newFakeClock()
		sup := NewSupervisor(SupervisorConfig{
			Now:            clk.Now,
			JournalPath:    journalPath,
			InstallDir:     installDir,
			V2JournalStore: &updatejournal.Store{Now: clk.Now},
			RequiredSoak:   2 * time.Second,
			LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
				return LocalHealthOK
			},
		})
		sup.Step(context.Background())
		clk.Advance(2 * time.Second)
		sup.Step(context.Background())

		v2 := mustLoadV2(t, journalPath)
		if v2.State != updatejournal.StateCommitted {
			t.Fatalf("bundle v2 state=%q, want committed", v2.State)
		}
		if _, err := os.Lstat(filepath.Join(installDir, prevBundleName)); !os.IsNotExist(err) {
			t.Fatalf("expected PrevBundle %s to be deleted after commit, err=%v", prevBundleName, err)
		}
	})

	t.Run("crash_rolls_back_entire_bundle", func(t *testing.T) {
		installDir, journalPath, bundleName, _, prevHashes := setupBundle(t)
		clk := newFakeClock()
		sup := NewSupervisor(SupervisorConfig{
			Now:            clk.Now,
			JournalPath:    journalPath,
			InstallDir:     installDir,
			V2JournalStore: &updatejournal.Store{Now: clk.Now},
			RequiredSoak:   2 * time.Second,
			LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
				return LocalHealthFailed
			},
		})
		sup.Step(context.Background())
		clk.Advance(time.Second)
		sup.Step(context.Background())

		if !sup.V2RolledBack() {
			t.Fatal("expected bundle rollback")
		}
		for rel, wantHash := range prevHashes {
			got, err := updatejournal.HashFileNoFollow(filepath.Join(installDir, bundleName, filepath.FromSlash(rel)))
			if err != nil || got != wantHash {
				t.Fatalf("restored bundle file %s hash=%q want=%q err=%v", rel, got, wantHash, err)
			}
		}
	})
}

func mustLoadV2(t *testing.T, journalPath string) *updatejournal.JournalV2 {
	t.Helper()
	j, err := updatejournal.Load(journalPath)
	if err != nil {
		t.Fatalf("updatejournal.Load: %v", err)
	}
	return j
}

func TestT4Boundary1StaleDesktopHealthyMarkerRejected(t *testing.T) {
	tmp := t.TempDir()
	orchDir := filepath.Join(tmp, "a4sx", "orchestrator")
	if err := os.MkdirAll(orchDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(orchDir, "update-state.json")
	markerPath := filepath.Join(orchDir, DefaultDesktopHealthyMarkerName)

	swappedAt := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	oldSHA := strings.Repeat("1", 64)
	newSHA := strings.Repeat("2", 64)

	j := &updatejournal.JournalV2{
		V:             updatejournal.JournalV2Version,
		State:         updatejournal.StatePendingVerify,
		Kind:          updatejournal.KindDesktopFiles,
		TargetVersion: "0.1.6-beta",
		PrevVersion:   "0.1.5-beta",
		StartedAt:     swappedAt,
		Files: []updatejournal.FileEntry{
			{
				RelPath:      "a4sx-mesh",
				PrevRelPath:  "a4sx-mesh.prev.0123456789abcdef",
				PrevSHA256:   oldSHA,
				TargetSHA256: newSHA,
			},
		},
	}

	writeMarker := func(doc desktopHealthyMarker) {
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(markerPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Stale marker written by OLD version v1 before update -> MUST be rejected.
	writeMarker(desktopHealthyMarker{V: 1, Version: "0.1.5-beta", SHA256: oldSHA, At: swappedAt.Add(-30 * time.Second)})
	if checkDesktopHealthyMarker(journalPath, j) {
		t.Fatal("stale marker from old version must be rejected")
	}

	// 2. Old version even with new timestamp and new SHA -> MUST be rejected.
	writeMarker(desktopHealthyMarker{V: 1, Version: "0.1.5-beta", SHA256: newSHA, At: swappedAt.Add(5 * time.Second)})
	if checkDesktopHealthyMarker(journalPath, j) {
		t.Fatal("wrong version marker must be rejected")
	}

	// 3. Matching version + SHA but stale timestamp before StartedAt -> MUST be rejected.
	writeMarker(desktopHealthyMarker{V: 1, Version: "0.1.6-beta", SHA256: newSHA, At: swappedAt.Add(-time.Second)})
	if checkDesktopHealthyMarker(journalPath, j) {
		t.Fatal("marker predating StartedAt must be rejected")
	}

	// 4. Matching version + fresh timestamp but old SHA -> MUST be rejected.
	writeMarker(desktopHealthyMarker{V: 1, Version: "0.1.6-beta", SHA256: oldSHA, At: swappedAt.Add(5 * time.Second)})
	if checkDesktopHealthyMarker(journalPath, j) {
		t.Fatal("marker with old binary SHA256 must be rejected")
	}

	// 5. Zero timestamp even when journal StartedAt is zero -> MUST be rejected.
	jNoStart := *j
	jNoStart.StartedAt = time.Time{}
	writeMarker(desktopHealthyMarker{V: 1, Version: "0.1.6-beta", SHA256: newSHA})
	if checkDesktopHealthyMarker(journalPath, &jNoStart) {
		t.Fatal("marker with zero timestamp must always be rejected")
	}

	// 6. Symlinked desktop-healthy.json -> MUST be rejected.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(tmp, "outside-healthy.json")
		b, _ := json.Marshal(desktopHealthyMarker{V: 1, Version: "0.1.6-beta", SHA256: newSHA, At: swappedAt.Add(5 * time.Second)})
		if err := os.WriteFile(outside, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(markerPath)
		if err := os.Symlink(outside, markerPath); err != nil {
			t.Fatal(err)
		}
		if checkDesktopHealthyMarker(journalPath, j) {
			t.Fatal("symlinked desktop-healthy.json must be rejected")
		}
		_ = os.Remove(markerPath)
	}

	// 7. Fresh valid marker (even with leading v prefix on version) -> ACCEPTED.
	writeMarker(desktopHealthyMarker{V: 1, Version: "v0.1.6-beta", SHA256: newSHA, At: swappedAt.Add(2 * time.Second)})
	if !checkDesktopHealthyMarker(journalPath, j) {
		t.Fatal("fresh valid marker matching version, SHA256, and timestamp should be accepted")
	}
}

func TestT4Boundary2OrchestratorRespectsBackToLastGoodFalse(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")

	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	orchDir := filepath.Join(a4sxDir, "orchestrator")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{orchDir, installDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPath := filepath.Join(orchDir, "update-state.json")

	liveBin := filepath.Join(installDir, "a4sx-mesh")
	prevBin := filepath.Join(installDir, "a4sx-mesh.prev.0123456789abcdef")
	if err := os.WriteFile(prevBin, []byte("v1-bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveBin, []byte("v2-broken"), 0o700); err != nil {
		t.Fatal(err)
	}
	prevSHA, _ := updatejournal.HashFileNoFollow(prevBin)
	newSHA, _ := updatejournal.HashFileNoFollow(liveBin)

	now := time.Date(2026, 12, 23, 18, 30, 0, 0, time.UTC)
	st := &updatejournal.Store{Now: func() time.Time { return now }}
	if _, err := st.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   journalPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		MaxAttempts:   1,
		Files: []updatejournal.FileEntry{
			{RelPath: "a4sx-mesh", PrevRelPath: "a4sx-mesh.prev.0123456789abcdef", PrevSHA256: prevSHA, TargetSHA256: newSHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	// User explicitly disables back_to_last_good in ui-prefs.json.
	if err := os.WriteFile(filepath.Join(a4sxDir, "ui-prefs.json"), []byte(`{"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if RollbackJournalEnabledForPath(journalPath) {
		t.Fatal("RollbackJournalEnabledForPath must be false when back_to_last_good=false")
	}

	sup := NewSupervisor(SupervisorConfig{
		ReadOnly:         true,
		Now:              func() time.Time { return now },
		JournalPath:      journalPath,
		InstallDir:       installDir,
		V2JournalStore:   st,
		LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus { return LocalHealthFailed },
		ExitOnV2Rollback: true,
	})
	for i := 0; i < 4; i++ {
		now = now.Add(5 * time.Second)
		sup.Step(context.Background())
	}
	if sup.V2RolledBack() {
		t.Fatal("Supervisor must NOT roll back when ui-prefs.json sets back_to_last_good=false")
	}
	got, err := os.ReadFile(liveBin)
	if err != nil || string(got) != "v2-broken" {
		t.Fatalf("live binary should remain untouched when back_to_last_good=false, got=%q err=%v", string(got), err)
	}
}
