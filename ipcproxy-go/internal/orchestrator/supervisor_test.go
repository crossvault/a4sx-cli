package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestBackoffDelaySchedule(t *testing.T) {
	cases := []struct {
		fail int
		want time.Duration
	}{
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 30 * time.Second},
		{6, 30 * time.Second},
		{20, 30 * time.Second},
	}
	for _, tc := range cases {
		got := BackoffDelay(tc.fail, 2*time.Second, 30*time.Second)
		if got != tc.want {
			t.Errorf("BackoffDelay(%d) = %v, want %v", tc.fail, got, tc.want)
		}
	}
}

func TestSupervisorStoppedByUserNeverRestarts(t *testing.T) {
	t.Run("explicit_attach_dir", func(t *testing.T) {
		attachDir := t.TempDir()
		iid := "ins_stoppedCell01"
		stopPath := filepath.Join(ccattach.ProxyDirOf(attachDir, iid), attachStopFileName)
		if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		clk := newFakeClock()
		var starts atomic.Int32
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID: iid,
				CellName:   "cell-stopped",
				Harness:    "antigravity",
				AttachDir:  attachDir,
				Autostart:  true,
			}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
			}),
			Starter: StartFunc(func(context.Context, Target) error {
				starts.Add(1)
				return nil
			}),
			Now: clk.Now,
		})

		for i := 0; i < 5; i++ {
			sup.Step(context.Background())
			clk.Advance(time.Minute)
		}
		if starts.Load() != 0 {
			t.Fatalf("stopped cell was started %d times, want 0", starts.Load())
		}
		snap := sup.Snapshot()
		if len(snap.Targets) != 1 || snap.Targets[0].State != StatusStoppedByUser {
			t.Fatalf("unexpected snapshot: %+v", snap.Targets)
		}

		// Once user removes the stop mark, supervisor resumes and starts the cell.
		if err := os.Remove(stopPath); err != nil {
			t.Fatal(err)
		}
		sup.Step(context.Background())
		if starts.Load() != 1 {
			t.Fatalf("expected 1 start after unstopping, got %d", starts.Load())
		}
		snap = sup.Snapshot()
		if snap.Targets[0].State != StatusStarting {
			t.Fatalf("expected starting after unstop, got %q", snap.Targets[0].State)
		}
	})

	t.Run("default_ccattach_stopmark", func(t *testing.T) {
		iid := "ins_stoppedCell02"
		ccattach.StopMark(iid, true)
		t.Cleanup(func() { ccattach.StopMark(iid, false) })

		var starts atomic.Int32
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID: iid,
				CellName:   "cell-stopmark",
				Harness:    "claude-attach",
				Autostart:  true,
			}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
			}),
			Starter: StartFunc(func(context.Context, Target) error {
				starts.Add(1)
				return nil
			}),
		})

		sup.Step(context.Background())
		if starts.Load() != 0 {
			t.Fatalf("ccattach.StopMark cell was started %d times, want 0", starts.Load())
		}
		if got := sup.Snapshot().Targets[0].State; got != StatusStoppedByUser {
			t.Fatalf("state=%q want %q", got, StatusStoppedByUser)
		}
	})
}

func TestSupervisorCircuitBreakerTripsAtFiveCrashesAndStopsThrashing(t *testing.T) {
	clk := newFakeClock()
	iid := "ins_crashLoop01"
	var starts atomic.Int32
	healthy := false

	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID:          iid,
			CellName:            "flaky",
			Harness:             "antigravity",
			Autostart:           true,
			MaxRestartsInWindow: 5,
			Window:              10 * time.Minute,
			Cooldown:            15 * time.Minute,
			BackoffInitial:      2 * time.Second,
			BackoffMax:          30 * time.Second,
		}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			if healthy {
				return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up"}
			}
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return errors.New("exit_1")
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
	})

	expectedBackoffs := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
	}

	// Crashes 1..4 enter restarting with exponential backoff 2s -> 4s -> 8s -> 16s.
	for i, wantBackoff := range expectedBackoffs {
		sup.Step(context.Background())
		ts := sup.Snapshot().Targets[0]
		if ts.State != StatusRestarting {
			t.Fatalf("crash %d: state=%q want restarting", i+1, ts.State)
		}
		if ts.CrashCount != i+1 {
			t.Fatalf("crash %d: crash_count=%d want %d", i+1, ts.CrashCount, i+1)
		}
		if gotDelay := ts.NextRetryAt.Sub(clk.Now()); gotDelay != wantBackoff {
			t.Fatalf("crash %d: backoff=%v want %v", i+1, gotDelay, wantBackoff)
		}

		// Step before backoff elapses must NOT retry.
		before := starts.Load()
		clk.Advance(wantBackoff - 500*time.Millisecond)
		sup.Step(context.Background())
		if starts.Load() != before {
			t.Fatalf("crash %d: retried before backoff elapsed", i+1)
		}
		clk.Advance(500 * time.Millisecond)
	}

	// Crash 5 trips the circuit breaker!
	sup.Step(context.Background())
	ts := sup.Snapshot().Targets[0]
	if ts.State != StatusTripped {
		t.Fatalf("crash 5: state=%q want tripped", ts.State)
	}
	if ts.CrashCount != 5 {
		t.Fatalf("crash 5: crash_count=%d want 5", ts.CrashCount)
	}
	if starts.Load() != 5 {
		t.Fatalf("starts=%d want 5", starts.Load())
	}

	// Subsequent steps during cooldown must NOT thrash.
	for i := 0; i < 10; i++ {
		clk.Advance(time.Minute)
		sup.Step(context.Background())
	}
	if starts.Load() != 5 {
		t.Fatalf("supervisor thrashed while tripped: starts=%d want 5", starts.Load())
	}
	if got := sup.Snapshot().Targets[0].State; got != StatusTripped {
		t.Fatalf("expected tripped during cooldown, got %q", got)
	}

	// After full 15m cooldown (already advanced 10m above, advance 5m more), breaker recovers.
	healthy = true
	clk.Advance(5 * time.Minute)
	sup.Step(context.Background())
	ts = sup.Snapshot().Targets[0]
	if ts.State != StatusHealthy || !ts.LocalHealthy {
		t.Fatalf("expected healthy recovery after cooldown, got %+v", ts)
	}
	if ts.CrashCount != 0 {
		t.Fatalf("expected crash_count reset after cooldown, got %d", ts.CrashCount)
	}
}

func TestSupervisorManualResetAndSlidingWindow(t *testing.T) {
	clk := newFakeClock()
	iid := "ins_resetCell01"
	var starts atomic.Int32

	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID:          iid,
			Autostart:           true,
			MaxRestartsInWindow: 3,
			Window:              10 * time.Minute,
			Cooldown:            15 * time.Minute,
			BackoffInitial:      2 * time.Second,
			BackoffMax:          30 * time.Second,
		}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return errors.New("boom")
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
	})

	// 2 crashes within window -> not tripped yet.
	sup.Step(context.Background())
	clk.Advance(2 * time.Second)
	sup.Step(context.Background())
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusRestarting || ts.CrashCount != 2 {
		t.Fatalf("after 2 crashes: %+v", ts)
	}

	// Advance past 10m sliding window -> old 2 crashes expire, next crash is crash #1!
	clk.Advance(11 * time.Minute)
	sup.Step(context.Background())
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusRestarting || ts.CrashCount != 1 {
		t.Fatalf("sliding window did not prune old crashes: %+v", ts)
	}

	// 2 more quick crashes -> hits 3 in window -> tripped.
	clk.Advance(30 * time.Second)
	sup.Step(context.Background())
	clk.Advance(30 * time.Second)
	sup.Step(context.Background())
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusTripped {
		t.Fatalf("expected tripped, got %+v", ts)
	}

	// Unknown ID returns false.
	if sup.Reset("ins_missing") {
		t.Fatal("Reset unknown id returned true")
	}
	// Manual Reset clears tripped immediately before cooldown.
	if !sup.Reset(iid) {
		t.Fatal("Reset known id returned false")
	}
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusIdle || ts.CrashCount != 0 {
		t.Fatalf("after Reset: %+v", ts)
	}
	before := starts.Load()
	sup.Step(context.Background())
	if starts.Load() != before+1 {
		t.Fatalf("expected restart attempt right after Reset: got %d want %d", starts.Load(), before+1)
	}
}

func TestSupervisorWANOfflineCountsAsLocallyHealthyAndCommitsJournal(t *testing.T) {
	// Spin up a real localhost /v1/status server simulating WAN offline (mesh="connecting")
	// and Antigravity pull-only fallback (push_ready=false).
	token := strings.Repeat("a", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"impl":       "go",
			"mesh":       "connecting",
			"agy_attach": true,
			"push_ready": false,
			"exe_sha":    strings.Repeat("b", 64),
		})
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	selfProc := cli.Proc(os.Getpid())
	if selfProc == nil {
		t.Skip("own process facts unavailable")
	}

	attachDir := t.TempDir()
	iid := "ins_wanOffline01"
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	statePayload, _ := json.Marshal(map[string]any{
		"instance_id": iid,
		"port":        port,
		"token":       token,
		"pid":         os.Getpid(),
		"proc_start":  selfProc.Start,
	})
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), statePayload, 0o600); err != nil {
		t.Fatal(err)
	}

	// Set up a pending_verify update journal so we prove WAN offline does NOT cause false rollback
	// and DOES commit once local health soak holds!
	installDir, targetExe, prevExe, journalPath, _, _ := setupFakeInstall(t)
	clk := newFakeClock()
	jStore := &JournalStore{Now: clk.Now, InstallDir: installDir}
	if _, err := jStore.BeginPending(journalPath, "0.60.12", "0.60.11", targetExe, prevExe); err != nil {
		t.Fatal(err)
	}
	if _, err := jStore.RecordBootAttempt(journalPath); err != nil {
		t.Fatal(err)
	}

	var starts atomic.Int32
	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID: iid,
			CellName:   "agy-offline",
			Harness:    "antigravity",
			AttachDir:  attachDir,
			Autostart:  true,
		}},
		Probe: DefaultStatusProbe{Timeout: 2 * time.Second},
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return nil
		}),
		Now:          clk.Now,
		JournalPath:  journalPath,
		JournalStore: jStore,
		RequiredSoak: 10 * time.Second,
	})

	// Step 1 at t=0: local proxy is alive even though mesh=="connecting".
	sup.Step(context.Background())
	ts := sup.Snapshot().Targets[0]
	if ts.State != StatusHealthy || !ts.LocalHealthy || ts.WANOnline {
		t.Fatalf("WAN-offline target must be locally healthy with WANOnline=false: %+v", ts)
	}
	if ts.MeshState != "connecting" || ts.PushReady {
		t.Fatalf("unexpected mesh/push fields: %+v", ts)
	}
	if starts.Load() != 0 || ts.CrashCount != 0 {
		t.Fatalf("WAN-offline must not trigger restart or crash: starts=%d crashes=%d", starts.Load(), ts.CrashCount)
	}
	if !sup.AllLocalHealthy() {
		t.Fatal("AllLocalHealthy must be true when WAN is offline but local proxy is alive")
	}

	// Advance clock by 10s soak and step again -> journal commits cleanly!
	clk.Advance(10 * time.Second)
	sup.Step(context.Background())

	j, err := LoadJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if j.State != StateCommitted {
		t.Fatalf("expected pending_verify to commit during WAN offline soak, got %q", j.State)
	}
	if starts.Load() != 0 {
		t.Fatalf("must not restart healthy WAN-offline proxy: starts=%d", starts.Load())
	}
}

func TestSupervisorTerminalRefusalHaltsRestarts(t *testing.T) {
	var starts atomic.Int32
	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID: "ins_revoked01",
			Autostart:  true,
		}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			return EvaluateStatusObj(cli.Obj{
				{K: "impl", V: "go"},
				{K: "mesh", V: "stopped"},
				{K: "mesh_why", V: "cell_revoked"},
			})
		}),
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return nil
		}),
		StoppedCheck: func(Target) bool { return false },
	})

	for i := 0; i < 3; i++ {
		sup.Step(context.Background())
	}
	if starts.Load() != 0 {
		t.Fatalf("terminal refusal must not restart: starts=%d", starts.Load())
	}
	ts := sup.Snapshot().Targets[0]
	if ts.State != StatusHaltedRefusal || ts.LastError != "cell_revoked" {
		t.Fatalf("unexpected terminal refusal status: %+v", ts)
	}
}

func TestSupervisorRunDrainAndConcurrentSnapshotRaceFree(t *testing.T) {
	tickCh := make(chan time.Time)
	clk := newFakeClock()
	var stoppedMu sync.Mutex
	var stoppedIDs []string

	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{
			{InstanceID: "ins_live01", CellName: "one", Harness: "antigravity", Autostart: true},
			{InstanceID: "ins_noauto02", CellName: "two", Harness: "browser", Autostart: false},
		},
		Probe: ProbeFunc(func(_ context.Context, target Target) ProbeResult {
			if target.InstanceID == "ins_live01" {
				return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up"}
			}
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Stopper: StopFunc(func(_ context.Context, target Target) error {
			stoppedMu.Lock()
			stoppedIDs = append(stoppedIDs, target.InstanceID)
			stoppedMu.Unlock()
			return nil
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
		TickCh:       tickCh,
		DrainTimeout: 2 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- sup.Run(ctx)
	}()

	// Hammer Snapshot() concurrently while driving ticks.
	var wg sync.WaitGroup
	stopReaders := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					snap := sup.Snapshot()
					_ = len(snap.Targets)
				}
			}
		}()
	}

	for i := 0; i < 5; i++ {
		tickCh <- clk.Now()
	}

	snap := sup.Snapshot()
	if !snap.Running {
		t.Fatal("expected Running=true while Run loop is active")
	}
	if snap.Targets[0].State != StatusHealthy {
		t.Fatalf("target 0 state=%q want healthy", snap.Targets[0].State)
	}
	if snap.Targets[1].State != StatusIdle {
		t.Fatalf("autostart=false target state=%q want idle", snap.Targets[1].State)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run returned error on clean cancel: %v", err)
	}
	close(stopReaders)
	wg.Wait()

	finalSnap := sup.Snapshot()
	if finalSnap.Running || finalSnap.Draining {
		t.Fatalf("expected stopped & drained after cancel: running=%v draining=%v", finalSnap.Running, finalSnap.Draining)
	}
	stoppedMu.Lock()
	defer stoppedMu.Unlock()
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "ins_live01" {
		t.Fatalf("expected drain to stop only running target ins_live01, got %v", stoppedIDs)
	}
}

func TestSupervisorCrashAfterStartAndHealthyBackoffReset(t *testing.T) {
	clk := newFakeClock()
	iid := "ins_afterStart01"
	healthy := false
	var starts atomic.Int32

	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID:          iid,
			Autostart:           true,
			MaxRestartsInWindow: 3,
			Window:              10 * time.Minute,
			Cooldown:            15 * time.Minute,
			BackoffInitial:      2 * time.Second,
			BackoffMax:          30 * time.Second,
			HealthyResetWindow:  5 * time.Minute,
		}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			if healthy {
				return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up"}
			}
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return nil
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
	})

	// Start succeeds -> Starting -> next probe fails -> crash #1 (backoff 2s).
	sup.Step(context.Background())
	if got := sup.Snapshot().Targets[0].State; got != StatusStarting {
		t.Fatalf("state=%q want starting", got)
	}
	clk.Advance(time.Second)
	sup.Step(context.Background())
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusRestarting || ts.CrashCount != 1 || ts.ConsecutiveFails != 1 {
		t.Fatalf("after crash #1: %+v", ts)
	}

	// Wait 2s backoff -> restart succeeds -> becomes healthy -> stays healthy 5m -> ConsecutiveFails resets!
	clk.Advance(2 * time.Second)
	sup.Step(context.Background())
	healthy = true
	clk.Advance(time.Second)
	sup.Step(context.Background())
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusHealthy || ts.ConsecutiveFails != 1 {
		t.Fatalf("just healthy: %+v", ts)
	}
	clk.Advance(5 * time.Minute)
	sup.Step(context.Background())
	if ts := sup.Snapshot().Targets[0]; ts.State != StatusHealthy || ts.ConsecutiveFails != 0 {
		t.Fatalf("after 5m healthy soak, ConsecutiveFails should reset: %+v", ts)
	}

	// Now die again -> backoff starts fresh at 2s (not 4s!).
	healthy = false
	clk.Advance(time.Second)
	sup.Step(context.Background())
	ts := sup.Snapshot().Targets[0]
	if ts.State != StatusRestarting || ts.NextRetryAt.Sub(clk.Now()) != 2*time.Second {
		t.Fatalf("expected fresh 2s backoff after healthy reset: %+v", ts)
	}
}

func TestSupervisorZeroAutostartTargetsDoesNotSilentlyCommitPendingUpdate(t *testing.T) {
	installDir, targetExe, prevExe, journalPath, _, _ := setupFakeInstall(t)
	clk := newFakeClock()
	store := &JournalStore{
		Now:        clk.Now,
		InstallDir: installDir,
	}
	if _, err := store.BeginPending(journalPath, "0.60.20", "0.60.19", targetExe, prevExe); err != nil {
		t.Fatalf("BeginPending: %v", err)
	}

	// Zero autostart targets (empty config or only Autostart=false targets).
	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{
			{InstanceID: "ins_manual01", Autostart: false},
		},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			return ProbeResult{LocalHealthy: true}
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
		JournalPath:  journalPath,
		JournalStore: store,
		RequiredSoak: 30 * time.Second,
	})

	sup.Step(context.Background())
	clk.Advance(time.Minute)
	sup.Step(context.Background())

	if sup.AllLocalHealthy() {
		t.Fatal("AllLocalHealthy() must return false when there are zero active autostart targets")
	}
	j, err := LoadJournal(journalPath)
	if err != nil {
		t.Fatalf("LoadJournal: %v", err)
	}
	if j.State != StatePendingVerify {
		t.Fatalf("pending_verify must NOT silently commit with 0 autostart targets; got state=%q", j.State)
	}
}

func TestEvaluateStatusObjAndSupervisorWaitingForConversation(t *testing.T) {
	unboundObj := cli.Obj{
		{K: "impl", V: "go"},
		{K: "mesh", V: "up"},
		{K: "agy_attach", V: true},
		{K: "conversation_bound", V: false},
		{K: "push_ready", V: true},
	}
	res := EvaluateStatusObj(unboundObj)
	if !res.LocalHealthy || !res.WANOnline || !res.WaitingForConversation {
		t.Fatalf("EvaluateStatusObj(unbound agy-attach) = %+v, want LocalHealthy=true WANOnline=true WaitingForConversation=true", res)
	}

	boundObj := cli.Obj{
		{K: "impl", V: "go"},
		{K: "mesh", V: "up"},
		{K: "agy_attach", V: true},
		{K: "conversation_bound", V: true},
		{K: "push_ready", V: true},
	}
	resBound := EvaluateStatusObj(boundObj)
	if !resBound.LocalHealthy || resBound.WaitingForConversation {
		t.Fatalf("EvaluateStatusObj(bound agy-attach) = %+v, want LocalHealthy=true WaitingForConversation=false", resBound)
	}

	clk := newFakeClock()
	var bound bool
	var starts atomic.Int32
	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{InstanceID: "ins_agywait01", CellName: "devlaptop-agy", Harness: "agy-attach", Autostart: true}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			if bound {
				return EvaluateStatusObj(boundObj)
			}
			return EvaluateStatusObj(unboundObj)
		}),
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return nil
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
	})

	sup.Step(context.Background())
	ts := sup.Snapshot().Targets[0]
	if ts.State != StatusHealthy || !ts.LocalHealthy || !ts.WaitingForConversation || ts.StateLabel != "waiting for its conversation" {
		t.Fatalf("unbound target status = %+v, want healthy + WaitingForConversation=true + StateLabel=%q", ts, "waiting for its conversation")
	}
	if starts.Load() != 0 {
		t.Fatalf("waiting-for-conversation target must not be restarted; starts=%d", starts.Load())
	}

	bound = true
	clk.Advance(time.Second)
	sup.Step(context.Background())
	ts = sup.Snapshot().Targets[0]
	if ts.State != StatusHealthy || ts.WaitingForConversation || ts.StateLabel != "" {
		t.Fatalf("bound target status = %+v, want healthy + WaitingForConversation=false + empty StateLabel", ts)
	}
}

func TestSecondsToDurationAndBuildSupervisor(t *testing.T) {
	boundary := int(maxDurationSec)
	cases := []struct {
		name string
		sec  int
		want time.Duration
	}{
		{"max_int64", math.MaxInt64, time.Duration(math.MaxInt64)},
		{"boundary_plus_one", boundary + 1, time.Duration(math.MaxInt64)},
		{"boundary_valid", boundary, time.Duration(boundary) * time.Second},
		{"normal_one", 1, time.Second},
		{"normal_42", 42, 42 * time.Second},
		{"zero", 0, 0},
		{"negative", -5, 0},
		{"min_int64", math.MinInt64, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := secondsToDuration(tc.sec); got != tc.want {
				t.Fatalf("secondsToDuration(%d) = %v (%d), want %v (%d)", tc.sec, got, got, tc.want, tc.want)
			}
		})
	}

	cfg := &HostConfig{
		V:                HostConfigVersion,
		ProbeIntervalSec: math.MaxInt64,
		DrainTimeoutSec:  boundary + 1,
		RequiredSoakSec:  boundary,
		Targets: []HostTargetConfig{{
			InstanceID:        "ins_durguard01",
			WindowSec:         math.MaxInt64,
			CooldownSec:       boundary + 1,
			BackoffInitialSec: 15,
			BackoffMaxSec:     boundary,
			HealthyResetSec:   -1,
			ProbeTimeoutSec:   math.MinInt64,
		}},
	}
	sup := BuildSupervisor(cfg, "", nil, true, false, HostRunOptions{})
	if sup.probeInterval != time.Duration(math.MaxInt64) {
		t.Fatalf("probeInterval = %d, want %d", sup.probeInterval, int64(math.MaxInt64))
	}
	if sup.drainTimeout != time.Duration(math.MaxInt64) {
		t.Fatalf("drainTimeout = %d, want %d", sup.drainTimeout, int64(math.MaxInt64))
	}
	if sup.requiredSoak != time.Duration(boundary)*time.Second {
		t.Fatalf("requiredSoak = %d, want %d", sup.requiredSoak, int64(boundary)*int64(time.Second))
	}
	if len(sup.targets) != 1 {
		t.Fatalf("targets len = %d, want 1", len(sup.targets))
	}
	tc := sup.targets[0].cfg
	if tc.Window != time.Duration(math.MaxInt64) {
		t.Fatalf("Window = %d, want %d", tc.Window, int64(math.MaxInt64))
	}
	if tc.Cooldown != time.Duration(math.MaxInt64) {
		t.Fatalf("Cooldown = %d, want %d", tc.Cooldown, int64(math.MaxInt64))
	}
	if tc.BackoffInitial != 15*time.Second {
		t.Fatalf("BackoffInitial = %v, want 15s", tc.BackoffInitial)
	}
	if tc.BackoffMax != time.Duration(boundary)*time.Second {
		t.Fatalf("BackoffMax = %d, want %d", tc.BackoffMax, int64(boundary)*int64(time.Second))
	}
	if tc.HealthyResetWindow != DefaultHealthyResetWindow {
		t.Fatalf("HealthyResetWindow = %v, want default %v", tc.HealthyResetWindow, DefaultHealthyResetWindow)
	}
	if tc.ProbeTimeout != DefaultProbeTimeout {
		t.Fatalf("ProbeTimeout = %v, want default %v", tc.ProbeTimeout, DefaultProbeTimeout)
	}
}
