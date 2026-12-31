package orchestrator

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestBackoffDelayEdgeCases(t *testing.T) {
	cases := []struct {
		name      string
		failCount int
		initial   time.Duration
		maxDelay  time.Duration
		want      time.Duration
	}{
		{"zero_fail", 0, 2 * time.Second, 30 * time.Second, 2 * time.Second},
		{"negative_fail", -5, 2 * time.Second, 30 * time.Second, 2 * time.Second},
		{"zero_initial_uses_default", 1, 0, 30 * time.Second, DefaultBackoffInitial},
		{"negative_initial_uses_default", 2, -time.Second, 30 * time.Second, 2 * DefaultBackoffInitial},
		{"zero_max_uses_default", 10, 2 * time.Second, 0, DefaultBackoffMax},
		{"negative_max_uses_default", 10, 2 * time.Second, -time.Second, DefaultBackoffMax},
		{"max_less_than_initial_clamps_to_initial", 5, 10 * time.Second, 2 * time.Second, 10 * time.Second},
		{"max_int_fail_count_caps_without_overflow", math.MaxInt, 2 * time.Second, 30 * time.Second, 30 * time.Second},
		{"near_max_int64_no_overflow", 10, time.Duration(1) << 61, time.Duration(math.MaxInt64), time.Duration(math.MaxInt64)},
		{"equal_initial_and_max", 4, 5 * time.Second, 5 * time.Second, 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BackoffDelay(tc.failCount, tc.initial, tc.maxDelay)
			if got != tc.want {
				t.Fatalf("BackoffDelay(%d, %v, %v) = %v, want %v", tc.failCount, tc.initial, tc.maxDelay, got, tc.want)
			}
			if got <= 0 {
				t.Fatalf("BackoffDelay returned non-positive delay %v", got)
			}
		})
	}
}

func TestSupervisorBackoffCapNoSpinOnRepeatedCrashes(t *testing.T) {
	clk := newFakeClock()
	var starts atomic.Int32

	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID:          "ins_backoffCap01",
			Autostart:           true,
			MaxRestartsInWindow: 10,
			Window:              time.Hour,
			Cooldown:            15 * time.Minute,
			BackoffInitial:      2 * time.Second,
			BackoffMax:          30 * time.Second,
		}},
		Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(context.Context, Target) error {
			starts.Add(1)
			return errors.New("crash")
		}),
		StoppedCheck: func(Target) bool { return false },
		Now:          clk.Now,
	})

	wantDelays := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}

	for i, want := range wantDelays {
		sup.Step(context.Background())
		ts := sup.Snapshot().Targets[0]
		if ts.State != StatusRestarting {
			t.Fatalf("crash %d: state=%q want %q", i+1, ts.State, StatusRestarting)
		}
		if got := ts.NextRetryAt.Sub(clk.Now()); got != want {
			t.Fatalf("crash %d: delay=%v want %v", i+1, got, want)
		}
		before := starts.Load()
		// Stepping every second before delay elapses must never spin/restart early.
		for elapsed := time.Second; elapsed < want; elapsed += time.Second {
			clk.Advance(time.Second)
			sup.Step(context.Background())
			if starts.Load() != before {
				t.Fatalf("crash %d: spun early at %v < %v", i+1, elapsed, want)
			}
		}
		clk.Advance(time.Second)
	}
	if got := starts.Load(); got != int32(len(wantDelays)) {
		t.Fatalf("starts=%d want %d", got, len(wantDelays))
	}
}

func TestSupervisorCooldownBoundaryAndHealthyReset(t *testing.T) {
	t.Run("cooldown_boundary_exact", func(t *testing.T) {
		clk := newFakeClock()
		var starts atomic.Int32
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID:          "ins_cooldown01",
				Autostart:           true,
				MaxRestartsInWindow: 2,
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
				return errors.New("still_broken")
			}),
			StoppedCheck: func(Target) bool { return false },
			Now:          clk.Now,
		})

		sup.Step(context.Background())
		clk.Advance(2 * time.Second)
		sup.Step(context.Background())
		if ts := sup.Snapshot().Targets[0]; ts.State != StatusTripped {
			t.Fatalf("expected tripped, got %+v", ts)
		}

		// 1ms before cooldown expires: must remain tripped without starting.
		clk.Advance(15*time.Minute - time.Millisecond)
		sup.Step(context.Background())
		if starts.Load() != 2 || sup.Snapshot().Targets[0].State != StatusTripped {
			t.Fatalf("retried before cooldown expired: starts=%d status=%+v", starts.Load(), sup.Snapshot().Targets[0])
		}

		// Exact cooldown expiration: breaker clears and retries with fresh backoff (2s) and crash_count=1.
		clk.Advance(time.Millisecond)
		sup.Step(context.Background())
		ts := sup.Snapshot().Targets[0]
		if starts.Load() != 3 || ts.State != StatusRestarting || ts.CrashCount != 1 || ts.ConsecutiveFails != 1 {
			t.Fatalf("after cooldown retry: starts=%d status=%+v", starts.Load(), ts)
		}
		if got := ts.NextRetryAt.Sub(clk.Now()); got != 2*time.Second {
			t.Fatalf("expected fresh 2s backoff after cooldown, got %v", got)
		}
	})

	t.Run("zero_tripped_at_fails_closed_until_reset", func(t *testing.T) {
		clk := newFakeClock()
		iid := "ins_corruptTrip01"
		var starts atomic.Int32
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{InstanceID: iid, Autostart: true}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
			}),
			Starter: StartFunc(func(context.Context, Target) error {
				starts.Add(1)
				return nil
			}),
			StoppedCheck: func(Target) bool { return false },
			Now:          clk.Now,
		})
		// Inject corrupt state: tripped with zero TrippedAt.
		sup.mu.Lock()
		sup.byID[iid].status.State = StatusTripped
		sup.byID[iid].status.TrippedAt = time.Time{}
		sup.mu.Unlock()

		clk.Advance(24 * time.Hour)
		sup.Step(context.Background())
		if starts.Load() != 0 || sup.Snapshot().Targets[0].State != StatusTripped {
			t.Fatalf("zero TrippedAt must fail closed: starts=%d status=%+v", starts.Load(), sup.Snapshot().Targets[0])
		}
		if !sup.Reset(iid) {
			t.Fatal("Reset failed")
		}
		sup.Step(context.Background())
		if starts.Load() != 1 || sup.Snapshot().Targets[0].State != StatusStarting {
			t.Fatalf("expected recovery after Reset: starts=%d status=%+v", starts.Load(), sup.Snapshot().Targets[0])
		}
	})
}

func TestSupervisorGracefulStopDuringBackoffAndMidCalls(t *testing.T) {
	t.Run("cancel_during_backoff_wait_no_leak_or_stop", func(t *testing.T) {
		tickCh := make(chan time.Time)
		clk := newFakeClock()
		var starts, stops atomic.Int32

		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID:     "ins_stopBackoff01",
				Autostart:      true,
				BackoffInitial: 30 * time.Second,
				BackoffMax:     30 * time.Second,
			}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
			}),
			Starter: StartFunc(func(context.Context, Target) error {
				starts.Add(1)
				return errors.New("boom")
			}),
			Stopper: StopFunc(func(context.Context, Target) error {
				stops.Add(1)
				return nil
			}),
			StoppedCheck: func(Target) bool { return false },
			Now:          clk.Now,
			TickCh:       tickCh,
		})

		baseGoroutines := runtime.NumGoroutine()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- sup.Run(ctx) }()

		// Wait until initial Step completes and target enters restarting backoff.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if sup.Snapshot().Targets[0].State == StatusRestarting {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if got := sup.Snapshot().Targets[0].State; got != StatusRestarting {
			cancel()
			<-done
			t.Fatalf("state=%q want restarting", got)
		}

		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run returned error on cancel during backoff: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Run hung during cancel while target was in backoff wait")
		}

		snap := sup.Snapshot()
		if snap.Running || snap.Draining {
			t.Fatalf("expected stopped & drained: %+v", snap)
		}
		if starts.Load() != 1 {
			t.Fatalf("unexpected extra start during shutdown: starts=%d", starts.Load())
		}
		if stops.Load() != 0 {
			t.Fatalf("drain must not call Stopper on restarting target: stops=%d", stops.Load())
		}
		// Wait for runtime scheduler to reap exited goroutines (bounded poll avoids -race/load flakes).
		reapDeadline := time.Now().Add(2 * time.Second)
		after := runtime.NumGoroutine()
		for after > baseGoroutines+2 && time.Now().Before(reapDeadline) {
			runtime.Gosched()
			time.Sleep(5 * time.Millisecond)
			after = runtime.NumGoroutine()
		}
		if after > baseGoroutines+2 {
			t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, after)
		}
	})

	t.Run("cancel_mid_probe_preserves_healthy_and_drains", func(t *testing.T) {
		clk := newFakeClock()
		ctx, cancel := context.WithCancel(context.Background())
		var probeCalls, starts, stops atomic.Int32

		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{
				{InstanceID: "ins_midProbeOK01", Autostart: true},
				{InstanceID: "ins_midProbeIdle02", Autostart: true},
			},
			Probe: ProbeFunc(func(_ context.Context, target Target) ProbeResult {
				n := probeCalls.Add(1)
				if n <= 2 {
					if target.InstanceID == "ins_midProbeOK01" {
						return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up"}
					}
					return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
				}
				// Simulate shutdown arriving while probing.
				cancel()
				return ProbeResult{LocalHealthy: false, Err: context.Canceled}
			}),
			Starter: StartFunc(func(context.Context, Target) error {
				starts.Add(1)
				return errors.New("should_not_run_on_canceled_ctx")
			}),
			Stopper: StopFunc(func(_ context.Context, target Target) error {
				if target.InstanceID == "ins_midProbeOK01" {
					stops.Add(1)
				}
				return nil
			}),
			StoppedCheck: func(Target) bool { return false },
			Now:          clk.Now,
		})

		// First step: target 0 becomes Healthy, target 1 enters Starting.
		sup.Step(context.Background())
		if sup.Snapshot().Targets[0].State != StatusHealthy {
			t.Fatalf("expected target 0 healthy, got %+v", sup.Snapshot().Targets[0])
		}
		// Second step: cancel fires mid-probe on target 0.
		sup.Step(ctx)
		ts0 := sup.Snapshot().Targets[0]
		if ts0.State != StatusHealthy || ts0.CrashCount != 0 || ts0.ConsecutiveFails != 0 {
			t.Fatalf("mid-probe cancel must not record fake crash on healthy target: %+v", ts0)
		}
		if starts.Load() != 1 {
			t.Fatalf("mid-probe cancel must not invoke Starter again: starts=%d", starts.Load())
		}

		// Drain must still stop the healthy target.
		sup.drain(ctx)
		if stops.Load() != 1 {
			t.Fatalf("drain must stop healthy target preserved across mid-probe cancel: stops=%d", stops.Load())
		}
	})

	t.Run("cancel_mid_start_error_does_not_record_fake_crash", func(t *testing.T) {
		clk := newFakeClock()
		ctx, cancel := context.WithCancel(context.Background())

		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{InstanceID: "ins_midStart01", Autostart: true}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
			}),
			Starter: StartFunc(func(context.Context, Target) error {
				cancel()
				return context.Canceled
			}),
			StoppedCheck: func(Target) bool { return false },
			Now:          clk.Now,
		})

		sup.Step(ctx)
		ts := sup.Snapshot().Targets[0]
		if ts.State != StatusIdle || ts.CrashCount != 0 || ts.TotalRestarts != 0 {
			t.Fatalf("cancel mid-Start must not record fake crash or restart count: %+v", ts)
		}
	})
}

func TestSupervisorBackwardClockSkewGuards(t *testing.T) {
	t.Run("tripped_reanchors_cooldown_on_backward_jump", func(t *testing.T) {
		clk := newFakeClock()
		var starts atomic.Int32
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID:          "ins_skewTrip01",
				Autostart:           true,
				MaxRestartsInWindow: 1,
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

		// Trip at t0.
		sup.Step(context.Background())
		if sup.Snapshot().Targets[0].State != StatusTripped {
			t.Fatalf("expected tripped")
		}

		// NTP steps clock backwards by 2 hours.
		clk.Advance(-2 * time.Hour)
		skewedNow := clk.Now()
		sup.Step(context.Background())
		ts := sup.Snapshot().Targets[0]
		if ts.State != StatusTripped || starts.Load() != 1 {
			t.Fatalf("must remain tripped on backward clock jump: starts=%d status=%+v", starts.Load(), ts)
		}
		if !ts.TrippedAt.Equal(skewedNow) || !ts.NextRetryAt.Equal(skewedNow.Add(15*time.Minute)) {
			t.Fatalf("expected TrippedAt/NextRetryAt re-anchored to skewedNow=%v, got %+v", skewedNow, ts)
		}

		// Full 15m from skewedNow recovers without waiting 2h15m.
		clk.Advance(15 * time.Minute)
		sup.Step(context.Background())
		if starts.Load() != 2 {
			t.Fatalf("expected retry 15m after re-anchored backward skew, starts=%d", starts.Load())
		}
	})

	t.Run("restarting_clamps_backoff_on_backward_jump", func(t *testing.T) {
		clk := newFakeClock()
		var starts atomic.Int32
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID:          "ins_skewBackoff01",
				Autostart:           true,
				MaxRestartsInWindow: 5,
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

		sup.Step(context.Background())
		clk.Advance(-time.Hour)
		skewedNow := clk.Now()
		sup.Step(context.Background())

		ts := sup.Snapshot().Targets[0]
		if starts.Load() != 1 || ts.State != StatusRestarting {
			t.Fatalf("must not spin on backward jump during backoff: starts=%d status=%+v", starts.Load(), ts)
		}
		if got := ts.NextRetryAt.Sub(skewedNow); got != 30*time.Second {
			t.Fatalf("expected NextRetryAt clamped to BackoffMax (30s), got %v", got)
		}

		clk.Advance(30 * time.Second)
		sup.Step(context.Background())
		if starts.Load() != 2 {
			t.Fatalf("expected retry after clamped 30s backoff, starts=%d", starts.Load())
		}
	})

	t.Run("healthy_reset_and_journal_soak_reanchor_on_backward_jump", func(t *testing.T) {
		installDir, targetExe, prevExe, journalPath, _, _ := setupFakeInstall(t)
		clk := newFakeClock()
		store := &JournalStore{Now: clk.Now, InstallDir: installDir}
		if _, err := store.BeginPending(journalPath, "0.60.30", "0.60.29", targetExe, prevExe); err != nil {
			t.Fatal(err)
		}

		iid := "ins_skewHealthy01"
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{
				InstanceID:         iid,
				Autostart:          true,
				HealthyResetWindow: 5 * time.Minute,
			}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up"}
			}),
			StoppedCheck: func(Target) bool { return false },
			Now:          clk.Now,
			JournalPath:  journalPath,
			JournalStore: store,
			RequiredSoak: 5 * time.Minute,
		})
		// Seed prior fail count so we verify HealthyResetWindow behavior.
		sup.mu.Lock()
		sup.byID[iid].status.ConsecutiveFails = 3
		sup.mu.Unlock()

		sup.Step(context.Background())
		clk.Advance(-time.Hour)
		skewedNow := clk.Now()
		sup.Step(context.Background())

		ts := sup.Snapshot().Targets[0]
		if !ts.HealthySince.Equal(skewedNow) || ts.ConsecutiveFails != 3 {
			t.Fatalf("expected HealthySince re-anchored without premature reset: %+v (skewedNow=%v)", ts, skewedNow)
		}
		j, err := LoadJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		if j.State != StatePendingVerify {
			t.Fatalf("journal must not commit prematurely on backward jump: %q", j.State)
		}

		// After full 5m from skewedNow, both reset and commit occur!
		clk.Advance(5 * time.Minute)
		sup.Step(context.Background())
		if got := sup.Snapshot().Targets[0].ConsecutiveFails; got != 0 {
			t.Fatalf("expected ConsecutiveFails=0 after full healthy window post-skew, got %d", got)
		}
		j, err = LoadJournal(journalPath)
		if err != nil {
			t.Fatal(err)
		}
		if j.State != StateCommitted {
			t.Fatalf("expected committed after full soak post-skew, got %q", j.State)
		}
	})
}

func TestSupervisorCorruptStateNilCallbacksAndMissingBinary(t *testing.T) {
	t.Run("nil_callbacks_fail_safely_without_panic", func(t *testing.T) {
		sup := NewSupervisor(SupervisorConfig{
			Targets: []Target{{InstanceID: "ins_nilCb01", Autostart: true}},
			Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
				return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
			}),
			StoppedCheck: func(Target) bool { return false },
		})
		// Passing nil context to Step must not panic.
		sup.Step(nil) //nolint:staticcheck // intentionally testing nil ctx guard
		ts := sup.Snapshot().Targets[0]
		if ts.State != StatusRestarting || ts.LastError != ErrNoStarter.Error() {
			t.Fatalf("expected restarting with ErrNoStarter, got %+v", ts)
		}
		// drain with nil Stopper must not panic.
		sup.drain(context.Background())
	})

	t.Run("default_probe_handles_corrupt_and_missing_state", func(t *testing.T) {
		attachDir := t.TempDir()
		cellsDir := filepath.Join(attachDir, "cells")
		if err := os.MkdirAll(cellsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		corruptIID := "ins_corruptJson01"
		if err := os.WriteFile(filepath.Join(cellsDir, corruptIID+".json"), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		badPortIID := "ins_badPort01"
		badPortJSON := `{"instance_id":"ins_badPort01","port":70000,"token":"` + strings.Repeat("a", 64) + `","pid":1,"proc_start":"x"}`
		if err := os.WriteFile(filepath.Join(cellsDir, badPortIID+".json"), []byte(badPortJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		floatPortIID := "ins_floatPort01"
		floatPortJSON := `{"instance_id":"ins_floatPort01","port":1234.5,"token":"` + strings.Repeat("a", 64) + `","pid":1,"proc_start":"x"}`
		if err := os.WriteFile(filepath.Join(cellsDir, floatPortIID+".json"), []byte(floatPortJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		badTokIID := "ins_badTok01"
		badTokJSON := `{"instance_id":"ins_badTok01","port":8080,"token":"short","pid":1,"proc_start":"x"}`
		if err := os.WriteFile(filepath.Join(cellsDir, badTokIID+".json"), []byte(badTokJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		cases := []struct {
			name    string
			ctx     context.Context
			target  Target
			wantErr error
		}{
			{"canceled_ctx", canceledCtx, Target{InstanceID: "ins_missing01", AttachDir: attachDir}, context.Canceled},
			{"missing_file", context.Background(), Target{InstanceID: "ins_missing01", AttachDir: attachDir}, ErrProxyNotRunning},
			{"invalid_iid", context.Background(), Target{InstanceID: "../escape", AttachDir: attachDir}, ErrProxyNotRunning},
			{"corrupt_json", context.Background(), Target{InstanceID: corruptIID, AttachDir: attachDir}, ErrProxyNotRunning},
			{"port_out_of_range", context.Background(), Target{InstanceID: badPortIID, AttachDir: attachDir}, ErrProxyNotRunning},
			{"float_port", context.Background(), Target{InstanceID: floatPortIID, AttachDir: attachDir}, ErrProxyNotRunning},
			{"bad_token", context.Background(), Target{InstanceID: badTokIID, AttachDir: attachDir}, ErrProxyNotRunning},
			{"nil_ctx_missing", nil, Target{InstanceID: "ins_missing01", AttachDir: attachDir}, ErrProxyNotRunning},
		}
		probe := DefaultStatusProbe{Timeout: 500 * time.Millisecond}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := probe.Probe(tc.ctx, tc.target)
				if res.LocalHealthy || !errors.Is(res.Err, tc.wantErr) {
					t.Fatalf("Probe() = %+v, want LocalHealthy=false err=%v", res, tc.wantErr)
				}
			})
		}
	})

	t.Run("evaluate_status_obj_edge_cases", func(t *testing.T) {
		cases := []struct {
			name        string
			obj         cli.Obj
			wantHealthy bool
			wantWAN     bool
			wantRefusal bool
			wantErr     error
		}{
			{"nil_obj", nil, false, false, false, ErrProbeUnreachable},
			{"wrong_impl", cli.Obj{{K: "impl", V: "python"}, {K: "mesh", V: "up"}}, false, false, false, ErrWrongImpl},
			{"terminal_refusal", cli.Obj{{K: "impl", V: "go"}, {K: "mesh", V: "stopped"}}, false, false, true, ErrTerminalRefusal},
			{"empty_impl_connecting", cli.Obj{{K: "mesh", V: "connecting"}}, true, false, false, nil},
			{"go_impl_up", cli.Obj{{K: "impl", V: "go"}, {K: "mesh", V: "up"}}, true, true, false, nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := EvaluateStatusObj(tc.obj)
				if got.LocalHealthy != tc.wantHealthy || got.WANOnline != tc.wantWAN ||
					got.TerminalRefusal != tc.wantRefusal || !errors.Is(got.Err, tc.wantErr) {
					t.Fatalf("EvaluateStatusObj() = %+v, want healthy=%v wan=%v refusal=%v err=%v",
						got, tc.wantHealthy, tc.wantWAN, tc.wantRefusal, tc.wantErr)
				}
			})
		}
	})

	t.Run("default_starter_guards", func(t *testing.T) {
		stopped := Target{InstanceID: "ins_guard01", Harness: "agy-attach"}
		if err := DefaultStarter(context.Background(), Target{InstanceID: "bad"}, HostRunOptions{}); !errors.Is(err, ErrNoStarter) {
			t.Fatalf("invalid IID: got %v want ErrNoStarter", err)
		}
		if err := DefaultStarter(context.Background(), stopped, HostRunOptions{
			StoppedCheck: func(Target) bool { return true },
		}); !errors.Is(err, ErrStartSkipped) {
			t.Fatalf("stopped target: got %v want ErrStartSkipped", err)
		}
		if err := DefaultStarter(context.Background(), Target{InstanceID: "ins_guard02", Harness: "unknown-harness"}, HostRunOptions{
			StoppedCheck: func(Target) bool { return false },
		}); !errors.Is(err, ErrStartSkipped) {
			t.Fatalf("unknown harness: got %v want ErrStartSkipped", err)
		}
		if err := DefaultStarter(context.Background(), Target{InstanceID: "ins_guard03", Harness: "agy-attach"}, HostRunOptions{
			StoppedCheck:       func(Target) bool { return false },
			HasLiveSessionFunc: func(Target) bool { return true },
			StartHarnessFunc:   nil,
		}); !errors.Is(err, ErrNoStarter) {
			t.Fatalf("nil StartHarnessFunc: got %v want ErrNoStarter", err)
		}
	})
}
