package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Restart #3: "Save?" stays open > 10 s (or past the 60 s force-plan TTL, or after Cancel),
// then the user saves and Antigravity closes on its own. Must NOT end with "expired"
// and leave Antigravity closed, and must NEVER relaunch twice concurrently.
func TestRestartReading3_LateExitAfterTimeoutAndAfterCancel(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	t.Run("late_exit_after_60s_force_plan_ttl_relaunches", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               30100,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000030100,
				ExePath:           mainExe,
				BundlePath:        bundle,
				BundleID:          bundleIDAntigravity,
				MemoryBytes:       4 * 1024 * 1024 * 1024,
			},
		}
		now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
		relaunchCount := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap: makeSnapWithCells([]map[string]any{
				{"name": "build-box", "harness": "antigravity", "state": "running", "busy": true},
			}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now: func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					return now
				},
				Sleep: func(_ context.Context, d time.Duration) {
					mu.Lock()
					now = now.Add(d)
					mu.Unlock()
				},
				PlanTTL:              60 * time.Second,
				GracefulTimeout:      10 * time.Second,
				PollInterval:         2 * time.Second,
				VerifyRestartTimeout: 100 * time.Millisecond,
				VerifyPollInterval:   25 * time.Millisecond,
				LateWatchTimeout:     -1, // isolate ForceEndProgramRestart past-TTL path
				GracefulCloseApp:     func(context.Context, restartTargetProc) error { return nil },
				ForceEndProc: func(context.Context, restartTargetProc) error {
					t.Errorf("ForceEndProc must not be called when Antigravity already exited cleanly")
					return nil
				},
				RelaunchApp: func(_ context.Context, _ AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = []ProcSample{
						{
							PID:               30199,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000090199,
							ExePath:           mainExe,
							BundlePath:        bundle,
							BundleID:          bundleIDAntigravity,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion after 10 s Save? prompt, got %+v", res)
		}

		// User spends 90 s (> 60 s force-plan TTL) on "Save?", saves, and Antigravity closes cleanly.
		mu.Lock()
		now = now.Add(90 * time.Second)
		procs = nil
		mu.Unlock()

		lateRes := u.ForceEndProgramRestart(res.ForcePlanID, true)
		if !lateRes.OK || relaunchCount != 1 {
			t.Fatalf("expected clean late relaunch past 60s TTL, got OK=%v Code=%q Summary=%q relaunchCount=%d",
				lateRes.OK, lateRes.Code, lateRes.Summary, relaunchCount)
		}
	})

	t.Run("background_watcher_auto_relaunches_and_blocks_duplicate", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 30200, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000030200, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 1, 1, 0, 0, time.UTC)
		relaunchCount := 0
		relaunchedCh := make(chan struct{}, 4)

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  50 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 10 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = []ProcSample{
						{PID: 30299, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090299, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					relaunchedCh <- struct{}{}
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		// User clicks Save after the 10 s wait -> Antigravity exits on its own.
		mu.Lock()
		procs = nil
		mu.Unlock()

		select {
		case <-relaunchedCh:
		case <-time.After(1 * time.Second):
			t.Fatal("background watcher did not automatically relaunch Antigravity after late clean exit")
		}

		// Polling GetPendingProgramRestart reports the completed late restart cleanly.
		pending := u.GetPendingProgramRestart()
		if !pending.OK || pending.Code != "restarted" || !pending.NewProcessAlive {
			t.Fatalf("GetPendingProgramRestart = %+v, want OK=true Code=restarted NewProcessAlive=true", pending)
		}

		// Calling ForceEndProgramRestart afterwards must NOT relaunch a second time!
		dupRes := u.ForceEndProgramRestart(res.ForcePlanID, true)
		if !dupRes.OK {
			t.Fatalf("ForceEndProgramRestart after watcher handled it: got %+v, want OK=true", dupRes)
		}
		mu.Lock()
		gotRelaunches := relaunchCount
		mu.Unlock()
		if gotRelaunches != 1 {
			t.Fatalf("duplicate relaunch occurred! relaunchCount=%d, want 1", gotRelaunches)
		}
	})

	t.Run("cancel_then_late_exit_offers_reopen_and_reopens", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 30300, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000030300, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 1, 2, 0, 0, time.UTC)
		relaunchCount := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  50 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 10 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = []ProcSample{
						{PID: 30399, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090399, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		// User clicks Cancel on the second question.
		cres := u.CancelProgramRestart(res.ForcePlanID)
		if !cres.OK || cres.Code != "watching_after_cancel" {
			t.Fatalf("CancelProgramRestart = %+v, want OK=true Code=watching_after_cancel", cres)
		}

		// Antigravity still finishes closing after Cancel.
		mu.Lock()
		procs = nil
		mu.Unlock()

		// Wait briefly for watcher or poll immediately via GetPendingProgramRestart.
		pending := u.GetPendingProgramRestart()
		if !pending.OK || !pending.HasPending || pending.Code != "closed_after_cancel" || !pending.CanReopen {
			t.Fatalf("expected closed_after_cancel with CanReopen=true, got %+v", pending)
		}
		if relaunchCount != 0 {
			t.Fatalf("must not silently auto-relaunch after Cancel before user clicks Open, got relaunchCount=%d", relaunchCount)
		}

		// User clicks "Open Antigravity" -> reopens cleanly!
		rres := u.ResolvePendingProgramRestart("reopen")
		if !rres.OK || rres.Code != "reopened" || !rres.NewProcessAlive || relaunchCount != 1 {
			t.Fatalf("ResolvePendingProgramRestart(reopen) = %+v relaunchCount=%d, want OK=true Code=reopened relaunchCount=1", rres, relaunchCount)
		}
	})

	t.Run("concurrent_force_end_and_watcher_never_double_relaunch", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 30400, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000030400, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 1, 3, 0, 0, time.UTC)
		relaunchCount := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				ForceTimeout:          50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  50 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 5 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
				ForceEndProc:          func(context.Context, restartTargetProc) error { return nil },
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCount++
					procs = []ProcSample{
						{PID: 30499, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090499, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		// Exit processes right as ForceEnd and GetPendingProgramRestart race concurrently!
		mu.Lock()
		procs = nil
		mu.Unlock()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = u.ForceEndProgramRestart(res.ForcePlanID, true)
		}()
		go func() {
			defer wg.Done()
			_ = u.GetPendingProgramRestart()
		}()
		wg.Wait()

		mu.Lock()
		got := relaunchCount
		mu.Unlock()
		if got != 1 {
			t.Fatalf("concurrent watcher + ForceEnd caused relaunchCount=%d, want exactly 1", got)
		}
	})
}

// Restart #4: Question 1 must mention built-in terminals AND name/count cells
// of other programs running inside Antigravity's integrated terminals (and refuse
// safely if any descendant cell cannot be named).
func TestRestartReading4_TerminalsAndOtherProgramCellsNamedInQuestion1(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"
	procs := []ProcSample{
		{PID: 40100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000040100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 4 * 1024 * 1024 * 1024},
		{PID: 40101, ParentPID: 40100, OwnerID: "501", StartTimeUnixNano: 1700000040200, ExePath: "/bin/zsh", MemoryBytes: 20 * 1024 * 1024},
		{PID: 40102, ParentPID: 40101, OwnerID: "501", StartTimeUnixNano: 1700000040300, ExePath: "/Users/alice/.local/bin/claude", MemoryBytes: 250 * 1024 * 1024},
		// External Claude cell NOT under Antigravity (must NOT be blamed on Antigravity).
		{PID: 40999, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000040400, ExePath: "/Users/alice/.local/bin/claude", MemoryBytes: 200 * 1024 * 1024},
	}

	t.Run("names_and_counts_terminal_cells_and_mentions_terminals", func(t *testing.T) {
		snap := makeSnapWithCells([]map[string]any{
			{"name": "agy-cell", "instance_id": "ins_agy_1", "mesh_id": "m1", "harness": "antigravity", "state": "running", "busy": true},
			{"name": "term-claude", "instance_id": "ins_tc_1", "mesh_id": "m1", "harness": "claude-code", "state": "running", "busy": true},
			{"name": "outside-claude", "instance_id": "ins_oc_1", "mesh_id": "m1", "harness": "claude-code", "state": "running", "busy": true},
		})
		snap.Sessions = []status.Session{
			{PID: 40102, Live: true, Cell: "term-claude", InstanceID: "ins_tc_1", Mesh: "m1", Harness: "claude-code"},
			{PID: 40999, Live: true, Cell: "outside-claude", InstanceID: "ins_oc_1", Mesh: "m1", Harness: "claude-code"},
		}

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     snap,
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}

		allQ1Text := strings.ToLower(plan.WhatHappens + " " + strings.Join(plan.WhatCouldBeLost, " "))
		if !strings.Contains(allQ1Text, "terminal") {
			t.Errorf("Question 1 must mention built-in terminals; WhatHappens=%q WhatCouldBeLost=%v", plan.WhatHappens, plan.WhatCouldBeLost)
		}
		if !strings.Contains(strings.Join(plan.WhatCouldBeLost, " "), "term-claude") {
			t.Errorf("Question 1 WhatCouldBeLost should name descendant terminal cell 'term-claude': %v", plan.WhatCouldBeLost)
		}

		hasTermClaude := false
		hasOutsideClaude := false
		for _, n := range plan.NamedCells {
			if n == "term-claude" {
				hasTermClaude = true
			}
			if n == "outside-claude" {
				hasOutsideClaude = true
			}
		}
		if !hasTermClaude {
			t.Errorf("descendant cell 'term-claude' running inside Antigravity's terminal missing from NamedCells=%v", plan.NamedCells)
		}
		if hasOutsideClaude {
			t.Errorf("unrelated external cell 'outside-claude' must not be listed in Antigravity NamedCells=%v", plan.NamedCells)
		}
		if plan.CellsAtWork != 2 {
			t.Errorf("CellsAtWork = %d, want 2 (agy-cell + term-claude); Title=%q", plan.CellsAtWork, plan.Title)
		}
	})

	t.Run("refuses_when_descendant_terminal_cell_unnamed", func(t *testing.T) {
		snap := makeSnapWithCells([]map[string]any{
			{"name": "agy-cell", "instance_id": "ins_agy_1", "mesh_id": "m1", "harness": "antigravity", "state": "running", "busy": true},
		})
		snap.Sessions = []status.Session{
			{PID: 40102, Live: true, Cell: "  ", Mesh: "m1", A4SX: true, Harness: "claude-code"},
		}
		u := &UI{
			prefsDir: t.TempDir(),
			snap:     snap,
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
		}
		plan := u.PrepareProgramRestart("antigravity")
		if plan.OK || plan.Code != "cells_unnamed" {
			t.Fatalf("unnamed descendant cell inside Antigravity terminal must be refused with cells_unnamed, got %+v", plan)
		}
	})
}

// Restart #5: A process already gone while signals are sent must be treated as
// done ("Gone = done"), NOT fail with "Couldn't end" and leave Antigravity closed.
func TestRestartReading5_ProcessAlreadyGoneWhileSignalingIsDone(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	t.Run("graceful_signal_process_already_gone", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 50101, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000050101, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
			{PID: 50102, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000050102, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		relaunched := 0
		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				GracefulTimeout:      100 * time.Millisecond,
				PollInterval:         10 * time.Millisecond,
				VerifyRestartTimeout: 100 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				GracefulCloseApp: func(_ context.Context, target restartTargetProc) error {
					mu.Lock()
					defer mu.Unlock()
					if target.PID == 50101 {
						procs = nil
						return nil
					}
					return os.ErrProcessDone
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunched++
					procs = []ProcSample{
						{PID: 50199, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090199, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.OK || res.Code != "restarted" || relaunched != 1 {
			t.Fatalf("already-gone process stopped restart instead of relaunching: res=%+v relaunched=%d", res, relaunched)
		}
	})

	t.Run("force_end_process_already_gone_esrch", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 50201, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000050201, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 1, 5, 0, 0, time.UTC)
		relaunched := 0
		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                  func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:      50 * time.Millisecond,
				ForceTimeout:         50 * time.Millisecond,
				PollInterval:         25 * time.Millisecond,
				VerifyRestartTimeout: 50 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				LateWatchTimeout:     -1,
				GracefulCloseApp:     func(context.Context, restartTargetProc) error { return nil },
				ForceEndProc: func(context.Context, restartTargetProc) error {
					mu.Lock()
					procs = nil
					mu.Unlock()
					return syscall.ESRCH
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunched++
					procs = []ProcSample{
						{PID: 50299, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090299, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion || res.ForcePlanID == "" {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}
		fres := u.ForceEndProgramRestart(res.ForcePlanID, true)
		if !fres.OK || fres.Code != "restarted_after_force" || relaunched != 1 {
			t.Fatalf("ESRCH stopped restart with Couldn't end instead of relaunching: fres=%+v relaunched=%d", fres, relaunched)
		}
	})

	t.Run("pid_reuse_and_owner_mismatch_never_treated_as_gone", func(t *testing.T) {
		if isProcessGoneErr(errors.New("pid_start_time_mismatch")) {
			t.Fatal("pid_start_time_mismatch must NOT be treated as process_gone")
		}
		if isProcessGoneErr(errors.New("owner_mismatch")) {
			t.Fatal("owner_mismatch must NOT be treated as process_gone")
		}
	})
}

// Restart #6: Refuse restart when elevated/administrator, scrub A4SX_* and
// secret env vars on relaunch across all OSes, and honestly disclose in
// Question 1 that custom launch arguments are not preserved.
func TestRestartReading6_RefuseElevatedScrubEnvAndDiscloseArgs(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"
	procs := []ProcSample{
		{PID: 60100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000060100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 3 * 1024 * 1024 * 1024},
	}

	t.Run("refuse_when_elevated_in_prepare_and_execute", func(t *testing.T) {
		elevated := true
		signaled := 0
		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			sc := makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
			sc.env.IsElevated = func() bool { return elevated }
			return sc
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					signaled++
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if plan.OK || plan.Code != "elevated_not_allowed" {
			t.Fatalf("PrepareProgramRestart while elevated: got %+v, want OK=false Code=elevated_not_allowed", plan)
		}

		// Prepare while normal, then become elevated before Execute -> still refused with 0 signals!
		elevated = false
		plan2 := u.PrepareProgramRestart("antigravity")
		if !plan2.OK {
			t.Fatalf("PrepareProgramRestart while non-elevated failed: %+v", plan2)
		}
		elevated = true
		res := u.ExecuteProgramRestart(plan2.PlanID, true)
		if res.OK || res.Code != "elevated_not_allowed" || signaled != 0 {
			t.Fatalf("ExecuteProgramRestart while elevated: got %+v signaled=%d", res, signaled)
		}
	})

	t.Run("scrub_a4sx_env_in_os_relaunchers_and_spec", func(t *testing.T) {
		for _, fname := range []string{"programs_restart_windows.go", "programs_restart_linux.go", "programs_restart_darwin.go"} {
			raw, err := os.ReadFile(fname)
			if err != nil {
				t.Fatalf("read %s: %v", fname, err)
			}
			if !strings.Contains(string(raw), "scrubA4SXEnv(") {
				t.Errorf("%s does not call scrubA4SXEnv when relaunching Antigravity", fname)
			}
		}

		var mu sync.Mutex
		liveProcs := append([]ProcSample(nil), procs...)
		var capturedEnv []string
		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			sc := makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), liveProcs...)
			})
			sc.env.IsElevated = func() bool { return false }
			return sc
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Environ: func() []string {
					return []string{
						"PATH=/usr/bin:/bin",
						"HOME=/Users/alice",
						"A4SX_APP_PROGRAMS_RESTART=1",
						"A4SX_CELL_KEY=super-secret-cell-key",
						"AMDX_SESSION_TOKEN=super-secret-token",
						"ANTHROPIC_API_KEY=sk-ant-secret",
					}
				},
				GracefulTimeout:      50 * time.Millisecond,
				PollInterval:         10 * time.Millisecond,
				VerifyRestartTimeout: 50 * time.Millisecond,
				VerifyPollInterval:   10 * time.Millisecond,
				GracefulCloseApp: func(context.Context, restartTargetProc) error {
					mu.Lock()
					liveProcs = nil
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(_ context.Context, spec AppRelaunchSpec) error {
					mu.Lock()
					capturedEnv = append([]string(nil), spec.Env...)
					liveProcs = []ProcSample{
						{PID: 60199, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090199, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.OK {
			t.Fatalf("ExecuteProgramRestart failed: %+v", res)
		}
		joined := strings.Join(capturedEnv, "\n")
		for _, leaked := range []string{"A4SX_", "AMDX_", "super-secret"} {
			if strings.Contains(joined, leaked) {
				t.Fatalf("a4sx env var %q leaked into relaunch env: %v", leaked, capturedEnv)
			}
		}
		if !strings.Contains(joined, "PATH=/usr/bin:/bin") || !strings.Contains(joined, "HOME=/Users/alice") || !strings.Contains(joined, "ANTHROPIC_API_KEY=sk-ant-secret") {
			t.Fatalf("safe/user env vars missing after scrub: %v", capturedEnv)
		}
	})

	t.Run("question1_discloses_args", func(t *testing.T) {
		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			sc := makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
			sc.env.IsElevated = func() bool { return false }
			return sc
		}
		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		allQ1 := strings.ToLower(plan.WhatHappens + " " + strings.Join(plan.WhatCouldBeLost, " "))
		if !strings.Contains(allQ1, "start options") && !strings.Contains(allQ1, "command-line") && !strings.Contains(allQ1, "arguments") && !strings.Contains(allQ1, "flags") {
			t.Fatalf("Question 1 must disclose start options/arguments: %v", plan.WhatCouldBeLost)
		}
	})
}

// Restart #7: Two distinct Antigravity binary/bundle paths running -> refuse
// in Prepare and Execute with ZERO signals sent.
func TestRestartReading7_TwoAntigravityPathsRefusedBeforeClosing(t *testing.T) {
	enableProgramsRestartSwitches(t)

	var mu sync.Mutex
	procs := []ProcSample{
		{PID: 70101, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000070101, ExePath: "/opt/antigravity/antigravity", MemoryBytes: 2 * 1024 * 1024 * 1024},
		{PID: 70102, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000070102, ExePath: "/home/alice/mytools/antigravity", MemoryBytes: 50 * 1024 * 1024},
	}

	signaled := 0
	u := &UI{
		prefsDir: t.TempDir(),
		snap:     makeSnapWithCells([]map[string]any{}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return NewProgramsLiveScanner(ProgramsLiveEnv{
			GOOS:          "linux",
			HomeDir:       "/home/alice",
			CurrentUserID: func() string { return "1000" },
			IsElevated:    func() bool { return false },
			ListProcesses: func(context.Context) ([]ProcSample, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...), nil
			},
			Stat: func(p string) (fs.FileInfo, error) {
				if p == "/opt/antigravity/antigravity" || p == "/home/alice/mytools/antigravity" {
					return fakeFileInfo{name: filepath.Base(p)}, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
			LookPath:     func(string) (string, error) { return "", errors.New("not found") },
			EvalSymlinks: func(p string) (string, error) { return p, nil },
			IsWritable:   func(string) bool { return true },
			RunCommand:   func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") },
		})
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				signaled++
				return nil
			},
		}
	}

	// Sub-case A: Refused in Prepare.
	plan := u.PrepareProgramRestart("antigravity")
	if plan.OK || plan.Code != "multiple_install_paths" {
		t.Fatalf("two distinct antigravity paths must be refused in Prepare: %+v", plan)
	}

	// Sub-case B: One path during Prepare, second path appears before Execute -> refused with ZERO signals!
	mu.Lock()
	procs = []ProcSample{
		{PID: 70101, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000070101, ExePath: "/opt/antigravity/antigravity", MemoryBytes: 2 * 1024 * 1024 * 1024},
	}
	mu.Unlock()
	plan2 := u.PrepareProgramRestart("antigravity")
	if !plan2.OK {
		t.Fatalf("single install path Prepare failed: %+v", plan2)
	}
	mu.Lock()
	procs = append(procs, ProcSample{PID: 70102, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000070102, ExePath: "/home/alice/mytools/antigravity", MemoryBytes: 50 * 1024 * 1024})
	mu.Unlock()
	res := u.ExecuteProgramRestart(plan2.PlanID, true)
	if res.OK || res.Code != "multiple_install_paths" || signaled != 0 {
		t.Fatalf("second path appearing before Execute must be refused with 0 signals: res=%+v signaled=%d", res, signaled)
	}

	// Sub-case C: Two windows from the EXACT SAME path -> allowed!
	mu.Lock()
	procs = []ProcSample{
		{PID: 70101, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000070101, ExePath: "/opt/antigravity/antigravity", MemoryBytes: 2 * 1024 * 1024 * 1024},
		{PID: 70103, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000070103, ExePath: "/opt/antigravity/antigravity", MemoryBytes: 1 * 1024 * 1024 * 1024},
	}
	mu.Unlock()
	plan3 := u.PrepareProgramRestart("antigravity")
	if !plan3.OK {
		t.Fatalf("two windows from the SAME path must be allowed, got %+v", plan3)
	}
}

// Restart #8: Missing start/launch file must be refused BEFORE closing anything
// (both in Prepare and if removed between Prepare and Execute).
func TestRestartReading8_MissingLaunchFileRefusedBeforeClosing(t *testing.T) {
	enableProgramsRestartSwitches(t)

	exePath := "/opt/antigravity/antigravity"
	var mu sync.Mutex
	exeExists := false
	exeIsDir := false
	procs := []ProcSample{
		{PID: 80100, ParentPID: 1, OwnerID: "1000", StartTimeUnixNano: 1700000080100, ExePath: exePath, MemoryBytes: 2 * 1024 * 1024 * 1024},
	}

	gracefulCalls := 0
	u := &UI{
		prefsDir: t.TempDir(),
		snap:     makeSnapWithCells([]map[string]any{}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return NewProgramsLiveScanner(ProgramsLiveEnv{
			GOOS:          "linux",
			HomeDir:       "/home/alice",
			CurrentUserID: func() string { return "1000" },
			IsElevated:    func() bool { return false },
			ListProcesses: func(context.Context) ([]ProcSample, error) { return procs, nil },
			Stat: func(p string) (fs.FileInfo, error) {
				mu.Lock()
				ok := exeExists && p == exePath
				isDir := exeIsDir
				mu.Unlock()
				if ok {
					return fakeFileInfo{name: filepath.Base(p), dir: isDir}, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile:     func(string) ([]byte, error) { return nil, os.ErrNotExist },
			LookPath:     func(string) (string, error) { return "", errors.New("not found") },
			EvalSymlinks: func(p string) (string, error) { return p, nil },
			IsWritable:   func(string) bool { return true },
			RunCommand:   func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not found") },
		})
	}
	u.programsRestartEnvFn = func() ProgramsRestartEnv {
		return ProgramsRestartEnv{
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				gracefulCalls++
				return nil
			},
			RelaunchApp: func(context.Context, AppRelaunchSpec) error {
				return os.ErrNotExist
			},
		}
	}

	// Sub-case A: Launch file already missing during Prepare.
	plan := u.PrepareProgramRestart("antigravity")
	if plan.OK || plan.Code != "relaunch_target_missing" {
		t.Fatalf("missing launch file must be refused in Prepare: %+v", plan)
	}

	// Sub-case B: Present during Prepare, deleted before Execute -> ZERO signals!
	mu.Lock()
	exeExists = true
	mu.Unlock()
	plan2 := u.PrepareProgramRestart("antigravity")
	if !plan2.OK {
		t.Fatalf("PrepareProgramRestart with existing launch file failed: %+v", plan2)
	}
	mu.Lock()
	exeExists = false
	mu.Unlock()
	res := u.ExecuteProgramRestart(plan2.PlanID, true)
	if res.OK || res.Code != "relaunch_target_missing" || gracefulCalls != 0 {
		t.Fatalf("missing launch file must be refused BEFORE closing (gracefulCalls=%d, res=%+v)", gracefulCalls, res)
	}

	// Sub-case C: Launch path is a directory -> refused before closing!
	mu.Lock()
	exeExists = true
	exeIsDir = true
	mu.Unlock()
	plan3 := u.PrepareProgramRestart("antigravity")
	if plan3.OK || plan3.Code != "relaunch_target_missing" {
		t.Fatalf("directory as launch executable must be refused: %+v", plan3)
	}
}

// Restart #9: If app/computer stops mid-restart, a secret-free restart journal
// remains on disk so startup detects Antigravity stayed closed, shows a clear note,
// and lets the user open Antigravity again or dismiss (and clears automatically if
// Antigravity is already running again).
func TestRestartReading9_InterruptedRestartJournalAndStartupNote(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	t.Run("interrupted_journal_detected_at_startup_and_reopened", func(t *testing.T) {
		prefsDir := t.TempDir()
		journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 90100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		relaunchShouldFail := true
		relaunchCalls := 0

		makeUI := func() *UI {
			u := &UI{
				prefsDir: prefsDir,
				snap:     makeSnapWithCells([]map[string]any{}),
			}
			u.programsLiveScannerFn = func() *ProgramsLiveScanner {
				return makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
					mu.Lock()
					defer mu.Unlock()
					return append([]ProcSample(nil), procs...)
				})
			}
			u.programsRestartEnvFn = func() ProgramsRestartEnv {
				return ProgramsRestartEnv{
					GracefulTimeout:      50 * time.Millisecond,
					PollInterval:         10 * time.Millisecond,
					VerifyRestartTimeout: 50 * time.Millisecond,
					VerifyPollInterval:   10 * time.Millisecond,
					GracefulCloseApp: func(context.Context, restartTargetProc) error {
						mu.Lock()
						procs = nil
						mu.Unlock()
						return nil
					},
					RelaunchApp: func(context.Context, AppRelaunchSpec) error {
						mu.Lock()
						defer mu.Unlock()
						relaunchCalls++
						if relaunchShouldFail {
							return errors.New("app_interrupted")
						}
						procs = []ProcSample{
							{PID: 90199, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000099199, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
						}
						return nil
					},
				}
			}
			return u
		}

		// First app run: closes Antigravity, fails/crashes before reopen -> journal persists!
		u1 := makeUI()
		plan := u1.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		execRes := u1.ExecuteProgramRestart(plan.PlanID, true)
		if execRes.OK {
			t.Fatalf("expected interrupted restart to fail, got %+v", execRes)
		}

		raw, err := os.ReadFile(journalPath)
		if err != nil {
			t.Fatalf("expected restart journal %s to exist, err=%v", journalPath, err)
		}
		// Verify journal is secret-free valid JSON.
		var j ProgramRestartJournalEntry
		if err := json.Unmarshal(raw, &j); err != nil {
			t.Fatalf("invalid journal JSON: %v", err)
		}
		if j.ProgramID != "antigravity" || j.BundlePath != bundle || j.Stage == "" || j.StartedAt == "" {
			t.Fatalf("unexpected journal entry: %+v", j)
		}
		for _, forbidden := range []string{"token", "secret", "password", "api_key"} {
			if strings.Contains(strings.ToLower(string(raw)), forbidden) {
				t.Fatalf("journal must be secret-free, found %q in %s", forbidden, string(raw))
			}
		}

		// Fresh app instance (simulating app restart after crash!):
		u2 := makeUI()
		pending := u2.GetPendingProgramRestart()
		if !pending.OK || !pending.HasPending || pending.Code != "interrupted" || !pending.CanReopen {
			t.Fatalf("startup GetPendingProgramRestart = %+v, want OK=true HasPending=true Code=interrupted CanReopen=true", pending)
		}
		if pending.ReopenLabel == "" || pending.DismissLabel == "" || pending.Summary == "" {
			t.Fatalf("pending startup note missing labels/summary: %+v", pending)
		}

		// User clicks "Open Antigravity" -> reopens cleanly and deletes the journal!
		mu.Lock()
		relaunchShouldFail = false
		mu.Unlock()
		rres := u2.ResolvePendingProgramRestart("reopen")
		if !rres.OK || rres.Code != "reopened" || !rres.NewProcessAlive {
			t.Fatalf("ResolvePendingProgramRestart(reopen) = %+v, want OK=true Code=reopened NewProcessAlive=true", rres)
		}
		if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("journal must be deleted after successful reopen, stat err=%v", err)
		}
	})

	t.Run("startup_clears_journal_automatically_when_already_running", func(t *testing.T) {
		prefsDir := t.TempDir()
		journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)
		if err := writeProgramRestartJournal(journalPath, ProgramRestartJournalEntry{
			Version:     1,
			ProgramID:   "antigravity",
			ProgramName: "Antigravity",
			GOOS:        "darwin",
			ExePath:     mainExe,
			BundlePath:  bundle,
			Stage:       "closing",
			StartedAt:   time.Now().UTC().Format(time.RFC3339),
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		}); err != nil {
			t.Fatal(err)
		}

		procs := []ProcSample{
			{PID: 90200, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000090200, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		u := &UI{
			prefsDir: prefsDir,
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return procs })
		}

		pending := u.GetPendingProgramRestart()
		if !pending.OK || pending.HasPending || pending.Code != "already_running" {
			t.Fatalf("expected already_running with HasPending=false, got %+v", pending)
		}
		if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale journal must be removed when Antigravity is already running, stat err=%v", err)
		}
	})

	t.Run("startup_dismiss_clears_journal", func(t *testing.T) {
		prefsDir := t.TempDir()
		journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)
		if err := writeProgramRestartJournal(journalPath, ProgramRestartJournalEntry{
			Version:     1,
			ProgramID:   "antigravity",
			ProgramName: "Antigravity",
			GOOS:        "darwin",
			ExePath:     mainExe,
			BundlePath:  bundle,
			Stage:       "closed",
			StartedAt:   time.Now().UTC().Format(time.RFC3339),
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		}); err != nil {
			t.Fatal(err)
		}

		u := &UI{
			prefsDir: prefsDir,
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			return makeFakeAntigravityMacFixture(bundle, func() []ProcSample { return nil })
		}
		dres := u.ResolvePendingProgramRestart("dismiss")
		if !dres.OK || dres.Code != "dismissed" {
			t.Fatalf("ResolvePendingProgramRestart(dismiss) = %+v, want OK=true Code=dismissed", dres)
		}
		if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("journal must be deleted after dismiss, stat err=%v", err)
		}
	})

	t.Run("frontend_startup_banner_and_cancel_watch_contract", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node not on PATH")
		}
		script := `
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const src = fs.readFileSync(path.join("assets", "programs_live.js"), "utf8").replace(/^\s*import\s+[^;]+;\s*/m, "");
const pageDOMSrc = fs.readFileSync(path.join("testdata", "page_dom.js"), "utf8");

async function flush() {
  for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
}

(async () => {
  const calls = [];
  const sandbox = {
    console, require, setTimeout, clearTimeout, setInterval, clearInterval, setImmediate,
    Promise, Map, Set, Array, Object, String, Number, Boolean, Math, JSON,
    Call: {
      ByName: (name, ...args) => {
        calls.push([name, ...args]);
        if (name === "main.UI.Info") return Promise.resolve({ programs_live: true, programs_restart: true });
        if (name === "main.UI.GetPendingProgramRestart") {
          return Promise.resolve({
            ok: true,
            has_pending: true,
            code: "interrupted",
            program_id: "antigravity",
            program_name: "Antigravity",
            can_reopen: true,
            summary: "Antigravity was closing for a restart when a4sx stopped, and it is still closed. Open it again?",
            reopen_label: "Open Antigravity",
            dismiss_label: "Dismiss",
          });
        }
        if (name === "main.UI.ResolvePendingProgramRestart") {
          return Promise.resolve({ ok: true, code: "reopened", summary: "Antigravity opened again." });
        }
        if (name === "main.UI.GetProgramsLiveStatus") {
          return Promise.resolve({ enabled: true, os: "windows", running_count: 1, programs: [] });
        }
        return Promise.resolve({});
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(pageDOMSrc, sandbox);
  vm.runInContext(` + "`" + `
    El.prototype.insertBefore = function (node, ref) {
      if (node.parentNode) node.remove();
      node.parentNode = this;
      const idx = ref ? this.childNodes.indexOf(ref) : -1;
      if (idx < 0) this.childNodes.push(node);
      else this.childNodes.splice(idx, 0, node);
      return node;
    };
    document.readyState = "complete";
    globalThis.__doc = document;
  ` + "`" + `, sandbox);

  vm.runInContext(src, sandbox);
  await flush();

  const banner = sandbox.__doc.getElementById("programs-restart-pending-banner");
  assert(banner, "startup pending restart banner must appear even before More > Programs is opened");
  assert(banner.textContent.includes("Antigravity was closing for a restart when a4sx stopped"), "banner must show interrupted summary");

  const reopenBtn = banner.querySelector('button[data-pending-restart-action="reopen"]');
  assert(reopenBtn, "Open Antigravity button must exist");
  reopenBtn.click();
  await flush();

  const resolveCalls = calls.filter((c) => c[0] === "main.UI.ResolvePendingProgramRestart");
  assert.deepStrictEqual(resolveCalls, [["main.UI.ResolvePendingProgramRestart", "reopen"]]);
  assert.strictEqual(sandbox.__doc.getElementById("programs-restart-pending-banner"), null, "banner must clear after reopen");
})().catch((e) => { console.error(e); process.exit(1); });
`
		cmd := exec.Command(node, "-e", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("frontend startup banner test failed: %v\n%s", err, out)
		}
	})
}
