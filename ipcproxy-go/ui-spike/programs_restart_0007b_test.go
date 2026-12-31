package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// 0007b Finding 1 (SERIOUS): pollLateWatchOnce cancelled w.cancelFn() and then
// passed that SAME cancelled ctx to findNewProgramProcess, relaunchPlanTargets,
// and verifyRestartRecovery. Real Windows/Linux ListProcesses returns ctx.Err()
// on a cancelled ctx, so user-reopened copies were missed and relaunches failed.
func TestRestart0007b_1_LateReopenUsesFreshContext(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	t.Run("late_auto_relaunch_succeeds_when_list_processes_enforces_ctx_cancel", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 71100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000071100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC)
		relaunchedCh := make(chan struct{}, 2)

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			sc := makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
			origList := sc.env.ListProcesses
			sc.env.ListProcesses = func(ctx context.Context) ([]ProcSample, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return origList(ctx)
			}
			return sc
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  100 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 10 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
				RelaunchApp: func(ctx context.Context, _ AppRelaunchSpec) error {
					if err := ctx.Err(); err != nil {
						return err
					}
					mu.Lock()
					procs = []ProcSample{
						{PID: 71199, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000091199, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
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
		if !res.NeedsSecondQuestion {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		// User saves -> old Antigravity closes cleanly.
		mu.Lock()
		procs = nil
		mu.Unlock()

		select {
		case <-relaunchedCh:
		case <-time.After(1 * time.Second):
			t.Fatal("0007b #1 RED: watcher never relaunched Antigravity (RelaunchApp saw cancelled ctx)")
		}

		pending := u.GetPendingProgramRestart()
		if !pending.OK || pending.Code != "restarted" || !pending.NewProcessAlive || pending.NewProcessPID != 71199 {
			t.Fatalf("0007b #1 RED: late reopen failed with cancelled ctx: got %+v, want Code=restarted NewProcessAlive=true PID=71199", pending)
		}
	})

	t.Run("user_reopened_copy_seen_and_not_duplicated_when_list_processes_enforces_ctx_cancel", func(t *testing.T) {
		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 71200, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000071200, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 2, 1, 0, 0, time.UTC)
		relaunchCalls := 0

		u := &UI{
			prefsDir: t.TempDir(),
			snap:     makeSnapWithCells([]map[string]any{}),
		}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner {
			sc := makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...)
			})
			origList := sc.env.ListProcesses
			sc.env.ListProcesses = func(ctx context.Context) ([]ProcSample, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return origList(ctx)
			}
			return sc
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
					relaunchCalls++
					mu.Unlock()
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		// Old process exits AND user manually opened a new Antigravity already!
		mu.Lock()
		procs = []ProcSample{
			{PID: 71288, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000091288, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		mu.Unlock()

		time.Sleep(80 * time.Millisecond)
		pending := u.GetPendingProgramRestart()
		mu.Lock()
		gotRelaunches := relaunchCalls
		mu.Unlock()
		if gotRelaunches != 0 || pending.Code != "restarted" || !pending.NewProcessAlive {
			t.Fatalf("0007b #1 RED: user-reopened Antigravity was missed (relaunchCalls=%d pending=%+v)", gotRelaunches, pending)
		}
	})
}

// 0007b Finding 2: Early return in forceEnd (still_running, force_failed,
// cells_unnamed, etc.) or execute (signal_failed after closing some windows)
// must keep watching AND must NOT delete the pending journal while Antigravity
// is still closing.
func TestRestart0007b_2_EarlyReturnKeepsWatchingAndPreservesJournal(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	t.Run("force_end_still_running_keeps_watching_and_reopens_when_it_exits", func(t *testing.T) {
		prefsDir := t.TempDir()
		journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 72100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000072100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		now := time.Date(2026, 12, 30, 2, 5, 0, 0, time.UTC)
		relaunchCalls := 0
		relaunchedCh := make(chan struct{}, 2)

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
				Now:                   func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
				Sleep:                 func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
				GracefulTimeout:       50 * time.Millisecond,
				ForceTimeout:          50 * time.Millisecond,
				PollInterval:          25 * time.Millisecond,
				VerifyRestartTimeout:  100 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 15 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
				ForceEndProc:          func(context.Context, restartTargetProc) error { return nil }, // stays alive past ForceTimeout!
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					relaunchCalls++
					procs = []ProcSample{
						{PID: 72199, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000092199, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					relaunchedCh <- struct{}{}
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		// ForceEnd returns early with still_running.
		fres := u.ForceEndProgramRestart(res.ForcePlanID, true)
		if fres.OK || fres.Code != "still_running" {
			t.Fatalf("expected still_running, got %+v", fres)
		}

		// Calling GetPendingProgramRestart while old PID 72100 is still closing
		// MUST report watching and MUST NOT delete the journal!
		midPending := u.GetPendingProgramRestart()
		if midPending.Code != "watching" {
			t.Fatalf("0007b #2 RED: after forceEnd still_running, GetPendingProgramRestart=%+v, want Code=watching", midPending)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("0007b #2 RED: journal was deleted while old Antigravity was still closing: %v", err)
		}

		// Now old Antigravity finishes exiting -> watcher must still be alive and reopen it!
		mu.Lock()
		procs = nil
		mu.Unlock()

		select {
		case <-relaunchedCh:
		case <-time.After(1 * time.Second):
			t.Fatal("0007b #2 RED: nobody was watching after forceEnd early return, so Antigravity stayed closed")
		}

		mu.Lock()
		got := relaunchCalls
		mu.Unlock()
		if got != 1 {
			t.Fatalf("expected relaunchCalls=1, got %d", got)
		}
	})

	t.Run("execute_signal_failed_after_closing_some_windows_keeps_watching", func(t *testing.T) {
		prefsDir := t.TempDir()
		journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 72201, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000072201, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
			{PID: 72202, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000072202, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		relaunchedCh := make(chan struct{}, 2)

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
				GracefulTimeout:       50 * time.Millisecond,
				PollInterval:          10 * time.Millisecond,
				VerifyRestartTimeout:  100 * time.Millisecond,
				VerifyPollInterval:    10 * time.Millisecond,
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 15 * time.Millisecond,
				GracefulCloseApp: func(_ context.Context, target restartTargetProc) error {
					if target.PID == 72201 {
						return nil // first window got close signal
					}
					return os.ErrPermission // second window failed!
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					procs = []ProcSample{
						{PID: 72299, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000092299, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
					}
					mu.Unlock()
					relaunchedCh <- struct{}{}
					return nil
				},
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if res.OK || res.Code != "signal_failed" {
			t.Fatalf("expected signal_failed, got %+v", res)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("expected journal preserved after partial signal_failed: %v", err)
		}
		if mid := u.GetPendingProgramRestart(); mid.Code != "watching" {
			t.Fatalf("0007b #2 RED (execute): expected Code=watching after partial signal_failed, got %+v", mid)
		}

		// Both processes finish closing from the first window's close signal -> watcher reopens!
		mu.Lock()
		procs = nil
		mu.Unlock()

		select {
		case <-relaunchedCh:
		case <-time.After(1 * time.Second):
			t.Fatal("0007b #2 RED (execute): nobody was watching after partial signal_failed, Antigravity stayed closed")
		}
	})

	t.Run("force_end_cells_unnamed_keeps_watching_and_offers_reopen_if_closed", func(t *testing.T) {
		prefsDir := t.TempDir()
		journalPath := filepath.Join(prefsDir, programsRestartJournalFilename)

		var mu sync.Mutex
		procs := []ProcSample{
			{PID: 72300, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000072300, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 2 * 1024 * 1024 * 1024},
		}
		cellsUnnamed := false
		now := time.Date(2026, 12, 30, 2, 6, 0, 0, time.UTC)

		u := &UI{prefsDir: prefsDir}
		u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			bad := cellsUnnamed
			mu.Unlock()
			if bad {
				return []ProgramLiveCell{{Name: "", Harness: "antigravity", State: "running", Busy: true}}, true
			}
			return []ProgramLiveCell{{Name: "build-box", Harness: "antigravity", State: "running", Busy: true}}, true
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
				LateWatchTimeout:      2 * time.Second,
				LateWatchPollInterval: 15 * time.Millisecond,
				GracefulCloseApp:      func(context.Context, restartTargetProc) error { return nil },
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.NeedsSecondQuestion {
			t.Fatalf("expected NeedsSecondQuestion, got %+v", res)
		}

		mu.Lock()
		cellsUnnamed = true
		mu.Unlock()
		fres := u.ForceEndProgramRestart(res.ForcePlanID, true)
		if fres.OK || fres.Code != "cells_unnamed" {
			t.Fatalf("expected cells_unnamed, got %+v", fres)
		}
		if mid := u.GetPendingProgramRestart(); mid.Code != "watching" {
			t.Fatalf("expected Code=watching after forceEnd cells_unnamed, got %+v", mid)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("journal must remain preserved while still running: %v", err)
		}

		// Antigravity later closes on its own -> watcher surfaces pending reopen note!
		mu.Lock()
		procs = nil
		mu.Unlock()
		pending := u.GetPendingProgramRestart()
		if !pending.OK || !pending.HasPending || !pending.CanReopen {
			t.Fatalf("expected pending reopen note after Antigravity closed following cells_unnamed refusal, got %+v", pending)
		}
	})
}

// 0007b Finding 3: On macOS, launching another .app bundle (e.g. iTerm.app or
// Calculator.app) from Antigravity's built-in terminal must NOT trigger
// "More than one copy of Antigravity is running".
func TestRestart0007b_3_MacOSUnrelatedAppBundleInTerminalNotCountedAsSecondCopy(t *testing.T) {
	enableProgramsRestartSwitches(t)

	agyBundle := "/Applications/Antigravity.app"
	agyExe := agyBundle + "/Contents/MacOS/Antigravity"
	procs := []ProcSample{
		{PID: 73100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000073100, ExePath: agyExe, BundlePath: agyBundle, BundleID: bundleIDAntigravity, MemoryBytes: 3 * 1024 * 1024 * 1024},
		{PID: 73101, ParentPID: 73100, OwnerID: "501", StartTimeUnixNano: 1700000073150, ExePath: "/bin/zsh", MemoryBytes: 10 * 1024 * 1024},
		{PID: 73102, ParentPID: 73101, OwnerID: "501", StartTimeUnixNano: 1700000073200, ExePath: "/Applications/iTerm.app/Contents/MacOS/iTerm2", BundlePath: "/Applications/iTerm.app", BundleID: "com.googlecode.iterm2", MemoryBytes: 100 * 1024 * 1024},
	}

	u := &UI{
		prefsDir: t.TempDir(),
		snap:     makeSnapWithCells([]map[string]any{}),
	}
	u.programsLiveScannerFn = func() *ProgramsLiveScanner {
		return makeFakeAntigravityMacFixture(agyBundle, func() []ProcSample { return procs })
	}

	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("0007b #3 RED: unrelated /Applications/iTerm.app in Antigravity terminal triggered refusal: %+v", plan)
	}
}

// 0007b Finding 4: Plain chats (not in any mesh / not a cell) running inside
// Antigravity's terminal must NOT trigger "cells_unnamed"; instead Question 1
// must allow Restart and disclose that those open chats will also close.
func TestRestart0007b_4_PlainChatInTerminalNotTreatedAsUnnamedCell(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"
	procs := []ProcSample{
		{PID: 74100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000074100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 3 * 1024 * 1024 * 1024},
		{PID: 74101, ParentPID: 74100, OwnerID: "501", StartTimeUnixNano: 1700000074150, ExePath: "/bin/zsh", MemoryBytes: 15 * 1024 * 1024},
		{PID: 74102, ParentPID: 74101, OwnerID: "501", StartTimeUnixNano: 1700000074200, ExePath: "/Users/alice/.local/bin/claude", MemoryBytes: 200 * 1024 * 1024},
	}

	snap := makeSnapWithCells([]map[string]any{
		{"name": "agy-cell", "instance_id": "ins_agy_1", "mesh_id": "m1", "harness": "antigravity", "state": "running", "busy": true},
	})
	// Plain unattached Claude Code chat in Antigravity's terminal: NOT in any mesh, NOT a cell!
	snap.Sessions = []status.Session{
		{
			PID:        74102,
			Live:       true,
			Cell:       "",
			Mesh:       "",
			InstanceID: "",
			A4SX:       false,
			Name:       "Refactor auth",
			Harness:    "claude-code",
		},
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
		t.Fatalf("0007b #4 RED: plain unattached chat wrongly refused Restart: %+v", plan)
	}
	if plan.CellsAtWork != 1 {
		t.Fatalf("plain chat is not a mesh cell; expected CellsAtWork=1, got %d", plan.CellsAtWork)
	}
	joinedLost := strings.Join(plan.WhatCouldBeLost, " | ")
	if !strings.Contains(joinedLost, "Refactor auth") {
		t.Fatalf("0007b #4 RED: Question 1 must disclose plain chat 'Refactor auth' running in terminal; WhatCouldBeLost=%v", plan.WhatCouldBeLost)
	}
}

// 0007b Finding 5: A terminal cell that starts between Question 1 (prepare) and
// the click (execute) must NOT be closed without having been named — execute
// must stop before signaling with cells_changed_meanwhile.
func TestRestart0007b_5_TerminalCellStartedBetweenPrepareAndExecuteStopsBeforeSignaling(t *testing.T) {
	enableProgramsRestartSwitches(t)

	bundle := "/Applications/Antigravity.app"
	mainExe := bundle + "/Contents/MacOS/Antigravity"

	var mu sync.Mutex
	procs := []ProcSample{
		{PID: 75100, ParentPID: 1, OwnerID: "501", StartTimeUnixNano: 1700000075100, ExePath: mainExe, BundlePath: bundle, BundleID: bundleIDAntigravity, MemoryBytes: 3 * 1024 * 1024 * 1024},
		{PID: 75101, ParentPID: 75100, OwnerID: "501", StartTimeUnixNano: 1700000075150, ExePath: "/bin/zsh", MemoryBytes: 15 * 1024 * 1024},
	}
	sessions := []status.Session{}
	signaled := 0

	u := &UI{
		prefsDir: t.TempDir(),
		takeFn: func(status.Amdx) status.Snapshot {
			mu.Lock()
			defer mu.Unlock()
			s := makeSnapWithCells([]map[string]any{
				{"name": "agy-cell", "instance_id": "ins_agy_1", "mesh_id": "m1", "harness": "antigravity", "state": "running", "busy": true},
			})
			s.Sessions = append([]status.Session(nil), sessions...)
			return *s
		},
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
			GracefulCloseApp: func(context.Context, restartTargetProc) error {
				signaled++
				return nil
			},
		}
	}

	// Step 1: Question 1 prepared when no terminal cell is running.
	plan := u.PrepareProgramRestart("antigravity")
	if !plan.OK {
		t.Fatalf("PrepareProgramRestart failed: %+v", plan)
	}

	// Step 2: Before the user clicks Restart, a new Claude cell starts inside Antigravity's terminal!
	mu.Lock()
	procs = append(procs, ProcSample{
		PID:               75102,
		ParentPID:         75101,
		OwnerID:           "501",
		StartTimeUnixNano: 1700000075200,
		ExePath:           "/Users/alice/.local/bin/claude",
		MemoryBytes:       200 * 1024 * 1024,
	})
	sessions = []status.Session{
		{PID: 75102, Live: true, Cell: "late-term-cell", InstanceID: "ins_late_1", Mesh: "m1", Harness: "claude-code", A4SX: true},
	}
	mu.Unlock()

	// Step 3: Execute MUST stop before signaling and name the newly started terminal cell!
	res := u.ExecuteProgramRestart(plan.PlanID, true)
	if res.OK || res.Code != "cells_changed_meanwhile" || signaled != 0 {
		t.Fatalf("0007b #5 RED: new terminal cell started between Prepare and Execute was NOT stopped: res=%+v signaled=%d", res, signaled)
	}
	if !strings.Contains(res.Summary, "late-term-cell") {
		t.Fatalf("0007b #5 RED: summary must name 'late-term-cell', got %q", res.Summary)
	}
}
