package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Hardening Fix 1:
//   - Update cell-recovery default wait MUST be >= 60 s (so Claude Code startup
//     doesn't falsely report "Did not come back").
//   - Both update recovery and journal recovery MUST check whether a cell is
//     already running BEFORE launching it, and skip launching if already running.
func TestHardening1_UpdateRecoveryWaitAtLeast60sAndSkipsAlreadyRunningCell(t *testing.T) {
	t.Run("default_verify_timeout_at_least_60s", func(t *testing.T) {
		env := fillUpdateEnvDefaults(ProgramsUpdateEnv{}, nil, "")
		if env.VerifyRecoveryTimeout < 60*time.Second {
			t.Fatalf("default VerifyRecoveryTimeout = %v, want >= 60s", env.VerifyRecoveryTimeout)
		}
	})

	t.Run("update_and_journal_recovery_skip_already_running_cell", func(t *testing.T) {
		claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               8101,
				ParentPID:         1,
				OwnerID:           "S-1-5-21-1000",
				StartTimeUnixNano: 1700000088101,
				ExePath:           claudePath,
				MemoryBytes:       200 * 1024 * 1024,
			},
		}
		liveCells := []ProgramLiveCell{
			{Name: "build-box", MeshID: "mesh-1", Harness: "claude-code", State: "running", Busy: true},
			{Name: "docs-bot", MeshID: "mesh-1", Harness: "claude-code", State: "stopped", Busy: false},
		}
		scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
			IsElevated:    func() bool { return false },
			GOOS:          "windows",
			HomeDir:       `C:\Users\fake`,
			LocalAppData:  `C:\Users\fake\AppData\Local`,
			CurrentUserID: func() string { return "S-1-5-21-1000" },
			ListProcesses: func(context.Context) ([]ProcSample, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProcSample(nil), procs...), nil
			},
			LookPath: func(name string) (string, error) {
				if name == "claude" {
					return claudePath, nil
				}
				return "", os.ErrNotExist
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
			Stat: func(p string) (fs.FileInfo, error) {
				if strings.EqualFold(p, claudePath) {
					return fakeUpdateFileInfo{name: "claude.exe"}, nil
				}
				return nil, os.ErrNotExist
			},
			ReadFile:   func(string) ([]byte, error) { return nil, os.ErrNotExist },
			ReadDir:    func(string) ([]fs.DirEntry, error) { return nil, os.ErrNotExist },
			IsWritable: func(string) bool { return true },
			RunCommand: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if len(args) == 1 && args[0] == "--version" {
					return []byte("2.1.356 (Claude Code)\n"), nil
				}
				return nil, errors.New("unexpected")
			},
			ReadAppx: func(context.Context, string) (ProgramMSIXInfo, bool, error) {
				return ProgramMSIXInfo{}, false, nil
			},
		})

		// Part A: Update recovery (recoverAndVerifyUpdateCells) skips already-running build-box, launches only docs-bot.
		journalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)
		journal := ProgramUpdateJournalEntry{
			Version:     1,
			UpdateID:    "upl_already_running",
			ProgramID:   "claude-code",
			ProgramName: "Claude Code",
			Stage:       updateStageRecoveringCells,
			CellsToRecover: []ProgramUpdateCellRecord{
				{CellName: "build-box", MeshID: "mesh-1", Harness: "claude-code", BinaryPath: claudePath, PID: 4101, StartTimeUnixNano: 1700000000111},
				{CellName: "docs-bot", MeshID: "mesh-1", Harness: "claude-code", BinaryPath: claudePath, PID: 4102, StartTimeUnixNano: 1700000000222},
			},
		}
		var launchedUpdate []string
		env := fillUpdateEnvDefaults(ProgramsUpdateEnv{
			GOOS:        "windows",
			JournalPath: journalPath,
			ReadCells: func() ([]ProgramLiveCell, bool) {
				mu.Lock()
				defer mu.Unlock()
				return append([]ProgramLiveCell(nil), liveCells...), true
			},
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				launchedUpdate = append(launchedUpdate, cell.CellName)
				if cell.CellName == "docs-bot" {
					procs = append(procs, ProcSample{
						PID:               8102,
						ParentPID:         1,
						OwnerID:           "S-1-5-21-1000",
						StartTimeUnixNano: 1700000088102,
						ExePath:           claudePath,
					})
					liveCells[1].State = "running"
					liveCells[1].Busy = true
				}
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 50 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, scanner, journalPath)

		stoppedMap := map[int]int64{4101: 1700000000111, 4102: 1700000000222}
		restored, missing, allRecovered, newAlive := recoverAndVerifyUpdateCells(
			context.Background(),
			scanner,
			env,
			&journal,
			stoppedMap,
			nil,
			false,
		)
		if !allRecovered || !newAlive || len(missing) != 0 || len(restored) != 2 {
			t.Fatalf("update recovery failed: restored=%v missing=%v allRecovered=%v newAlive=%v", restored, missing, allRecovered, newAlive)
		}
		if strings.Join(launchedUpdate, ",") != "docs-bot" {
			t.Fatalf("update recovery must skip already-running build-box and launch only docs-bot, launched=%v", launchedUpdate)
		}

		// Part B: Journal crash recovery (RecoverPendingProgramUpdates) also skips already-running build-box.
		mu.Lock()
		procs = procs[:1] // only build-box (PID 8101) is running
		liveCells[1].State = "stopped"
		liveCells[1].Busy = false
		mu.Unlock()

		pendingJournalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)
		if err := writeProgramUpdateJournal(pendingJournalPath, ProgramUpdateJournalEntry{
			Version:     1,
			UpdateID:    "upl_pending_already_running",
			ProgramID:   "claude-code",
			ProgramName: "Claude Code",
			Stage:       updateStageRecoveringCells,
			CellsToRecover: []ProgramUpdateCellRecord{
				{CellName: "build-box", MeshID: "mesh-1", Harness: "claude-code", BinaryPath: claudePath, PID: 4101, StartTimeUnixNano: 1700000000111},
				{CellName: "docs-bot", MeshID: "mesh-1", Harness: "claude-code", BinaryPath: claudePath, PID: 4102, StartTimeUnixNano: 1700000000222},
			},
		}); err != nil {
			t.Fatalf("write journal: %v", err)
		}

		var launchedJournal []string
		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS:        "windows",
			JournalPath: pendingJournalPath,
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				launchedJournal = append(launchedJournal, cell.CellName)
				return nil
			},
		}, nil, false)
		u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProgramLiveCell(nil), liveCells...), true
		}

		rec := u.RecoverPendingProgramUpdates()
		if !rec.OK || rec.Code != "recovered" || !rec.JournalCleared {
			t.Fatalf("RecoverPendingProgramUpdates failed: %+v", rec)
		}
		if strings.Join(launchedJournal, ",") != "docs-bot" {
			t.Fatalf("journal recovery must skip already-running build-box and launch only docs-bot, launched=%v", launchedJournal)
		}
	})
}

// Hardening Fix 2:
//   - Both Prepare and Execute (across Restart and Update paths) MUST create a
//     fresh context with a fresh timeout AFTER the fresh-cells read finishes,
//     so a slow 4-10 s fresh-cells read cannot eat up the scan/work deadline.
func TestHardening2_FreshContextAfterFreshCellsReadInPrepareAndExecute(t *testing.T) {
	t.Run("restart_prepare_and_execute_refresh_ctx_after_cells_read", func(t *testing.T) {
		enableProgramsRestartSwitches(t)
		bundle := "/Applications/Antigravity.app"
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               9100,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000009100,
				ExePath:           bundle + "/Contents/MacOS/Antigravity",
				BundlePath:        bundle,
				MemoryBytes:       2 * 1024 * 1024 * 1024,
			},
		}

		var lastCellsCtx context.Context
		var lastCellsDeadline time.Time
		var firstWorkCtx context.Context
		var firstWorkDeadline time.Time
		var captureWork bool

		scanner := makeFakeAntigravityMacFixture(bundle, func() []ProcSample {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProcSample(nil), procs...)
		})
		origList := scanner.env.ListProcesses
		scanner.env.ListProcesses = func(ctx context.Context) ([]ProcSample, error) {
			mu.Lock()
			if captureWork && firstWorkCtx == nil {
				firstWorkCtx = ctx
				firstWorkDeadline, _ = ctx.Deadline()
			}
			mu.Unlock()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return origList(ctx)
		}

		u := &UI{}
		u.programsLiveScannerFn = func() *ProgramsLiveScanner { return scanner }
		u.programsLiveCellsFn = func(ctx context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			if captureWork && lastCellsCtx == nil {
				lastCellsCtx = ctx
				lastCellsDeadline, _ = ctx.Deadline()
			}
			mu.Unlock()
			time.Sleep(40 * time.Millisecond)
			return []ProgramLiveCell{
				{Name: "build-box", Harness: "antigravity", State: "running", Busy: true},
			}, true
		}
		u.programsRestartEnvFn = func() ProgramsRestartEnv {
			return ProgramsRestartEnv{
				GracefulCloseApp: func(_ context.Context, _ restartTargetProc) error {
					mu.Lock()
					procs = nil
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(_ context.Context, _ AppRelaunchSpec) error {
					mu.Lock()
					procs = []ProcSample{
						{
							PID:               9101,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000099101,
							ExePath:           bundle + "/Contents/MacOS/Antigravity",
							BundlePath:        bundle,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					mu.Unlock()
					return nil
				},
				PollInterval:         5 * time.Millisecond,
				VerifyRestartTimeout: 50 * time.Millisecond,
				VerifyPollInterval:   5 * time.Millisecond,
			}
		}

		// Check PrepareProgramRestart
		mu.Lock()
		lastCellsCtx, firstWorkCtx = nil, nil
		lastCellsDeadline, firstWorkDeadline = time.Time{}, time.Time{}
		captureWork = true
		mu.Unlock()

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		if lastCellsCtx == nil || firstWorkCtx == nil {
			t.Fatalf("expected both cells and work contexts captured, got cells=%v work=%v", lastCellsCtx, firstWorkCtx)
		}
		if firstWorkCtx == lastCellsCtx || firstWorkDeadline.Equal(lastCellsDeadline) {
			t.Fatalf("PrepareProgramRestart reused cells context/deadline (%v == %v) instead of creating a fresh context after fresh-cells read", firstWorkDeadline, lastCellsDeadline)
		}
		if lastCellsCtx.Err() == nil {
			t.Fatal("PrepareProgramRestart must cancel cells read context before starting work")
		}

		// Check ExecuteProgramRestart
		mu.Lock()
		lastCellsCtx, firstWorkCtx = nil, nil
		lastCellsDeadline, firstWorkDeadline = time.Time{}, time.Time{}
		captureWork = true
		mu.Unlock()

		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if !res.OK {
			t.Fatalf("ExecuteProgramRestart failed: %+v", res)
		}
		if lastCellsCtx == nil || firstWorkCtx == nil {
			t.Fatalf("expected both cells and work contexts captured in Execute, got cells=%v work=%v", lastCellsCtx, firstWorkCtx)
		}
		if firstWorkCtx == lastCellsCtx || firstWorkDeadline.Equal(lastCellsDeadline) {
			t.Fatalf("ExecuteProgramRestart reused cells context/deadline (%v == %v) instead of creating a fresh context after fresh-cells read", firstWorkDeadline, lastCellsDeadline)
		}
		if lastCellsCtx.Err() == nil {
			t.Fatal("ExecuteProgramRestart must cancel cells read context before starting work")
		}
	})

	t.Run("update_prepare_and_execute_refresh_ctx_after_cells_read", func(t *testing.T) {
		scanner, procs, owned, _, mu := makeFakeClaudeUpdateFixture(t)
		var lastCellsCtx context.Context
		var lastCellsDeadline time.Time
		var firstWorkCtx context.Context
		var firstWorkDeadline time.Time
		var captureWork bool

		origList := scanner.env.ListProcesses
		scanner.env.ListProcesses = func(ctx context.Context) ([]ProcSample, error) {
			mu.Lock()
			if captureWork && firstWorkCtx == nil {
				firstWorkCtx = ctx
				firstWorkDeadline, _ = ctx.Deadline()
			}
			mu.Unlock()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return origList(ctx)
		}

		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS:               "windows",
			AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
			GracefulCloseCell: func(_ context.Context, target restartTargetProc) error {
				mu.Lock()
				var keep []ProcSample
				for _, p := range *procs {
					if p.PID != target.PID {
						keep = append(keep, p)
					}
				}
				*procs = keep
				mu.Unlock()
				return nil
			},
			RunUpdater:     func(context.Context, string, ...string) ([]byte, error) { return []byte("ok\n"), nil },
			MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				*procs = append(*procs, ProcSample{
					PID:               9200 + cell.PID%100,
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000099200 + int64(cell.PID),
					ExePath:           cell.BinaryPath,
				})
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 50 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, nil, false)
		u.programsLiveCellsFn = func(ctx context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			if captureWork && lastCellsCtx == nil {
				lastCellsCtx = ctx
				lastCellsDeadline, _ = ctx.Deadline()
			}
			mu.Unlock()
			time.Sleep(40 * time.Millisecond)
			return []ProgramLiveCell{
				{Name: "build-box", Harness: "claude-code", State: "running", Busy: true},
				{Name: "docs-bot", Harness: "claude-code", State: "running", Busy: true},
			}, true
		}

		// Check PrepareProgramUpdate
		mu.Lock()
		lastCellsCtx, firstWorkCtx = nil, nil
		lastCellsDeadline, firstWorkDeadline = time.Time{}, time.Time{}
		captureWork = true
		mu.Unlock()

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		if lastCellsCtx == nil || firstWorkCtx == nil {
			t.Fatalf("expected both cells and work contexts captured in PrepareProgramUpdate, got cells=%v work=%v", lastCellsCtx, firstWorkCtx)
		}
		if firstWorkCtx == lastCellsCtx || firstWorkDeadline.Equal(lastCellsDeadline) {
			t.Fatalf("PrepareProgramUpdate reused cells context/deadline (%v == %v) instead of creating a fresh context after fresh-cells read", firstWorkDeadline, lastCellsDeadline)
		}
		if lastCellsCtx.Err() == nil {
			t.Fatal("PrepareProgramUpdate must cancel cells read context before starting work")
		}

		// Check ExecuteProgramUpdate
		mu.Lock()
		lastCellsCtx, firstWorkCtx = nil, nil
		lastCellsDeadline, firstWorkDeadline = time.Time{}, time.Time{}
		captureWork = true
		mu.Unlock()

		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if !res.OK {
			t.Fatalf("ExecuteProgramUpdate failed: %+v", res)
		}
		if lastCellsCtx == nil || firstWorkCtx == nil {
			t.Fatalf("expected both cells and work contexts captured in ExecuteProgramUpdate, got cells=%v work=%v", lastCellsCtx, firstWorkCtx)
		}
		if firstWorkCtx == lastCellsCtx || firstWorkDeadline.Equal(lastCellsDeadline) {
			t.Fatalf("ExecuteProgramUpdate reused cells context/deadline (%v == %v) instead of creating a fresh context after fresh-cells read", firstWorkDeadline, lastCellsDeadline)
		}
		if lastCellsCtx.Err() == nil {
			t.Fatal("ExecuteProgramUpdate must cancel cells read context before starting work")
		}
	})
}

// Hardening Fix 3:
//   - Restored / recovered / already-running cells MUST be matched by
//     InstanceID when present (falling back to (MeshID, CellName) ONLY when
//     InstanceID is empty), never by name alone across meshes.
func TestHardening3_MatchRestoredCellsByInstanceIDNotNameAlone(t *testing.T) {
	t.Run("restart_does_not_collide_same_name_across_meshes_by_instance_id", func(t *testing.T) {
		enableProgramsRestartSwitches(t)
		bundle := "/Applications/Antigravity.app"
		var mu sync.Mutex
		procs := []ProcSample{
			{
				PID:               9300,
				ParentPID:         1,
				OwnerID:           "501",
				StartTimeUnixNano: 1700000009300,
				ExePath:           bundle + "/Contents/MacOS/Antigravity",
				BundlePath:        bundle,
				MemoryBytes:       2 * 1024 * 1024 * 1024,
			},
		}
		snapCells := []map[string]any{
			{"name": "worker", "instance_id": "ins_mesh_a", "mesh_id": "mesh-a", "harness": "antigravity", "state": "running", "busy": true},
		}

		u := &UI{
			takeFn: func(status.Amdx) status.Snapshot {
				mu.Lock()
				defer mu.Unlock()
				return *makeSnapWithCells(snapCells)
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
					mu.Lock()
					procs = nil
					mu.Unlock()
					return nil
				},
				RelaunchApp: func(context.Context, AppRelaunchSpec) error {
					mu.Lock()
					procs = []ProcSample{
						{
							PID:               9301,
							ParentPID:         1,
							OwnerID:           "501",
							StartTimeUnixNano: 1700000099301,
							ExePath:           bundle + "/Contents/MacOS/Antigravity",
							BundlePath:        bundle,
							MemoryBytes:       2 * 1024 * 1024 * 1024,
						},
					}
					// Only a DIFFERENT mesh's cell with the SAME name "worker" is online!
					snapCells = []map[string]any{
						{"name": "worker", "instance_id": "ins_mesh_b", "mesh_id": "mesh-b", "harness": "antigravity", "state": "running", "busy": true},
					}
					mu.Unlock()
					return nil
				},
				PollInterval:         5 * time.Millisecond,
				VerifyRestartTimeout: 40 * time.Millisecond,
				VerifyPollInterval:   5 * time.Millisecond,
			}
		}

		plan := u.PrepareProgramRestart("antigravity")
		if !plan.OK {
			t.Fatalf("PrepareProgramRestart failed: %+v", plan)
		}
		res := u.ExecuteProgramRestart(plan.PlanID, true)
		if res.OK || res.Code != "partial_recovery" {
			t.Fatalf("cell from another mesh with same name must NOT satisfy ins_mesh_a, got %+v", res)
		}
		if len(res.RestoredCells) != 0 || strings.Join(res.MissingCells, ",") != "worker" {
			t.Fatalf("expected RestoredCells=[] MissingCells=[worker], got restored=%v missing=%v", res.RestoredCells, res.MissingCells)
		}
	})

	t.Run("update_does_not_collide_same_name_across_meshes_by_instance_id", func(t *testing.T) {
		scanner, procs, owned, _, mu := makeFakeClaudeUpdateFixture(t)
		claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
		mu.Lock()
		*procs = []ProcSample{
			{PID: 9401, ParentPID: 1, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000009401, ExePath: claudePath, MemoryBytes: 180 * 1024 * 1024},
		}
		*owned = []OwnedClaudeCell{
			{CellName: "worker", InstanceID: "ins_mesh_a", MeshID: "mesh-a", Harness: "claude-code", PID: 9401, StartTimeUnixNano: 1700000009401, Cwd: `C:\fake\worker`, Busy: true},
		}
		snapCells := []map[string]any{
			{"name": "worker", "instance_id": "ins_mesh_a", "mesh_id": "mesh-a", "harness": "claude-code", "state": "running", "busy": true},
		}
		mu.Unlock()

		journalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)
		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS:               "windows",
			JournalPath:        journalPath,
			AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
			GracefulCloseCell: func(context.Context, restartTargetProc) error {
				mu.Lock()
				*procs = nil
				mu.Unlock()
				return nil
			},
			RunUpdater:     func(context.Context, string, ...string) ([]byte, error) { return []byte("updated\n"), nil },
			MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			RecoverCell: func(context.Context, ProgramUpdateCellRecord) error {
				mu.Lock()
				*procs = []ProcSample{
					{PID: 9402, ParentPID: 1, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000099402, ExePath: claudePath, MemoryBytes: 180 * 1024 * 1024},
				}
				// Only a DIFFERENT mesh's cell with the SAME name "worker" is online!
				snapCells = []map[string]any{
					{"name": "worker", "instance_id": "ins_mesh_b", "mesh_id": "mesh-b", "harness": "claude-code", "state": "running", "busy": true},
				}
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 40 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, nil, false)
		u.takeFn = func(status.Amdx) status.Snapshot {
			mu.Lock()
			defer mu.Unlock()
			return *makeSnapWithCells(snapCells)
		}

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK || res.Code != "partial_recovery" || res.CellsRestored {
			t.Fatalf("other mesh's worker (ins_mesh_b) must NOT satisfy ins_mesh_a, got %+v", res)
		}
		if len(res.RestoredCells) != 0 || strings.Join(res.MissingCells, ",") != "worker" {
			t.Fatalf("expected RestoredCells=[] MissingCells=[worker], got restored=%v missing=%v", res.RestoredCells, res.MissingCells)
		}
		if entry, err := readProgramUpdateJournal(journalPath); err != nil || entry == nil || len(entry.CellsToRecover) != 1 || entry.CellsToRecover[0].InstanceID != "ins_mesh_a" || entry.CellsToRecover[0].Recovered {
			t.Fatalf("expected journal kept with unrecovered ins_mesh_a, err=%v entry=%+v", err, entry)
		}
	})

	t.Run("fallback_to_mesh_and_name_when_instance_id_empty", func(t *testing.T) {
		scanner, procs, owned, _, mu := makeFakeClaudeUpdateFixture(t)
		claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
		mu.Lock()
		*procs = []ProcSample{
			{PID: 9501, ParentPID: 1, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000009501, ExePath: claudePath, MemoryBytes: 180 * 1024 * 1024},
		}
		*owned = []OwnedClaudeCell{
			{CellName: "worker", InstanceID: "", MeshID: "mesh-a", Harness: "claude-code", PID: 9501, StartTimeUnixNano: 1700000009501, Cwd: `C:\fake\worker`, Busy: true},
		}
		snapCells := []map[string]any{
			{"name": "worker", "mesh_id": "mesh-a", "harness": "claude-code", "state": "running", "busy": true},
		}
		mu.Unlock()

		u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
			GOOS:               "windows",
			AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				mu.Lock()
				defer mu.Unlock()
				return append([]OwnedClaudeCell(nil), (*owned)...), nil
			},
			GracefulCloseCell: func(context.Context, restartTargetProc) error {
				mu.Lock()
				*procs = nil
				mu.Unlock()
				return nil
			},
			RunUpdater:     func(context.Context, string, ...string) ([]byte, error) { return []byte("updated\n"), nil },
			MeasureVersion: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
			RecoverCell: func(context.Context, ProgramUpdateCellRecord) error {
				mu.Lock()
				*procs = []ProcSample{
					{PID: 9502, ParentPID: 1, OwnerID: "S-1-5-21-1000", StartTimeUnixNano: 1700000099502, ExePath: claudePath, MemoryBytes: 180 * 1024 * 1024},
				}
				// Different mesh with same name and empty InstanceID must NOT match!
				snapCells = []map[string]any{
					{"name": "worker", "mesh_id": "mesh-b", "harness": "claude-code", "state": "running", "busy": true},
				}
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 40 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, nil, false)
		u.takeFn = func(status.Amdx) status.Snapshot {
			mu.Lock()
			defer mu.Unlock()
			return *makeSnapWithCells(snapCells)
		}

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK || res.Code != "partial_recovery" {
			t.Fatalf("when InstanceID is empty, fallback (MeshID, Name) must still reject mesh-b for mesh-a, got %+v", res)
		}
	})
}

// Hardening Fix 4:
//   - isLaunchLockHeld MUST be strictly read-only and NEVER acquire or create a
//     file lock (no flock, LockFileEx, O_RDWR, O_CREATE, or O_EXCL).
//   - Must read PID read-only and check process liveness; handle missing/empty/
//     stale/corrupt lock files safely as not held.
func TestHardening4_IsLaunchLockHeldReadOnlyNeverAcquiresLock(t *testing.T) {
	t.Run("static_guard_no_lock_acquisition_in_isLaunchLockHeld", func(t *testing.T) {
		raw, err := os.ReadFile("programs_restart.go")
		if err != nil {
			t.Fatalf("read programs_restart.go: %v", err)
		}
		src := string(raw)
		start := strings.Index(src, "func isLaunchLockHeld(")
		if start < 0 {
			t.Fatal("func isLaunchLockHeld not found in programs_restart.go")
		}
		rest := src[start:]
		end := strings.Index(rest, "\n}\n")
		if end < 0 {
			t.Fatal("could not find end of isLaunchLockHeld")
		}
		body := rest[:end+3]
		for _, forbidden := range []string{"LockNB", "Flock", "LockFileEx", "O_RDWR", "O_CREATE", "O_EXCL"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("isLaunchLockHeld must be strictly read-only and never use %q; body:\n%s", forbidden, body)
			}
		}
	})

	t.Run("readonly_live_pid_detected_without_os_lock_and_without_racing_lock_acquirer", func(t *testing.T) {
		dir := t.TempDir()
		lockPath := filepath.Join(dir, "launch-default.lock")
		infoPath := filepath.Join(dir, "launch-default.json")
		if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		infoBytes, _ := json.Marshal(map[string]any{
			"v":       1,
			"pid":     os.Getpid(),
			"started": time.Now().Unix(),
			"cwd":     dir,
		})
		if err := os.WriteFile(infoPath, infoBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		// Live PID in launch-default.json must be detected as held WITHOUT acquiring any OS lock!
		if !isLaunchLockHeld(lockPath) {
			t.Fatal("isLaunchLockHeld returned false for live PID in launch-default.json")
		}

		// Plain PID inside .lock file directly (no .json) must also work read-only.
		plainLockPath := filepath.Join(dir, "launch-plain.lock")
		if err := os.WriteFile(plainLockPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(plainLockPath, 0o600) })
		if !isLaunchLockHeld(plainLockPath) {
			t.Fatal("isLaunchLockHeld returned false for read-only lock file containing live PID")
		}

		// Concurrent hammer: calling isLaunchLockHeld repeatedly must NEVER cause pf.LockNB to get ErrLocked.
		raceLockPath := filepath.Join(dir, "launch-race.lock")
		if err := os.WriteFile(raceLockPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		var stop atomic.Bool
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = isLaunchLockHeld(raceLockPath)
			}
		}()
		for i := 0; i < 60; i++ {
			f, err := pf.OpenNoFollow(raceLockPath, os.O_RDWR, 0)
			if err != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("open race lock: %v", err)
			}
			lerr := pf.LockNB(f.Fd())
			_ = f.Close()
			if errors.Is(lerr, pf.ErrLocked) {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("isLaunchLockHeld raced with real pf.LockNB acquisition on iteration %d!", i)
			}
		}
		stop.Store(true)
		wg.Wait()
	})

	t.Run("missing_empty_corrupt_and_stale_dead_pid_are_not_held", func(t *testing.T) {
		dir := t.TempDir()

		// Missing file
		if isLaunchLockHeld(filepath.Join(dir, "launch-missing.lock")) {
			t.Fatal("missing lock file must not be reported as held")
		}

		// Empty .lock with no .json (released lock)
		emptyLock := filepath.Join(dir, "launch-empty.lock")
		if err := os.WriteFile(emptyLock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if isLaunchLockHeld(emptyLock) {
			t.Fatal("empty lock file without info json must not be reported as held")
		}

		// Corrupt .json
		corruptLock := filepath.Join(dir, "launch-corrupt.lock")
		corruptInfo := filepath.Join(dir, "launch-corrupt.json")
		_ = os.WriteFile(corruptLock, []byte("not-a-pid"), 0o600)
		_ = os.WriteFile(corruptInfo, []byte("{broken json"), 0o600)
		if isLaunchLockHeld(corruptLock) {
			t.Fatal("corrupt lock/info files must not be reported as held")
		}

		// Non-positive PID
		zeroLock := filepath.Join(dir, "launch-zero.lock")
		zeroInfo := filepath.Join(dir, "launch-zero.json")
		_ = os.WriteFile(zeroLock, nil, 0o600)
		_ = os.WriteFile(zeroInfo, []byte(`{"v":1,"pid":0}`), 0o600)
		if isLaunchLockHeld(zeroLock) {
			t.Fatal("pid=0 must not be reported as held")
		}

		// Real exited child process PID (stale lock after crash)
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperNoopExit$")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start noop child: %v", err)
		}
		deadPID := cmd.Process.Pid
		_ = cmd.Wait()

		staleLock := filepath.Join(dir, "launch-stale.lock")
		staleInfo := filepath.Join(dir, "launch-stale.json")
		_ = os.WriteFile(staleLock, nil, 0o600)
		_ = os.WriteFile(staleInfo, []byte(`{"v":1,"pid":`+strconv.Itoa(deadPID)+`}`), 0o600)
		if isLaunchLockHeld(staleLock) {
			t.Fatalf("stale dead PID %d must not be reported as held", deadPID)
		}
	})
}

func TestHelperNoopExit(t *testing.T) {}

// Hardening Fix 5:
//   - relaunchCellViaOpenAgain MUST pass StopExistingConfirmed: false (never true).
//   - When SidebarLaunchAsCell refuses because stop confirmation is needed,
//     nothing is stopped and relaunchCellViaOpenAgain returns an error so the
//     cell is reported honestly as missing / could not restart.
func TestHardening5_RelaunchCellViaOpenAgainNeverPassesStopExistingConfirmed(t *testing.T) {
	t.Run("static_guard_stop_existing_confirmed_false", func(t *testing.T) {
		raw, err := os.ReadFile("programs_update_rpc.go")
		if err != nil {
			t.Fatalf("read programs_update_rpc.go: %v", err)
		}
		src := string(raw)
		if strings.Contains(src, "StopExistingConfirmed: true") {
			t.Fatal("programs_update_rpc.go MUST NEVER pass StopExistingConfirmed: true")
		}
		if !strings.Contains(src, "StopExistingConfirmed: false") {
			t.Fatal("programs_update_rpc.go must explicitly pass StopExistingConfirmed: false")
		}
	})

	t.Run("refuses_without_stopping_when_sidebar_requires_stop_confirmation", func(t *testing.T) {
		u := newTestSidebarUI(t)
		if err := u.AcceptCellLaunchConsent(); err != nil {
			t.Fatalf("AcceptCellLaunchConsent: %v", err)
		}

		prevExtra := sidebarExtraChatsFn
		prevDiscover := discoverOpenChatsFn
		prevDetect := sidebarDetectHarnessesFn
		prevLaunch := sidebarLaunchFn
		t.Cleanup(func() {
			sidebarExtraChatsFn = prevExtra
			discoverOpenChatsFn = prevDiscover
			sidebarDetectHarnessesFn = prevDetect
			sidebarLaunchFn = prevLaunch
		})

		discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:         "cell:m1/alpha",
					Title:      "alpha",
					Program:    sessionbackup.ProgramClaudeCode,
					Harness:    "claude",
					IsCell:     true,
					Live:       true,
					CellName:   "alpha",
					MeshID:     "m1",
					InstanceID: "ins_alpha_1",
				},
			}
		}
		sidebarDetectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
			return []status.HarnessInfo{
				{Name: "Claude Code", Installed: true},
			}
		}

		stopOrLaunchCalls := 0
		sidebarLaunchFn = func(_ *UI, item SidebarChatItem, _ string, targetProgram string) SidebarActionResult {
			stopOrLaunchCalls++
			return SidebarActionResult{OK: true, ChatID: item.ID, Code: "ok", TargetProgram: targetProgram}
		}

		err := u.relaunchCellViaOpenAgain(context.Background(), ProgramUpdateCellRecord{
			CellName:   "alpha",
			InstanceID: "ins_alpha_1",
			MeshID:     "m1",
			ChatID:     "cell:m1/alpha",
			Harness:    "claude-code",
			Cwd:        t.TempDir(),
		})
		if err == nil {
			t.Fatal("relaunchCellViaOpenAgain must return an error when SidebarLaunchAsCell refuses without stop confirmation")
		}
		if stopOrLaunchCalls != 0 {
			t.Fatalf("expected 0 stop/relaunch calls when StopExistingConfirmed is false, got %d", stopOrLaunchCalls)
		}
	})
}

// Hardening Fix 6:
//   - Antigravity "How your cells come back" wording in
//     assets/programs_restart_copy.json must be honest plain human text and
//     must NOT promise automatic comeback before a real trial proves it.
func TestHardening6_AntigravityHowCellsComeBackHonestWording(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/programs_restart_copy.json")
	if err != nil {
		t.Fatalf("read assets/programs_restart_copy.json: %v", err)
	}
	var cp programsRestartCopy
	if err := json.Unmarshal(raw, &cp); err != nil {
		t.Fatalf("unmarshal programs_restart_copy.json: %v", err)
	}
	got := strings.TrimSpace(cp.HowCellsReturnAntigravity)
	if got == "" {
		t.Fatal("how_cells_return_antigravity must not be empty")
	}
	if strings.Contains(strings.ToLower(got), "by themselves") || strings.Contains(strings.ToLower(got), "as soon as antigravity is open again") {
		t.Fatalf("how_cells_return_antigravity must not over-promise automatic comeback: %q", got)
	}
	const want = "Open the chat of each cell again once Antigravity is back. Messages that came meanwhile wait in its inbox."
	if got != want {
		t.Fatalf("how_cells_return_antigravity = %q, want %q", got, want)
	}
}

// defaultRelaunchApp must reap spawned child processes
// via goroutine cmd.Wait() instead of cmd.Process.Release() (which leaves
// finished /usr/bin/open as a zombie until the app exits).
func TestHardeningBonus_DefaultRelaunchAppReapsChildWithWait(t *testing.T) {
	for _, fname := range []string{
		"programs_restart_darwin.go",
		"programs_restart_linux.go",
		"programs_restart_windows.go",
	} {
		raw, err := os.ReadFile(fname)
		if err != nil {
			t.Fatalf("read %s: %v", fname, err)
		}
		src := string(raw)
		if strings.Contains(src, "cmd.Process.Release()") {
			t.Fatalf("%s must reap child via cmd.Wait() instead of cmd.Process.Release()", fname)
		}
		if !strings.Contains(src, "go func() { _ = cmd.Wait() }()") {
			t.Fatalf("%s must reap relaunched child via go func() { _ = cmd.Wait() }()", fname)
		}
	}
}

// Security check: programs_update.go must invoke
// external version probes through scanner.run() (which refuses when elevated),
// never bypassing it via scanner.env.RunCommand directly.
func TestHardeningBonus_UpdateMeasureVersionUsesScannerRun(t *testing.T) {
	raw, err := os.ReadFile("programs_update.go")
	if err != nil {
		t.Fatalf("read programs_update.go: %v", err)
	}
	if strings.Contains(string(raw), "scanner.env.RunCommand") {
		t.Fatal("programs_update.go must use scanner.run() instead of scanner.env.RunCommand")
	}

	called := false
	scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated: func() bool { return true },
		RunCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			called = true
			return []byte("2.1.400"), nil
		},
	})
	env := fillUpdateEnvDefaults(ProgramsUpdateEnv{}, scanner, "")
	got := env.MeasureVersion(context.Background(), ProgramLiveEntry{BinaryPath: "/tmp/claude"})
	if called {
		t.Fatal("MeasureVersion bypassed scanner.run() and executed command while elevated")
	}
	if got != "" {
		t.Fatalf("MeasureVersion while elevated = %q, want empty", got)
	}
}
