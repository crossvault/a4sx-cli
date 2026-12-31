package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Helper subprocess for TestUpdate0011_4_UpdaterSuccessLeavesHelperAliveTimeoutKillsHelper.
func TestHelperUpdater0011(t *testing.T) {
	mode := os.Getenv("A4SX_TEST_0011_HELPER_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "child":
		time.Sleep(10 * time.Second)
		return
	case "parent_success":
		child := exec.Command(os.Args[0], "-test.run=^TestHelperUpdater0011$")
		child.Env = append(os.Environ(), "A4SX_TEST_0011_HELPER_MODE=child")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		fmt.Printf("HELPER_CHILD_PID=%d\n", child.Process.Pid)
		os.Exit(0)
	case "parent_hang":
		child := exec.Command(os.Args[0], "-test.run=^TestHelperUpdater0011$")
		child.Env = append(os.Environ(), "A4SX_TEST_0011_HELPER_MODE=child")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		fmt.Printf("HELPER_CHILD_PID=%d\n", child.Process.Pid)
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func killPIDBestEffort(pid int) {
	if pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil && p != nil {
		_ = p.Kill()
	}
}

func parseHelperChildPID(out []byte) int {
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "HELPER_CHILD_PID=") {
			pid, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "HELPER_CHILD_PID=")))
			if pid > 0 {
				return pid
			}
		}
	}
	return 0
}

// Patch 0011 Fix #1:
// When GracefulCloseCell removes the process AND returns an error (e.g.
// StopCellInMesh timed out after stopping the cell), that cell MUST NEVER be
// lost without a word — neither as the first cell nor as the second cell.
func TestUpdate0011_1_CloseErrorThatStillStoppedCellIsRecovered(t *testing.T) {
	runCase := func(t *testing.T, failOnCell string, wantRecovered []string) {
		t.Helper()
		scanner, procs, owned, _, mu := makeFakeClaudeUpdateFixture(t)
		claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
		liveCells := []ProgramLiveCell{
			{Name: "build-box", Harness: "claude-code", State: "running", Busy: true},
			{Name: "docs-bot", Harness: "claude-code", State: "running", Busy: true},
		}
		var recovered []string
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
			GracefulCloseCell: func(_ context.Context, target restartTargetProc) error {
				mu.Lock()
				var keepProcs []ProcSample
				for _, p := range *procs {
					if p.PID != target.PID {
						keepProcs = append(keepProcs, p)
					}
				}
				*procs = keepProcs
				var keepCells []ProgramLiveCell
				for _, c := range liveCells {
					if c.Name != target.CellName {
						keepCells = append(keepCells, c)
					}
				}
				liveCells = keepCells
				mu.Unlock()
				if target.CellName == failOnCell {
					return errors.New("a4sx_stop_cell: stop timed out")
				}
				return nil
			},
			RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
				t.Error("updater must NOT run when stopping cells errored")
				return nil, nil
			},
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				recovered = append(recovered, cell.CellName)
				*procs = append(*procs, ProcSample{
					PID:               8100 + cell.PID%100,
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000098100 + int64(cell.PID),
					ExePath:           claudePath,
				})
				liveCells = append(liveCells, ProgramLiveCell{
					Name: cell.CellName, Harness: "claude-code", State: "running", Busy: true,
				})
				mu.Unlock()
				return nil
			},
			StopTimeout:           30 * time.Millisecond,
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 100 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, nil, false)

		u.programsLiveCellsFn = func(context.Context) ([]ProgramLiveCell, bool) {
			mu.Lock()
			defer mu.Unlock()
			return append([]ProgramLiveCell(nil), liveCells...), true
		}

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK {
			t.Fatalf("expected failure when GracefulCloseCell errored, got %+v", res)
		}
		if strings.Join(recovered, ",") != strings.Join(wantRecovered, ",") {
			t.Fatalf("expected stopped cell(s) %v to be recovered, got recovered=%v result=%+v", wantRecovered, recovered, res)
		}
		if !res.CellsRestored || len(res.MissingCells) != 0 {
			t.Fatalf("expected CellsRestored=true MissingCells=nil after recovery, got %+v", res)
		}
	}

	t.Run("first_cell_close_error_still_stopped_is_recovered", func(t *testing.T) {
		runCase(t, "build-box", []string{"build-box"})
	})
	t.Run("second_cell_close_error_still_stopped_is_recovered", func(t *testing.T) {
		runCase(t, "docs-bot", []string{"build-box", "docs-bot"})
	})
	t.Run("first_cell_close_error_still_alive_keeps_journal_no_double_launch", func(t *testing.T) {
		scanner, _, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		journalPath := filepath.Join(t.TempDir(), programsUpdateJournalFilename)
		var recoverCalls atomic.Int32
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
				return errors.New("a4sx_stop_cell: refused")
			},
			RecoverCell: func(context.Context, ProgramUpdateCellRecord) error {
				recoverCalls.Add(1)
				return nil
			},
			StopTimeout:           20 * time.Millisecond,
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 30 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, *cells, true)

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK || res.Code != "cells_still_running" || res.CellsRestored {
			t.Fatalf("expected cells_still_running with CellsRestored=false when old PID stayed alive, got %+v", res)
		}
		if recoverCalls.Load() != 0 {
			t.Fatalf("must NOT double-launch cell whose old PID is still alive; recoverCalls=%d", recoverCalls.Load())
		}
		j, err := readProgramUpdateJournal(journalPath)
		if err != nil || j == nil {
			t.Fatalf("journal must be kept when asked-to-stop cell stayed alive; err=%v j=%+v", err, j)
		}
		var sawAsked bool
		for _, c := range j.CellsToRecover {
			if c.CellName == "build-box" && c.AskedToStop && !c.Recovered {
				sawAsked = true
			}
		}
		if !sawAsked {
			t.Fatalf("expected build-box recorded with AskedToStop=true Recovered=false in journal, got %+v", j.CellsToRecover)
		}
	})
}

// Patch 0011 Fix #2:
// MeasureVersion must retry slow first starts (up to ~60s default) and
// distinguish timeout from binary-missing / broken-after-update.
func TestUpdate0011_2_MeasureVersionRetriesUpTo60sAndDistinguishesTimeout(t *testing.T) {
	t.Run("default_measure_version_timeout_at_least_60s", func(t *testing.T) {
		env := fillUpdateEnvDefaults(ProgramsUpdateEnv{GOOS: "windows"}, nil, "")
		if env.MeasureVersionTimeout < 60*time.Second {
			t.Fatalf("default MeasureVersionTimeout = %v, want >= 60s", env.MeasureVersionTimeout)
		}
	})

	t.Run("slow_first_attempt_succeeds_on_retry", func(t *testing.T) {
		scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		var attempts atomic.Int32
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
			RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
				return []byte("updated\n"), nil
			},
			MeasureVersion: func(_ context.Context, _ ProgramLiveEntry) string {
				if attempts.Add(1) <= 2 {
					return "" // slow/locked first attempts
				}
				return "2.1.356"
			},
			MeasureVersionTimeout:      200 * time.Millisecond,
			MeasureVersionPollInterval: 5 * time.Millisecond,
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				*procs = append(*procs, ProcSample{
					PID:               8200 + cell.PID%100,
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000098200 + int64(cell.PID),
					ExePath:           cell.BinaryPath,
				})
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 80 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, *cells, true)

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if !res.OK || res.Code != "updated" || res.AfterVersion != "2.1.356" {
			t.Fatalf("expected slow first start to retry and return updated (2.1.356), got %+v (attempts=%d)", res, attempts.Load())
		}
		if attempts.Load() != 3 {
			t.Fatalf("expected 3 attempts before success, got %d", attempts.Load())
		}
	})

	t.Run("persistent_timeout_returns_version_check_timed_out_and_recovers_cells", func(t *testing.T) {
		scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
		var attempts atomic.Int32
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
			RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
				return []byte("updated\n"), nil
			},
			MeasureVersionErr: func(_ context.Context, _ ProgramLiveEntry) (string, error) {
				attempts.Add(1)
				return "", context.DeadlineExceeded
			},
			MeasureVersionTimeout:      40 * time.Millisecond,
			MeasureVersionPollInterval: 5 * time.Millisecond,
			RecoverCell: func(_ context.Context, cell ProgramUpdateCellRecord) error {
				mu.Lock()
				*procs = append(*procs, ProcSample{
					PID:               8300 + cell.PID%100,
					ParentPID:         1,
					OwnerID:           "S-1-5-21-1000",
					StartTimeUnixNano: 1700000098300 + int64(cell.PID),
					ExePath:           cell.BinaryPath,
				})
				mu.Unlock()
				return nil
			},
			PollInterval:          5 * time.Millisecond,
			VerifyRecoveryTimeout: 80 * time.Millisecond,
			VerifyPollInterval:    5 * time.Millisecond,
		}, *cells, true)

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK || res.Code != "version_check_timed_out" {
			t.Fatalf("expected Code=version_check_timed_out on persistent timeout, got %+v", res)
		}
		wantSummary := "Claude Code was updated, but it didn't say its version within a minute. Open it once, then click Look again."
		if res.Summary != wantSummary {
			t.Fatalf("timeout summary = %q, want %q", res.Summary, wantSummary)
		}
		if strings.Contains(strings.ToLower(res.Summary), "no longer starts") {
			t.Fatalf("timeout summary must NOT say 'no longer starts': %q", res.Summary)
		}
		if !res.CellsRestored || strings.Join(res.RestoredCells, ",") != "build-box,docs-bot" {
			t.Fatalf("cells must still be recovered on version_check_timed_out, got %+v", res)
		}
		if attempts.Load() < 2 {
			t.Fatalf("expected multiple retry attempts before timeout, got %d", attempts.Load())
		}
	})

	t.Run("non_timeout_failure_returns_program_broken_after_update_with_approved_copy", func(t *testing.T) {
		scanner, procs, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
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
			RunUpdater: func(context.Context, string, ...string) ([]byte, error) {
				return []byte("Done\n"), nil
			},
			MeasureVersionErr: func(_ context.Context, _ ProgramLiveEntry) (string, error) {
				return "", os.ErrNotExist
			},
			MeasureVersionTimeout:      1 * time.Second,
			MeasureVersionPollInterval: 5 * time.Millisecond,
			RecoverCell:                func(context.Context, ProgramUpdateCellRecord) error { return errors.New("missing") },
			PollInterval:               5 * time.Millisecond,
			VerifyRecoveryTimeout:      30 * time.Millisecond,
			VerifyPollInterval:         5 * time.Millisecond,
		}, *cells, true)

		plan := u.PrepareProgramUpdate("claude-code")
		if !plan.OK {
			t.Fatalf("PrepareProgramUpdate failed: %+v", plan)
		}
		res := u.ExecuteProgramUpdate(plan.UpdatePlanID, true)
		if res.OK || res.Code != "program_broken_after_update" {
			t.Fatalf("expected Code=program_broken_after_update, got %+v", res)
		}
		if !strings.Contains(res.Summary, "Install it again from https://code.claude.com.") {
			t.Fatalf("broken-after-update summary missing approved 'Install it again from ...' copy: %q", res.Summary)
		}
	})
}

// Patch 0011 Fix #3:
// DismissPendingProgramUpdate ("Leave them stopped") clears ONLY the journal,
// leaves cell/state files untouched, returns exact approved copy, and unblocks PrepareProgramUpdate.
func TestUpdate0011_3_LeaveThemStoppedClearsOnlyJournalUnblocksUpdate(t *testing.T) {
	scanner, _, owned, cells, mu := makeFakeClaudeUpdateFixture(t)
	stateDir := t.TempDir()
	journalPath := filepath.Join(stateDir, programsUpdateJournalFilename)
	cellsFilePath := filepath.Join(stateDir, "cells.json")
	chatFilePath := filepath.Join(stateDir, "chat-history.json")
	origCellsData := []byte(`{"cells":["build-box","docs-bot"]}`)
	origChatData := []byte(`{"messages":["hello"]}`)
	if err := os.WriteFile(cellsFilePath, origCellsData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chatFilePath, origChatData, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := writeProgramUpdateJournal(journalPath, ProgramUpdateJournalEntry{
		Version:     1,
		UpdateID:    "upl_stuck_0011",
		ProgramID:   "claude-code",
		ProgramName: "Claude Code",
		OldVersion:  "2.1.332",
		Stage:       updateStageRecoveringCells,
		CellsToRecover: []ProgramUpdateCellRecord{
			{CellName: "build-box", Harness: "claude-code", Recovered: false},
			{CellName: "docs-bot", Harness: "claude-code", Recovered: false},
		},
	}); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS:               "windows",
		JournalPath:        journalPath,
		AvailableVersionFn: func(context.Context, ProgramLiveEntry) string { return "2.1.356" },
		OwnedProgramCells: func(context.Context, ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]OwnedClaudeCell(nil), (*owned)...), nil
		},
	}, *cells, true)

	// Before dismissing: PrepareProgramUpdate is blocked with approved pending recovery message!
	blocked := u.PrepareProgramUpdate("claude-code")
	if blocked.OK || blocked.Code != "pending_recovery_open" {
		t.Fatalf("expected pending_recovery_open before dismiss, got %+v", blocked)
	}
	wantBlocked := "First bring back your cells from the last update of Claude Code (build-box, docs-bot)."
	if blocked.Summary != wantBlocked {
		t.Fatalf("blocked summary = %q, want %q", blocked.Summary, wantBlocked)
	}

	// GetPendingProgramUpdate exposes LeaveStoppedLabel="Leave them stopped".
	pending := u.GetPendingProgramUpdate()
	if !pending.Pending || pending.LeaveStoppedLabel != "Leave them stopped" {
		t.Fatalf("expected LeaveStoppedLabel='Leave them stopped', got %+v", pending)
	}

	// DismissPendingProgramUpdate deletes ONLY the journal and returns exact approved sentence!
	res := u.DismissPendingProgramUpdate()
	if !res.OK || res.Code != "left_stopped" || !res.JournalCleared || res.Pending {
		t.Fatalf("DismissPendingProgramUpdate = %+v, want OK=true Code=left_stopped JournalCleared=true", res)
	}
	wantDismissed := "Left stopped: build-box, docs-bot. You can update Claude Code again."
	if res.Summary != wantDismissed {
		t.Fatalf("DismissPendingProgramUpdate summary = %q, want %q", res.Summary, wantDismissed)
	}
	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal file must be deleted after DismissPendingProgramUpdate, stat err=%v", err)
	}

	// Verify sibling cell/chat files are 100% untouched!
	gotCells, err := os.ReadFile(cellsFilePath)
	if err != nil || string(gotCells) != string(origCellsData) {
		t.Fatalf("cells.json was altered or deleted: err=%v got=%q", err, string(gotCells))
	}
	gotChat, err := os.ReadFile(chatFilePath)
	if err != nil || string(gotChat) != string(origChatData) {
		t.Fatalf("chat-history.json was altered or deleted: err=%v got=%q", err, string(gotChat))
	}

	// Next PrepareProgramUpdate is now unblocked!
	unblocked := u.PrepareProgramUpdate("claude-code")
	if !unblocked.OK || unblocked.Code != "ready" {
		t.Fatalf("PrepareProgramUpdate must be unblocked after DismissPendingProgramUpdate, got %+v", unblocked)
	}
}

// Patch 0011 Fix #4:
// Updater success MUST leave surviving background helpers alive; timeout/cancel
// MUST kill the entire process tree / helper child.
func TestUpdate0011_4_UpdaterSuccessLeavesHelperAliveTimeoutKillsHelper(t *testing.T) {
	t.Run("success_leaves_helper_alive", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		env := append(os.Environ(), "A4SX_TEST_0011_HELPER_MODE=parent_success")
		out, err := runProgramUpdaterWithWaitDelay(
			ctx,
			200*time.Millisecond,
			env,
			"",
			os.Args[0],
			"-test.run=^TestHelperUpdater0011$",
		)
		childPID := parseHelperChildPID(out)
		t.Cleanup(func() { killPIDBestEffort(childPID) })

		if err != nil {
			t.Fatalf("expected clean success when updater exits 0, got err=%v out=%q", err, string(out))
		}
		if childPID <= 0 {
			t.Fatalf("expected HELPER_CHILD_PID in output, got %q", string(out))
		}
		if !isLaunchPIDAlive(childPID) {
			t.Fatalf("surviving helper child PID %d was KILLED on clean updater success; must stay alive!", childPID)
		}
	})

	t.Run("timeout_kills_helper", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()

		env := append(os.Environ(), "A4SX_TEST_0011_HELPER_MODE=parent_hang")
		out, err := runProgramUpdaterWithWaitDelay(
			ctx,
			200*time.Millisecond,
			env,
			"",
			os.Args[0],
			"-test.run=^TestHelperUpdater0011$",
		)
		childPID := parseHelperChildPID(out)
		t.Cleanup(func() { killPIDBestEffort(childPID) })

		if err == nil {
			t.Fatalf("expected timeout error when updater hangs, got nil (out=%q)", string(out))
		}
		if childPID <= 0 {
			t.Fatalf("expected HELPER_CHILD_PID in output, got %q", string(out))
		}
		dead := false
		for i := 0; i < 40; i++ {
			if !isLaunchPIDAlive(childPID) {
				dead = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !dead {
			t.Fatalf("helper child PID %d is STILL ALIVE after updater timeout; must be killed!", childPID)
		}
	})
}

// Patch 0011 Fix #5:
// Available-version lookup MUST be non-blocking in GetProgramsLiveStatus,
// query all stale/missing eligible programs in parallel, and cache results
// (4h on success, 10m on failure).
func TestUpdate0011_5_AvailableVersionLookupParallelCachedAndNonBlocking(t *testing.T) {
	claudePath := `C:\Users\fake\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe`
	grokPath := `C:\Users\fake\AppData\Local\Programs\Grok\grok.exe`
	scanner := NewProgramsLiveScanner(ProgramsLiveEnv{
		IsElevated:    func() bool { return false },
		GOOS:          "windows",
		HomeDir:       `C:\Users\fake`,
		LocalAppData:  `C:\Users\fake\AppData\Local`,
		CurrentUserID: func() string { return "S-1-5-21-1000" },
		ListProcesses: func(context.Context) ([]ProcSample, error) { return nil, nil },
		LookPath: func(name string) (string, error) {
			switch name {
			case "claude":
				return claudePath, nil
			case "grok":
				return grokPath, nil
			default:
				return "", os.ErrNotExist
			}
		},
		EvalSymlinks: func(p string) (string, error) { return p, nil },
		Stat: func(p string) (fs.FileInfo, error) {
			if strings.EqualFold(p, claudePath) {
				return fakeUpdateFileInfo{name: "claude.exe"}, nil
			}
			if strings.EqualFold(p, grokPath) {
				return fakeUpdateFileInfo{name: "grok.exe"}, nil
			}
			return nil, os.ErrNotExist
		},
		ReadFile:   func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ReadDir:    func(string) ([]fs.DirEntry, error) { return nil, os.ErrNotExist },
		IsWritable: func(string) bool { return true },
		RunCommand: func(_ context.Context, bin string, args ...string) ([]byte, error) {
			if len(args) == 1 && args[0] == "--version" {
				if strings.EqualFold(bin, claudePath) {
					return []byte("2.1.332\n"), nil
				}
				if strings.EqualFold(bin, grokPath) {
					return []byte("0.9.0\n"), nil
				}
			}
			return nil, errors.New("unexpected")
		},
		ReadAppx: func(context.Context, string) (ProgramMSIXInfo, bool, error) {
			return ProgramMSIXInfo{}, false, nil
		},
	})

	var entered atomic.Int32
	bothEntered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var claudeHits, grokHits atomic.Int32
	u := makeUpdateTestUI(t, scanner, ProgramsUpdateEnv{
		GOOS: "windows",
		Now:  getNow,
		LookupAvailableVersion: func(ctx context.Context, entry ProgramLiveEntry) (string, error) {
			if entry.ID == "claude-code" {
				claudeHits.Add(1)
			} else if entry.ID == "grok" {
				grokHits.Add(1)
			}
			if entered.Add(1) == 2 {
				close(bothEntered)
			}
			select {
			case <-release:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			if entry.ID == "claude-code" {
				return "2.1.356", nil
			}
			if entry.ID == "grok" {
				return "", errors.New("temporary_503")
			}
			return "", nil
		},
	}, nil, true)

	// 1. GetProgramsLiveStatus MUST return immediately (< 50ms) without waiting for blocked hook!
	t0 := time.Now()
	_ = u.GetProgramsLiveStatus()
	elapsed := time.Since(t0)
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("GetProgramsLiveStatus blocked on available-version lookup for %v (must be < 50ms)", elapsed)
	}

	// 2. Both programs MUST be queried in parallel (both enter hook before release)!
	select {
	case <-bothEntered:
	case <-time.After(1 * time.Second):
		t.Fatalf("expected both claude-code and grok to enter LookupAvailableVersion in parallel; entered=%d", entered.Load())
	}

	// Release the blocked lookups and wait for cache to populate.
	close(release)
	deadline := time.Now().Add(1 * time.Second)
	var ccAvail string
	for time.Now().Before(deadline) {
		snap := u.GetProgramsLiveStatus()
		for _, p := range snap.Programs {
			if p.ID == "claude-code" {
				ccAvail = p.AvailableVersion
			}
		}
		if ccAvail == "2.1.356" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ccAvail != "2.1.356" {
		t.Fatalf("expected cached claude-code AvailableVersion=2.1.356 after background fetch, got %q", ccAvail)
	}

	// 3. Caching: after 5 minutes, neither success (4h TTL) nor failure (10m TTL) should re-hit!
	advance(5 * time.Minute)
	_ = u.GetProgramsLiveStatus()
	time.Sleep(30 * time.Millisecond)
	if claudeHits.Load() != 1 || grokHits.Load() != 1 {
		t.Fatalf("expected cached entries within TTL not to re-hit (claudeHits=%d grokHits=%d)", claudeHits.Load(), grokHits.Load())
	}

	// 4. After 15 minutes (> 10m failure TTL, < 4h success TTL): grok re-hits, claude-code STILL cached!
	advance(10 * time.Minute)
	_ = u.GetProgramsLiveStatus()
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && grokHits.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if grokHits.Load() != 2 {
		t.Fatalf("expected failed lookup (grok) to expire after 10m and re-hit, got grokHits=%d", grokHits.Load())
	}
	if claudeHits.Load() != 1 {
		t.Fatalf("expected successful lookup (claude-code) to stay cached for 4h, got claudeHits=%d", claudeHits.Load())
	}

	// 5. After > 4 hours: claude-code expires and re-hits!
	advance(4 * time.Hour)
	_ = u.GetProgramsLiveStatus()
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && claudeHits.Load() < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if claudeHits.Load() != 2 {
		t.Fatalf("expected successful lookup (claude-code) to expire after 4h and re-hit, got claudeHits=%d", claudeHits.Load())
	}
}

// Patch 0011 Fix #6:
// scrubA4SXEnv must remove ONLY a4sx's own env vars (A4SX* / AMDX*, case-insensitive)
// and preserve the user's own API keys, tokens, secrets, passwords, and credentials.
func TestUpdate0011_6_ScrubA4SXEnvRemovesOnlyA4SXAndAMDXKeepsUserKeys(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"A4SX_SESSION_SECRET=made-up-a4sx-val",
		"a4sx_cell_key=made-up-lower-a4sx",
		"AMDX_TOKEN=made-up-amdx-val",
		"amdx_custom=made-up-lower-amdx",
		"MY_CUSTOM_API_KEY=made-up-user-val",
		"USER_SERVICE_TOKEN=made-up-user-tok",
		"APP_SIGNING_SECRET=made-up-user-sec",
		"DB_PASSWORD=made-up-user-pw",
		"CLOUD_CREDENTIAL=made-up-user-cred",
		"GOOGLE_APPLICATION_CREDENTIALS=/tmp/made-up.json",
	}
	got := scrubA4SXEnv(in)
	gotSet := make(map[string]bool, len(got))
	for _, kv := range got {
		gotSet[kv] = true
	}

	for _, mustRemove := range []string{
		"A4SX_SESSION_SECRET=made-up-a4sx-val",
		"a4sx_cell_key=made-up-lower-a4sx",
		"AMDX_TOKEN=made-up-amdx-val",
		"amdx_custom=made-up-lower-amdx",
	} {
		if gotSet[mustRemove] {
			t.Errorf("scrubA4SXEnv leaked a4sx/amdx var %q", mustRemove)
		}
	}
	for _, mustKeep := range []string{
		"PATH=/usr/bin",
		"MY_CUSTOM_API_KEY=made-up-user-val",
		"USER_SERVICE_TOKEN=made-up-user-tok",
		"APP_SIGNING_SECRET=made-up-user-sec",
		"DB_PASSWORD=made-up-user-pw",
		"CLOUD_CREDENTIAL=made-up-user-cred",
		"GOOGLE_APPLICATION_CREDENTIALS=/tmp/made-up.json",
	} {
		if !gotSet[mustKeep] {
			t.Errorf("scrubA4SXEnv wrongly removed user env var %q (got=%v)", mustKeep, got)
		}
	}
}

// Patch 0011 Item 6:
// Native Claude Code uses Anthropic's native release channel (plain text) instead
// of npm latest, and 2026-12-30-programs-3 approved copy is verbatim.
func TestUpdate0011_7_ClaudeNativeChannelAndApprovedCopy(t *testing.T) {
	nativeSrc, ok := availableVersionSourceForEntry(ProgramLiveEntry{
		ID:            "claude-code",
		InstallMethod: "native",
		BinaryPath:    "/Users/fake/.local/bin/claude",
	}, "darwin")
	if !ok || nativeSrc.Format != "plain_text" || !strings.Contains(nativeSrc.URL, "claude-code-releases/latest") {
		t.Fatalf("native claude-code must use Anthropic native release channel (plain_text), got ok=%v src=%+v", ok, nativeSrc)
	}

	npmSrc, ok := availableVersionSourceForEntry(ProgramLiveEntry{
		ID:            "claude-code",
		InstallMethod: "npm",
		BinaryPath:    "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
	}, "linux")
	if !ok || npmSrc.Format != "npm_json" || !strings.Contains(npmSrc.URL, "registry.npmjs.org") {
		t.Fatalf("npm claude-code must keep npm_json source, got ok=%v src=%+v", ok, npmSrc)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept"), "text/plain") {
			http.Error(w, "missing text/plain accept", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("2.1.410\n"))
	}))
	defer srv.Close()

	v, err := lookupAvailableVersionFromURL(context.Background(), srv.Client(), srv.URL+"/latest", "plain_text")
	if err != nil || v != "2.1.410" {
		t.Fatalf("plain_text lookup = (%q, %v), want (2.1.410, nil)", v, err)
	}

	cp := getProgramsUpdateCopy()
	wantCopy := map[string]struct{ got, want string }{
		"available_version_unknown":                      {cp.AvailableVersionUnknown, "Couldn't find out the newest version of %s. Try again later."},
		"pending_recovery_leave_stopped":                 {cp.PendingRecoveryLeaveStopped, "Leave them stopped"},
		"summary_pending_left_stopped":                   {cp.SummaryPendingLeftStopped, "Left stopped: %s. You can update %s again."},
		"summary_version_check_timed_out":                {cp.SummaryVersionCheckTimedOut, "%s was updated, but it didn't say its version within a minute. Open it once, then click Look again."},
		"summary_aborted_after_stop_restored":            {cp.SummaryAbortedAfterStopRestored, "The update of %s didn't begin: a4sx couldn't check what is still running. Your cells are back."},
		"summary_aborted_after_stop_partial":             {cp.SummaryAbortedAfterStopPartial, "The update of %s didn't begin: a4sx couldn't check what is still running. Back: %s. Not back: %s."},
		"summary_aborted_after_stop_none_back":           {cp.SummaryAbortedAfterStopNoneBack, "The update of %s didn't begin: a4sx couldn't check what is still running. Not back: %s."},
		"elevated_refused":                               {cp.ElevatedRefused, "Can't update programs while a4sx is running as administrator. Open a4sx normally and try again."},
		"summary_pending_recovery_open":                  {cp.SummaryPendingRecoveryOpen, "First bring back your cells from the last update of %s (%s)."},
		"summary_broken_after_update":                    {cp.SummaryBrokenAfterUpdate, "%s no longer starts after the update. Install it again from %s."},
		"summary_broken_after_update_line":               {cp.SummaryBrokenAfterUpdateLine, "%s no longer starts after the update (%s). Install it again from %s."},
		"summary_broken_after_update_missing_cells":      {cp.SummaryBrokenAfterUpdateMissing, "%s no longer starts after the update. Not back: %s. Install it again from %s."},
		"summary_broken_after_update_missing_cells_line": {cp.SummaryBrokenAfterUpdateMissLine, "%s no longer starts after the update (%s). Not back: %s. Install it again from %s."},
	}
	for k, tc := range wantCopy {
		if tc.got != tc.want {
			t.Errorf("copy key %q = %q, want verbatim %q", k, tc.got, tc.want)
		}
	}
}
