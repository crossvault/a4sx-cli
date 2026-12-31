package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func (u *UI) programsUpdateController() *programsUpdateController {
	u.programsUpdateMu.Lock()
	defer u.programsUpdateMu.Unlock()
	if u.programsUpdateState == nil {
		u.programsUpdateState = newProgramsUpdateController()
	}
	return u.programsUpdateState
}

func (u *UI) programsUpdateEnv(ctx context.Context) ProgramsUpdateEnv {
	var env ProgramsUpdateEnv
	if u != nil && u.programsUpdateEnvFn != nil {
		env = u.programsUpdateEnvFn()
	}
	if u != nil {
		if env.ReadCells == nil {
			env.ReadCells = func() ([]ProgramLiveCell, bool) {
				return u.readFreshProgramsLiveCells(ctx)
			}
		}
		if env.OwnedProgramCells == nil {
			env.OwnedProgramCells = func(c context.Context, entry ProgramLiveEntry) ([]OwnedClaudeCell, error) {
				return defaultOwnedA4sxCells(c, u, entry, env.ListProcesses)
			}
		}
		if env.GracefulCloseCell == nil {
			env.GracefulCloseCell = u.stopCellForUpdate
		}
		if env.RecoverCell == nil {
			env.RecoverCell = u.relaunchCellViaOpenAgain
		}
	}
	return env
}

// stopCellForUpdate ends an a4sx-owned CLI cell the exact way a4sx itself stops
// cells (`a4sx mesh cell stop <name> [--mesh <meshID>]`), falling back to the
// verified console-safe OS stop when the CLI runner is unavailable.
func (u *UI) stopCellForUpdate(ctx context.Context, target restartTargetProc) error {
	if u != nil && strings.TrimSpace(target.CellName) != "" && (u.actions != nil || strings.TrimSpace(u.amdx.Bin) != "") {
		res := u.actionRunner().StopCellInMesh(ctx, strings.TrimSpace(target.CellName), strings.TrimSpace(target.MeshID))
		if res.OK {
			return nil
		}
		if !res.Unavailable {
			msg := strings.TrimSpace(res.Error)
			if msg == "" {
				msg = strings.TrimSpace(res.Summary)
			}
			if msg == "" {
				msg = "stop_cell_failed"
			}
			return fmt.Errorf("a4sx_stop_cell: %s", msg)
		}
	}
	return defaultGracefulCloseUpdateCell(ctx, target)
}

// relaunchCellViaOpenAgain brings an a4sx-owned CLI cell back via the real
// "Open again" / SidebarLaunchAsCell flow (WITH its mesh and terminal/session).
// NEVER spawns a detached terminal-less `claude --resume` process.
// Fails closed with errOpenAgainUnavailable when no real relauncher is available.
func (u *UI) relaunchCellViaOpenAgain(ctx context.Context, cell ProgramUpdateCellRecord) error {
	if u == nil {
		return errOpenAgainUnavailable
	}
	if u.openAgainLauncher != nil {
		return u.openAgainLauncher(ctx, cell)
	}

	// Path 1: Native openagain engine (opens real terminal window with a4sx launch + mesh).
	if u.again != nil && u.again.engine != nil {
		instID := strings.TrimSpace(cell.InstanceID)
		if instID == "" && strings.TrimSpace(cell.CellName) != "" {
			cells := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
			var matchID string
			matches := 0
			for _, c := range cells {
				if c.Duplicate || c.MovedAway != nil {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(c.Name), strings.TrimSpace(cell.CellName)) {
					if strings.TrimSpace(cell.MeshID) == "" || strings.EqualFold(strings.TrimSpace(c.MeshID), strings.TrimSpace(cell.MeshID)) {
						matchID = strings.TrimSpace(c.InstanceID)
						matches++
					}
				}
			}
			if matches == 1 {
				instID = matchID
			}
		}
		if instID != "" {
			err := u.again.engine.OpenNow(instID)
			if errors.Is(err, openagain.ErrBusy) {
				// Let Open again observe any just-started previous cell and clear its
				// single-slot opening lock before reporting busy to the caller.
				u.again.engine.Tick()
				err = u.again.engine.OpenNow(instID)
			}
			return err
		}
	}

	// Path 2: SidebarLaunchAsCell (supports Claude Code, Codex, Grok, OpenCode with mesh & session).
	// Keep StopExistingConfirmed false because nobody was asked to confirm stopping
	// an existing session at recovery time; if something is already running and confirmation
	// is required, fail closed without stopping anything.
	chatID := strings.TrimSpace(cell.ChatID)
	if chatID != "" {
		res := u.SidebarLaunchAsCell(SidebarLaunchRequest{
			ChatID:                chatID,
			CellName:              strings.TrimSpace(cell.CellName),
			MeshID:                strings.TrimSpace(cell.MeshID),
			InstanceID:            strings.TrimSpace(cell.InstanceID),
			TargetProgram:         strings.TrimSpace(cell.Harness),
			WorkDir:               strings.TrimSpace(cell.Cwd),
			ConsentAccepted:       true,
			StopExistingConfirmed: false,
		})
		if res.OK {
			return nil
		}
		return errOpenAgainUnavailable
	}

	// Fail closed: no Open again path available for this cell/harness.
	return errOpenAgainUnavailable
}

func (u *UI) defaultProgramsUpdateJournalPath() string {
	dir := u.statePrefsDir()
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, programsUpdateJournalFilename)
}

func (u *UI) annotateProgramsUpdateAvailability(ctx context.Context, snap *ProgramsLiveSnapshot) {
	if snap == nil || !programsUpdateEnabled() {
		return
	}
	env := fillUpdateEnvDefaults(u.programsUpdateEnv(ctx), u.programsLiveScanner(), u.defaultProgramsUpdateJournalPath())
	u.programsUpdateController().annotateAvailability(env, snap)
}

const (
	updateCellsReadTimeout = 15 * time.Second
	updatePrepareTimeout   = 10 * time.Second
	updateExecuteTimeout   = 300 * time.Second
	updateRecoverTimeout   = 90 * time.Second
)

// PrepareProgramUpdate inspects an installed CLI harness against the strict
// non-admin maker-documented allowlist, reads fresh cells, checks named cells
// and available version, and stores a single-use server-side update plan behind
// A4SX_APP_PROGRAMS_LIVE=1 && A4SX_APP_PROGRAMS_UPDATE=1.
func (u *UI) PrepareProgramUpdate(programID string) ProgramUpdatePlan {
	if !programsLiveEnabled() || !programsUpdateEnabled() {
		return ProgramUpdatePlan{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsUpdateCopy().Disabled,
		}
	}
	cellsCtx, cellsCancel := context.WithTimeout(context.Background(), updateCellsReadTimeout)
	cells, readable := u.readFreshProgramsLiveCells(cellsCtx)
	cellsCancel()

	// Fresh context AFTER the fresh-cells read finishes so a 4-10 s cell read
	// cannot eat up the scan/version deadline.
	ctx, cancel := context.WithTimeout(context.Background(), updatePrepareTimeout)
	defer cancel()

	return u.programsUpdateController().prepare(
		ctx,
		programID,
		u.programsLiveScanner(),
		u.programsUpdateEnv(ctx),
		cells,
		readable,
		u.defaultProgramsUpdateJournalPath(),
	)
}

// ExecuteProgramUpdate executes a confirmed single-use update plan with
// concurrency, duplicate-click, fresh-cells, and cell-started-meanwhile guards,
// writing the crash-safe journal BEFORE stopping any cell and ALWAYS recovering
// recorded cells afterward via Open again.
func (u *UI) ExecuteProgramUpdate(planID string, confirmed bool) ProgramUpdateResult {
	if !programsLiveEnabled() || !programsUpdateEnabled() {
		return ProgramUpdateResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsUpdateCopy().Disabled,
		}
	}
	cellsCtx, cellsCancel := context.WithTimeout(context.Background(), updateCellsReadTimeout)
	cells, readable := u.readFreshProgramsLiveCells(cellsCtx)
	cellsCancel()

	// Fresh context AFTER the fresh-cells read finishes so a slow cell read
	// cannot consume the update and >= 60 s recovery deadline.
	ctx, cancel := context.WithTimeout(context.Background(), updateExecuteTimeout)
	defer cancel()

	return u.programsUpdateController().execute(
		ctx,
		planID,
		confirmed,
		u.programsLiveScanner(),
		u.programsUpdateEnv(ctx),
		cells,
		readable,
		u.defaultProgramsUpdateJournalPath(),
	)
}

// GetPendingProgramUpdate inspects any leftover crash-recovery journal in a
// strictly read-only pass so the UI can show missing cells at startup and ask
// the user whether to bring them back.
func (u *UI) GetPendingProgramUpdate() PendingProgramUpdateStatus {
	if !programsLiveEnabled() || !programsUpdateEnabled() {
		return PendingProgramUpdateStatus{Pending: false}
	}
	return u.programsUpdateController().peekPending(
		u.programsUpdateEnv(context.Background()),
		u.defaultProgramsUpdateJournalPath(),
	)
}

// DismissPendingProgramUpdate deletes ONLY the pending program update recovery
// journal note (never touching any cell, session, config, or chat files) so
// the user can leave unrecovered cells stopped and unblock future updates.
func (u *UI) DismissPendingProgramUpdate() ProgramUpdateRecoveryResult {
	if !programsLiveEnabled() || !programsUpdateEnabled() {
		return ProgramUpdateRecoveryResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsUpdateCopy().Disabled,
		}
	}
	return u.programsUpdateController().dismissPending(
		u.programsUpdateEnv(context.Background()),
		u.defaultProgramsUpdateJournalPath(),
	)
}

// RecoverPendingProgramUpdates checks programs-update-journal.json left behind
// by an abrupt crash mid-update and brings every unrecovered cell back via
// Open again, deleting the journal only once all cells are recovered.
func (u *UI) RecoverPendingProgramUpdates() ProgramUpdateRecoveryResult {
	if !programsLiveEnabled() || !programsUpdateEnabled() {
		return ProgramUpdateRecoveryResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsUpdateCopy().Disabled,
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateRecoverTimeout)
	defer cancel()

	return u.programsUpdateController().recoverPending(
		ctx,
		u.programsLiveScanner(),
		u.programsUpdateEnv(ctx),
		u.defaultProgramsUpdateJournalPath(),
	)
}
