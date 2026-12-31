package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func (u *UI) programsRestartController() *programsRestartController {
	u.programsRestartMu.Lock()
	defer u.programsRestartMu.Unlock()
	if u.programsRestartState == nil {
		u.programsRestartState = newProgramsRestartController()
	}
	return u.programsRestartState
}

func (u *UI) defaultProgramsRestartJournalPath() string {
	dir := u.statePrefsDir()
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, programsRestartJournalFilename)
}

func extractCellPIDsFromSnapshot(snap *status.Snapshot) []RestartCellProcessRef {
	if snap == nil {
		return nil
	}
	var out []RestartCellProcessRef
	for _, s := range snap.Sessions {
		if !s.Live || s.PID <= 0 {
			continue
		}
		harness := normalizeLiveHarnessID(s.Harness)
		if harness == "" {
			harness = normalizeLiveHarnessID(s.Entrypoint)
		}
		cellName := strings.TrimSpace(s.Cell)
		instID := strings.TrimSpace(s.InstanceID)
		meshID := strings.TrimSpace(s.Mesh)
		isCell := cellName != "" || instID != "" || meshID != "" || s.A4SX
		if !isCell {
			chatLabel := strings.TrimSpace(s.Name)
			if chatLabel == "" {
				chatLabel = restartHarnessDisplayLabel(harness)
			}
			out = append(out, RestartCellProcessRef{
				PID:         s.PID,
				Harness:     harness,
				Busy:        true,
				IsPlainChat: true,
				ChatLabel:   chatLabel,
			})
			continue
		}
		out = append(out, RestartCellProcessRef{
			PID:        s.PID,
			CellName:   cellName,
			InstanceID: instID,
			MeshID:     meshID,
			Harness:    harness,
			Busy:       true,
		})
	}
	for k, ps := range snap.Proxies {
		if ps.PID <= 0 || (!ps.Reachable && !ps.Watching && !ps.Bound) {
			continue
		}
		cellName := strings.TrimSpace(ps.Cell)
		if cellName == "" {
			cellName = strings.TrimSpace(k)
		}
		harness := normalizeLiveHarnessID(ps.Harness)
		if ps.AgyAttach {
			harness = restartProgramAntigravity
		}
		out = append(out, RestartCellProcessRef{
			PID:        ps.PID,
			CellName:   cellName,
			InstanceID: strings.TrimSpace(ps.InstanceID),
			MeshID:     strings.TrimSpace(ps.MeshID),
			Harness:    harness,
			Busy:       true,
		})
	}
	return out
}

func (u *UI) collectLaunchedAndLockCellPIDs(ctx context.Context, listProcs func(context.Context) ([]ProcSample, error)) []RestartCellProcessRef {
	var out []RestartCellProcessRef
	if u != nil {
		u.launchedCellPIDsMu.Lock()
		for _, oc := range u.launchedCellPIDs {
			if oc.PID <= 0 {
				continue
			}
			out = append(out, RestartCellProcessRef{
				PID:        oc.PID,
				CellName:   strings.TrimSpace(oc.CellName),
				InstanceID: strings.TrimSpace(oc.InstanceID),
				MeshID:     strings.TrimSpace(oc.MeshID),
				Harness:    normalizeLiveHarnessID(oc.Harness),
				Busy:       true,
			})
		}
		u.launchedCellPIDsMu.Unlock()
	}

	stateDir := strings.TrimSpace(cli.StateA4sx())
	if stateDir == "" {
		return out
	}
	cellsList := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
	if len(cellsList) == 0 {
		return out
	}

	var allProcs []ProcSample
	if listProcs != nil {
		allProcs, _ = listProcs(ctx)
	}
	procByPID := make(map[int]ProcSample, len(allProcs))
	for _, p := range allProcs {
		if p.PID > 0 {
			procByPID[p.PID] = p
		}
	}

	for _, c := range cellsList {
		if c.Duplicate || c.MovedAway != nil {
			continue
		}
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		agentDir := launch.AgentStateDir(name)
		entries, err := os.ReadDir(agentDir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() || !strings.HasPrefix(de.Name(), "launch-") || !strings.HasSuffix(de.Name(), ".lock") {
				continue
			}
			lockPath := filepath.Join(agentDir, de.Name())
			if !isLaunchLockHeld(lockPath) {
				continue
			}
			infoPath := strings.TrimSuffix(lockPath, ".lock") + ".json"
			raw, err := cli.ReadRegularNoFollow(infoPath, 65536)
			if err != nil {
				continue
			}
			var info struct {
				PID     int    `json:"pid"`
				Started int64  `json:"started"`
				Harness string `json:"harness"`
			}
			if json.Unmarshal([]byte(raw), &info) != nil || info.PID <= 0 {
				continue
			}
			if sup, ok := procByPID[info.PID]; !ok || !launchSupervisorFits(sup.StartTimeUnixNano, info.Started) {
				continue
			}
			harness := normalizeLiveHarnessID(info.Harness)
			out = append(out, RestartCellProcessRef{
				PID:        info.PID,
				CellName:   name,
				InstanceID: strings.TrimSpace(c.InstanceID),
				MeshID:     strings.TrimSpace(c.MeshID),
				Harness:    harness,
				Busy:       true,
			})
			for _, p := range allProcs {
				if p.ParentPID == info.PID && p.PID > 0 {
					out = append(out, RestartCellProcessRef{
						PID:        p.PID,
						CellName:   name,
						InstanceID: strings.TrimSpace(c.InstanceID),
						MeshID:     strings.TrimSpace(c.MeshID),
						Harness:    harness,
						Busy:       true,
					})
				}
			}
		}
	}
	return out
}

// readFreshProgramsLiveCellsAndPIDs reads fresh cells and cell-to-PID references
// without ever mutating u.snap.
func (u *UI) readFreshProgramsLiveCellsAndPIDs(ctx context.Context) ([]ProgramLiveCell, bool, []RestartCellProcessRef) {
	if u == nil {
		return nil, false, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, false, nil
	}
	if u.programsLiveCellsFn != nil {
		cells, readable := u.programsLiveCellsFn(ctx)
		u.mu.Lock()
		cachedSnap := u.snap
		u.mu.Unlock()
		return cells, readable, extractCellPIDsFromSnapshot(cachedSnap)
	}

	u.mu.Lock()
	take := u.takeFn
	amdx := u.amdx
	cachedSnap := u.snap
	u.mu.Unlock()

	if take != nil {
		fresh := take(amdx)
		cells, readable := extractProgramLiveCellsFromSnapshot(&fresh)
		return cells, readable, extractCellPIDsFromSnapshot(&fresh)
	}
	cells, readable := extractProgramLiveCellsFromSnapshot(cachedSnap)
	return cells, readable, extractCellPIDsFromSnapshot(cachedSnap)
}

func (u *UI) programsRestartEnv(snapCellPIDs []RestartCellProcessRef) ProgramsRestartEnv {
	var env ProgramsRestartEnv
	if u != nil && u.programsRestartEnvFn != nil {
		env = u.programsRestartEnvFn()
	}
	if env.ReadCells == nil && u != nil {
		env.ReadCells = u.readFreshProgramsLiveCells
	}
	if strings.TrimSpace(env.JournalPath) == "" && u != nil {
		env.JournalPath = u.defaultProgramsRestartJournalPath()
	}
	if env.LiveCellPIDs == nil && u != nil {
		scanner := u.programsLiveScanner()
		listProcs := env.ListProcesses
		if listProcs == nil && scanner != nil {
			listProcs = scanner.env.ListProcesses
		}
		env.LiveCellPIDs = func(ctx context.Context) []RestartCellProcessRef {
			refs := make([]RestartCellProcessRef, 0, len(snapCellPIDs))
			refs = append(refs, snapCellPIDs...)
			refs = append(refs, u.collectLaunchedAndLockCellPIDs(ctx, listProcs)...)
			return refs
		}
	}
	return env
}

const (
	restartCellsReadTimeout = 15 * time.Second
	restartPrepareTimeout   = 5 * time.Second
	restartExecuteTimeout   = 30 * time.Second
	restartForceEndTimeout  = 15 * time.Second
	restartPendingTimeout   = 10 * time.Second
)

// PrepareProgramRestart inspects Antigravity (the only supported v1 Restart target),
// reads fresh cells to verify all cells can be named, checks for unsaved work /
// running turns, and stores a single-use server-side plan behind
// A4SX_APP_PROGRAMS_LIVE=1 && A4SX_APP_PROGRAMS_RESTART=1.
func (u *UI) PrepareProgramRestart(programID string) ProgramRestartPlan {
	if !programsLiveEnabled() || !programsRestartEnabled() {
		return ProgramRestartPlan{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsRestartCopy().Disabled,
		}
	}
	cellsCtx, cellsCancel := context.WithTimeout(context.Background(), restartCellsReadTimeout)
	cells, readable, snapCellPIDs := u.readFreshProgramsLiveCellsAndPIDs(cellsCtx)
	cellsCancel()

	// Fresh context AFTER the fresh-cells read finishes so a 4-10 s cell read
	// cannot eat up the scan deadline.
	ctx, cancel := context.WithTimeout(context.Background(), restartPrepareTimeout)
	defer cancel()

	return u.programsRestartController().prepare(
		ctx,
		programID,
		u.programsLiveScanner(),
		u.programsRestartEnv(snapCellPIDs),
		cells,
		readable,
	)
}

// ExecuteProgramRestart executes a previously prepared single-use restart plan using
// graceful close ONLY after reading fresh cells and re-verifying PID, OwnerID,
// StartTimeUnixNano, and ExePath. Never performs a hard end without a second question.
func (u *UI) ExecuteProgramRestart(planID string, confirmed bool) ProgramRestartResult {
	if !programsLiveEnabled() || !programsRestartEnabled() {
		return ProgramRestartResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsRestartCopy().Disabled,
		}
	}
	cellsCtx, cellsCancel := context.WithTimeout(context.Background(), restartCellsReadTimeout)
	cells, readable, snapCellPIDs := u.readFreshProgramsLiveCellsAndPIDs(cellsCtx)
	cellsCancel()

	// Fresh context AFTER the fresh-cells read finishes so a slow cell read
	// cannot consume the restart execution deadline.
	ctx, cancel := context.WithTimeout(context.Background(), restartExecuteTimeout)
	defer cancel()

	return u.programsRestartController().execute(
		ctx,
		planID,
		confirmed,
		u.programsLiveScanner(),
		u.programsRestartEnv(snapCellPIDs),
		cells,
		readable,
	)
}

// ForceEndProgramRestart performs a hard end ONLY after the user confirmed the second
// question for a valid single-use ForcePlanID, fresh cells were re-checked, and
// PID + OwnerID + StartTimeUnixNano + ExePath were re-verified right before signaling.
func (u *UI) ForceEndProgramRestart(forcePlanID string, confirmedSecondQuestion bool) ProgramRestartResult {
	if !programsLiveEnabled() || !programsRestartEnabled() {
		return ProgramRestartResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsRestartCopy().Disabled,
		}
	}
	cellsCtx, cellsCancel := context.WithTimeout(context.Background(), restartCellsReadTimeout)
	cells, readable, snapCellPIDs := u.readFreshProgramsLiveCellsAndPIDs(cellsCtx)
	cellsCancel()

	ctx, cancel := context.WithTimeout(context.Background(), restartForceEndTimeout)
	defer cancel()

	return u.programsRestartController().forceEnd(
		ctx,
		forcePlanID,
		confirmedSecondQuestion,
		u.programsLiveScanner(),
		u.programsRestartEnv(snapCellPIDs),
		cells,
		readable,
	)
}

// CancelProgramRestart cancels the second-question force plan, removes the
// restart journal from disk immediately, and keeps only an in-memory watcher
// for the current session in case Antigravity still finishes closing after Cancel.
func (u *UI) CancelProgramRestart(forcePlanID string) ProgramRestartResult {
	if !programsLiveEnabled() || !programsRestartEnabled() {
		return ProgramRestartResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsRestartCopy().Disabled,
		}
	}
	env := u.programsRestartEnv(nil)
	return u.programsRestartController().cancelWatch(forcePlanID, env.JournalPath)
}

// GetPendingProgramRestart checks both active/completed late-exit watches and
// any interrupted restart journal on disk (at startup), clearing stale journals
// when Antigravity is already running again.
func (u *UI) GetPendingProgramRestart() PendingProgramRestartStatus {
	if !programsLiveEnabled() || !programsRestartEnabled() {
		return PendingProgramRestartStatus{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsRestartCopy().Disabled,
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), restartPendingTimeout)
	defer cancel()

	return u.programsRestartController().getPending(
		ctx,
		u.programsLiveScanner(),
		u.programsRestartEnv(nil),
	)
}

// ResolvePendingProgramRestart handles the user's explicit choice ("reopen" or
// "dismiss") for an interrupted restart note or a closed-after-cancel watch.
func (u *UI) ResolvePendingProgramRestart(action string) ProgramRestartResult {
	if !programsLiveEnabled() || !programsRestartEnabled() {
		return ProgramRestartResult{
			OK:      false,
			Code:    "disabled",
			Summary: getProgramsRestartCopy().Disabled,
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), restartForceEndTimeout)
	defer cancel()

	return u.programsRestartController().resolvePending(
		ctx,
		action,
		u.programsLiveScanner(),
		u.programsRestartEnv(nil),
	)
}
