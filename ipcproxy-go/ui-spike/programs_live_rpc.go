package main

import (
	"context"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func (u *UI) programsLiveScanner() *ProgramsLiveScanner {
	if u != nil && u.programsLiveScannerFn != nil {
		if sc := u.programsLiveScannerFn(); sc != nil {
			return sc
		}
	}
	sc := NewProgramsLiveScanner(ProgramsLiveEnv{})
	if u != nil {
		sc.stuck = &u.programsStuck // one scanner per look, one memory of what still hangs
	}
	return sc
}

// GetProgramsLiveStatus returns the strictly read-only live status for More > Programs.
// When A4SX_APP_PROGRAMS_LIVE=0, it returns Enabled=false immediately
// without running any filesystem or process scan.
func (u *UI) GetProgramsLiveStatus() ProgramsLiveSnapshot {
	if !programsLiveEnabled() {
		return ProgramsLiveSnapshot{Enabled: false}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second) // the scan has shorter limits of its own
	defer cancel()

	// The page shows what the app last read: a fresh read asks a4sx and the server and can use up the time the scan needs.
	cells, readable := u.lastProgramsLiveCells(ctx)
	snap := u.programsLiveScanner().Scan(ctx, cells, readable)
	if programsUpdateEnabled() {
		u.annotateProgramsUpdateAvailability(ctx, &snap)
	}
	return snap
}

// lastProgramsLiveCells is what the app last read of its cells; fresh only when it hasn't read any yet.
func (u *UI) lastProgramsLiveCells(ctx context.Context) ([]ProgramLiveCell, bool) {
	if u != nil && u.programsLiveCellsFn == nil {
		u.mu.Lock()
		snap := u.snap
		u.mu.Unlock()
		if snap != nil {
			return extractProgramLiveCellsFromSnapshot(snap)
		}
	}
	return u.readFreshProgramsLiveCells(ctx)
}

// readFreshProgramsLiveCells reads the current live cells state FRESH instead of
// trusting only a stale cached u.snap snapshot.
// Priority:
//  1. Explicit u.programsLiveCellsFn hook (tests or custom live reader).
//  2. Live snapshot via u.takeFn(u.amdx) when configured (always set in production newUI).
//  3. Synthetic test fallback to u.snap when u.takeFn is nil.
//
// Fails closed (nil, false) whenever cells cannot be read.
func (u *UI) readFreshProgramsLiveCells(ctx context.Context) ([]ProgramLiveCell, bool) {
	if u == nil {
		return nil, false
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, false
	}
	if u.programsLiveCellsFn != nil {
		return u.programsLiveCellsFn(ctx)
	}

	u.mu.Lock()
	take := u.takeFn
	amdx := u.amdx
	cachedSnap := u.snap
	u.mu.Unlock()

	if take != nil {
		fresh := take(amdx)
		return extractProgramLiveCellsFromSnapshot(&fresh)
	}
	return extractProgramLiveCellsFromSnapshot(cachedSnap)
}

func (u *UI) readLiveCellsForPrograms() ([]ProgramLiveCell, bool) {
	return u.readFreshProgramsLiveCells(context.Background())
}

// snapshotCellProgram is the program a running cell belongs to, asked where the cell lists of the app ask (cellHarnessKind
// in app.js): its proxy, the flows, its open sessions. "": nobody says it.
func snapshotCellProgram(snap *status.Snapshot, meshID, name string) string {
	same := func(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }
	pick := func(agy bool, h string) string {
		if agy {
			h = "agy-attach"
		}
		return normalizeLiveHarnessID(h)
	}
	for k, ps := range snap.Proxies {
		if same(k, name) && (meshID == "" || ps.MeshID == "" || same(ps.MeshID, meshID)) {
			if id := pick(ps.AgyAttach, ps.Harness); id != "" {
				return id
			}
		}
	}
	for k, fl := range snap.Flows {
		if same(k, name) {
			if mid, _ := snapshotProxyIDs(snap, k); mid != "" && meshID != "" && !same(mid, meshID) {
				continue
			}
			if id := pick(fl.AgyAttach, fl.Harness); id != "" {
				return id
			}
		}
	}
	for _, s := range snap.Sessions {
		if s.Live && same(s.Cell, name) && (meshID == "" || s.Mesh == "" || same(s.Mesh, meshID)) {
			if id := normalizeLiveHarnessID(s.Harness); id != "" {
				return id
			}
			if id := normalizeLiveHarnessID(s.Entrypoint); id != "" {
				return id
			}
		}
	}
	return ""
}

func extractProgramLiveCellsFromSnapshot(snap *status.Snapshot) ([]ProgramLiveCell, bool) {
	if snap == nil || snap.Cells == nil {
		return nil, false
	}

	rawCells := extractLocalCells(snap.Cells)
	out := make([]ProgramLiveCell, 0, len(rawCells))
	for _, cell := range rawCells {
		harnessName := stringField(cell, "harness")
		if harnessName == "" {
			harnessName = stringField(cell, "program")
		}
		name := stringField(cell, "name")
		if name == "" {
			name = stringField(cell, "cell")
		}
		meshID := stringField(cell, "mesh_id")
		if normalizeLiveHarnessID(harnessName) == "" { // a stored cell doesn't say its program; what runs it does
			if h := snapshotCellProgram(snap, meshID, name); h != "" {
				harnessName = h
			}
		}
		meshName := stringField(cell, "mesh_name")
		state := ""
		if local, ok := cell["local"].(map[string]any); ok {
			state = stringField(local, "state")
		}
		if state == "" {
			state = stringField(cell, "state")
		}
		busy := false
		if live, known := resolveSnapshotCellLive(snap, meshID, name); known {
			busy = live
		} else if b, ok := cell["busy"].(bool); ok {
			busy = b
		} else if strings.EqualFold(state, "running") || strings.EqualFold(state, "working") {
			busy = true
		}

		out = append(out, ProgramLiveCell{
			Name:       strings.TrimSpace(name),
			MeshID:     strings.TrimSpace(meshID),
			MeshName:   strings.TrimSpace(meshName),
			InstanceID: strings.TrimSpace(stringField(cell, "instance_id")),
			Harness:    strings.TrimSpace(harnessName),
			State:      strings.TrimSpace(state),
			Busy:       busy,
		})
	}
	return out, true
}
