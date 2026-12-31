package main

import (
	"cmp"
	"errors"
	"io"
	"os"
	"runtime"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// "Open again after a restart": what a4sx's own files say about the cells of this computer. The same on every system.

// againCell is one cell and what brings it back: a desktop program, or `launch --cell` in the folder of its last
// conversation. With neither, a4sx can't open it.
type againCell struct {
	ID, Name, MeshID string
	Program          string // the harness kind of a desktop program, exactly as it's written down
	Folder           string
	Stopped          bool
	Held             string              // openagain.Held…: only the person may open it
	BadFile, BadKey  string              // with HeldDamaged: the settings file, and the key that stands there twice
	Claude           bool                // Claude Code surely ran there last (launch.RanClaudeLast)
	Refused          *launch.Refusal     // why a4sx didn't make the last start that it was to make by itself
	Partly           *launch.StartRecord // the last start when it can't be repeated: only what the person's own click may use
	Last             *launch.StartRecord // how it was started last; nil: not known, or not in a way that can be repeated
}

// start is this way of starting as the rules compare it; "" when it isn't known.
func (c againCell) start() string {
	if c.Last == nil {
		return ""
	}
	return c.Last.AsTicked().Key()
}

const (
	againProgramKey = "program:"
	againCellKey    = "cell:"
)

// againCells looks the cells up fresh, in the order of ids. What isn't known here is left out.
func againCells(ids []string) []againCell {
	if len(ids) == 0 {
		return nil
	}
	return againCellsFrom(ids, cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells)
}

// againCellsFrom builds againCell entries from an already-loaded cell slice, avoiding duplicate disk reads.
func againCellsFrom(ids []string, cells []cli.Cell) []againCell {
	if len(ids) == 0 {
		return nil
	}
	stored := map[string]cli.Cell{}
	for _, c := range cells {
		if !c.Duplicate && c.MovedAway == nil {
			stored[c.InstanceID] = c
		}
	}
	bound := againBindings()
	var out []againCell
	for _, id := range ids {
		c, ok := stored[id]
		if !ok || !ccattach.IIDRE.MatchString(id) {
			continue
		}
		a := againCell{ID: id, Name: c.Name, MeshID: c.MeshID, Stopped: status.IsCellStoppedByUser(cli.StateA4sx(), id)}
		if b, ok := bound[id]; ok {
			a.Program = b.kind // also a kind a4sx can't open: the cell isn't one for a terminal then
			if b.stays {
				a.Held = openagain.HeldOff
			}
		} else {
			a.lastStart()
		}
		out = append(out, a)
	}
	return out
}

// lastStart looks up how launch started the cell last. Without a record of it, or with one that can't be repeated, a4sx
// doesn't start the cell by itself: it could get other rights than the person gave it.
func (c *againCell) lastStart() {
	c.Folder, c.Held = launch.LastFolder(c.Name, c.ID), openagain.HeldUnknown
	c.Claude = launch.RanClaudeLast(c.Name, c.MeshID, c.ID)
	r := launch.LastStart(c.Name, c.ID)
	if r == nil {
		return
	}
	c.Refused = r.Refused
	if !c.Claude || !launch.ThisLaunchWasLast(c.Name, c.MeshID) { // the Python a4sx can have started something since, and r isn't the last start then
		return
	}
	if !r.Repeatable() || r.Kind != launch.StartWindow {
		c.Partly = r
		if c.Held = whyNotAgain(r); c.Held == openagain.HeldDamaged {
			c.BadFile, c.BadKey = cli.Tilde(r.BadFile), r.BadKey
		}
		return
	}
	c.Folder, c.Last, c.Held = r.Folder, r, ""
	if fi, err := os.Stat(r.Folder); err != nil || !fi.IsDir() { // only looked at, never into: macOS may ask the person for that
		c.Held = openagain.HeldFolder
	} else if !r.SameFolder() {
		c.Held = openagain.HeldSwapped
	} else if r.Chat != "" {
		c.Held = openagain.HeldChat
	}
}

// whyNotAgain is what keeps a4sx from repeating this start: first what the person can't change by starting it otherwise.
func whyNotAgain(r *launch.StartRecord) string {
	switch {
	case r.ModeWhy == launch.ModePolicy:
		return openagain.HeldPolicy
	case r.FolderID == "":
		return openagain.HeldNoNumber
	case r.ModeWhy == launch.ModeDamaged:
		return openagain.HeldDamaged
	case r.Other || r.Settings == "" || r.ModeFlag == launch.ModeUnknown:
		return openagain.HeldExtras
	case r.ModeWhy == launch.ModeSettings:
		return openagain.HeldSettings
	case r.Kind != launch.StartWindow:
		return openagain.HeldBackground
	}
	return openagain.HeldUnknown
}

// againBinding is the newest entry of a cell that a running program was connected to: the kind of that program, and
// whether the person set the connection not to come back after a restart.
type againBinding struct {
	kind  string
	stays bool
}

func againBindings() map[string]againBinding {
	b := ccattach.ReadBindings(ccattach.Root())
	if b == nil {
		return nil
	}
	type entry struct {
		againBinding
		sid string
		seq int
	}
	last := map[string]entry{}
	for _, kv := range b.Sessions {
		o, ok := kv.V.(cli.Obj)
		if !ok {
			continue
		}
		id := strings.TrimSpace(cli.GetStr(o, "instance_id"))
		back, set := o.Get("comes_back_after_restart")
		e := entry{againBinding{cli.GetStr(o, "harness"), set && back != true}, kv.K, ccattach.RegSeq(o)}
		if old, seen := last[id]; !seen || cmp.Or(cmp.Compare(e.seq, old.seq), cmp.Compare(e.sid, old.sid)) > 0 {
			last[id] = e
		}
	}
	out := map[string]againBinding{}
	for id, e := range last {
		out[id] = e.againBinding
	}
	return out
}

// againTargets makes one target per desktop program, for all its cells, and one per terminal cell; programs first.
// canOpen says which programs this system can open.
func againTargets(cells []againCell, canOpen func(kind string) bool) []openagain.Target {
	var programs, terminals []openagain.Target
	hasWanted := map[string]bool{}
	for _, c := range cells {
		switch {
		case c.Program != "":
			if !canOpen(c.Program) {
				continue
			}
			key := againProgramKey + c.Program
			i := slices.IndexFunc(programs, func(t openagain.Target) bool { return t.Key == key })
			if i < 0 {
				i, programs = len(programs), append(programs, openagain.Target{Key: key, Stopped: true, Held: c.Held})
			}
			programs[i].Cells = append(programs[i].Cells, c.ID)
			programs[i].Stopped = programs[i].Stopped && c.Stopped // one cell still wanted is enough
			if !c.Stopped {
				if !hasWanted[key] {
					hasWanted[key] = true
					programs[i].Held = c.Held
				} else if c.Held == "" {
					programs[i].Held = ""
				}
			} else if !hasWanted[key] && c.Held == "" {
				programs[i].Held = ""
			}
		case c.Folder != "" && filepath.IsAbs(c.Folder):
			terminals = append(terminals, openagain.Target{Key: againCellKey + c.ID, Cells: []string{c.ID}, Stopped: c.Stopped, Held: c.Held, Start: c.start(), Refused: c.Refused.Mark()})
		}
	}
	return append(programs, terminals...)
}

// againLaunch is what to run for the target t of this cell, and where. By itself a4sx uses the start that the rules have
// compared with the tick; when the person asks, the last one, what is known of it, or a plain one.
func againLaunch(c againCell, t openagain.Target) (folder string, args []string, err error) {
	return againLaunchForOS(c, t, runtime.GOOS, status.A4SX())
}

func againLaunchForOS(c againCell, t openagain.Target, goos, prefsDir string) (folder string, args []string, err error) {
	r := c.Last
	if t.Asked && !c.Claude { // these commands start nothing else
		return "", nil, errAgainNoProgram
	}
	if !t.Asked {
		if c.Last == nil { // so it was when the rules looked, but not any more
			return "", nil, errAgainGone
		}
		if r = launch.StartOf(t.Start); r == nil || !r.Repeatable() {
			return "", nil, errAgainGone
		}
	}
	folder, args = c.Folder, launch.OpenArgs(c.Name, c.MeshID)
	if c.Partly != nil {
		args = c.Partly.ArgsWithoutMode(c.Name, c.MeshID)
	}
	if r != nil {
		folder, args = r.Folder, r.Args(c.Name, c.MeshID, !t.Asked)
	}
	if fi, err := os.Stat(folder); err != nil || !fi.IsDir() {
		return "", nil, errAgainNoFolder
	}
	if !t.Asked && (c.Held != "" || (r != nil && !r.SameFolder())) {
		return "", nil, errAgainGone
	}
	if isMacMeshCell(goos, c.MeshID) {
		if !hasMacReducedIsolationConsentInDir(prefsDir, c.MeshID, c.Name) {
			return "", nil, errMacReducedIsolationRequired
		}
		if !slices.Contains(args, macReducedIsolationFlag) {
			args = insertFlagBeforeSeparator(args, macReducedIsolationFlag)
		}
	}
	return folder, args, nil
}

// Errors are codes: the page says what they mean (againSaid in assets/app.js).
var (
	errAgainGone      = errors.New("gone")
	errAgainNoFolder  = errors.New("no_folder")
	errAgainNoProgram = errors.New("no_program")
	errAgainOlder     = errors.New("older")
)

// againCLIFrom is the first a4sx whose launch knows the options that againLaunch gives. An older one refuses them.
// 1.0.5 is one of those: it was made from 1.0.4.
const againCLIFrom = "1.0.6"

// againOwnCLI is the a4sx that was installed with the app or lies next to it. Its checksum is compared each time.
func againOwnCLI() string {
	if c := status.FindCLI(""); c.Origin == status.CLIOriginBundled || c.Origin == status.CLIOriginInstalled {
		return c.Bin
	}
	return ""
}

// againTerminalCell looks the cell up fresh. One that a program is connected to isn't one for a terminal.
func againTerminalCell(t openagain.Target) (againCell, bool) {
	id, ok := strings.CutPrefix(t.Key, againCellKey)
	if !ok {
		return againCell{}, false
	}
	cs := againCells([]string{id})
	if len(cs) != 1 || cs[0].Program != "" {
		return againCell{}, false
	}
	return cs[0], true
}
