//go:build windows

package main

import (
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// againPrograms is status.OpenAgain: the session and the desktop programs, by harness kind.
type againPrograms interface {
	SessionKey() string
	Away() bool
	Knows(kind string) bool
	Look(kind string) openagain.Look
	Open(kind string) error
}

// againWindows is Windows' part of "open again after a restart".
type againWindows struct {
	againPrograms
	args     []string            // what this a4sx was started with
	firstCLI func() string       // the own a4sx as it was when the app looked first; asked every few seconds
	ownCLI   func() string       // it, checked anew; "" when it isn't whole
	version  func(string) string // of a program, by its file; "" when that says nothing
	terminal func(dir, exe string, args []string) error
}

var (
	_ openagain.System   = againWindows{}
	_ openagain.LookPass = againWindows{}
	_ cellOpener         = againWindows{}
)

func againSystem(time.Time) openagain.System {
	return againWindows{againPrograms: status.NewOpenAgain(), args: os.Args[1:], ownCLI: againOwnCLI,
		firstCLI: sync.OnceValue(againOwnCLI), version: install.ProgramVersion, terminal: status.OpenTerminal}
}

// StartedBySignIn: only the sign-in entry passes the flag; a restart of the app by itself doesn't.
func (w againWindows) StartedBySignIn() bool { return slices.Contains(w.args, install.SignInFlag) }

// OwnStartOff is always "not sure". Windows starts programs from Run entries, tasks, startup folders and the Store's own
// list, and opens some again by itself. No documented way shows all of that, so a4sx waits the longer time.
func (againWindows) OwnStartOff(openagain.Target) bool { return false }

func (w againWindows) Targets(ids []string) []openagain.Target {
	ts, cli := againTargets(againCells(ids), w.Knows), w.firstCLI()
	if cli == "" {
		return slices.DeleteFunc(ts, func(t openagain.Target) bool { return strings.HasPrefix(t.Key, againCellKey) })
	}
	checks := w.checks(cli)
	for i := range ts {
		if !checks && ts[i].Held == "" && strings.HasPrefix(ts[i].Key, againCellKey) {
			ts[i].Held = openagain.HeldOlder
		}
	}
	return ts
}

// checks reports whether this a4sx can check how a cell starts. Somebody can go back to an older one at any time. One
// without a version counts as older.
func (w againWindows) checks(exe string) bool {
	c, err := release.CompareSemver(w.version(exe), againCLIFrom)
	return err == nil && c >= 0
}

// LookPass returns a Look function that shares a single Windows process/window
// snapshot across all desktop program lookups in one Tick or List pass.
func (w againWindows) LookPass() func(openagain.Target) openagain.Look {
	type snapshotPrograms interface {
		Snapshot() *status.OpenAgainSnapshot
		LookWithSnapshot(kind string, snap *status.OpenAgainSnapshot) openagain.Look
	}
	sp, ok := w.againPrograms.(snapshotPrograms)
	if !ok {
		return w.Look
	}
	snap := sp.Snapshot()
	return func(t openagain.Target) openagain.Look {
		if kind, isProg := strings.CutPrefix(t.Key, againProgramKey); isProg {
			return sp.LookWithSnapshot(kind, snap)
		}
		return w.Look(t)
	}
}

func (w againWindows) Look(t openagain.Target) openagain.Look {
	if kind, ok := strings.CutPrefix(t.Key, againProgramKey); ok {
		return w.againPrograms.Look(kind)
	}
	if c, ok := againTerminalCell(t); ok {
		switch running, known := launch.Running(c.Name); {
		case known && running:
			return openagain.Look{State: openagain.Running}
		case known:
			return openagain.Look{State: openagain.Missing}
		}
	}
	return openagain.Look{}
}

func (w againWindows) Open(t openagain.Target) error {
	if kind, ok := strings.CutPrefix(t.Key, againProgramKey); ok {
		return w.againPrograms.Open(kind)
	}
	c, ok := againTerminalCell(t)
	if !ok {
		return errAgainGone
	}
	dir, args, err := againLaunch(c, t)
	if err != nil {
		return err
	}
	exe := w.ownCLI()
	if exe == "" {
		return openagain.ErrNoTarget
	}
	if !slices.Equal(args, launch.OpenArgs(c.Name, c.MeshID)) && !w.checks(exe) {
		return errAgainOlder
	}
	return w.terminal(dir, exe, args)
}

// For the button "Open" (cellopen.go).

func (w againWindows) OpensPrograms(kind string) bool { return w.Knows(kind) }
func (w againWindows) OpensTerminals() bool           { return w.firstCLI() != "" }
func (w againWindows) OpenProgram(kind string) error  { return w.againPrograms.Open(kind) }

func (w againWindows) OpenInTerminal(dir string, args []string) error {
	exe := w.ownCLI()
	if exe == "" {
		return openagain.ErrNoTarget
	}
	if !w.checks(exe) {
		return errAgainOlder
	}
	return w.terminal(dir, exe, args)
}
