//go:build darwin && cgo

package main

import (
	"slices"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// againApps are the desktop programs a4sx may open on a Mac. Only what we saw signed by this team stands here.
var againApps = map[string]macApp{
	cli.ClaudeDesktopHarness: {Ident: "com.anthropic.claudefordesktop", Team: "Q6L2SF6YDW"},
}

// signInStart is how soon after the sign-in a4sx's first start counts as the sign-in's own.
const signInStart = 5 * time.Minute

// againMac is the Mac's part of "open again after a restart". Open waits for macOS, so never call it on the main thread.
type againMac struct {
	started time.Time     // when this a4sx started
	ownCLI  func() string // the a4sx inside this app; "" when it isn't whole
}

var _ openagain.System = againMac{}
var _ cellOpener = againMac{}

// These read the real computer; tests replace them.
var (
	againSignedInAt = signedInAt
	againAppRunning = macApp.running
	againAppOpen    = macApp.open
	againTerminal   = status.OpenTerminal
)

func againSystem(started time.Time) openagain.System { return newAgainMac(started) }

func newAgainMac(started time.Time) againMac {
	return againMac{started: started, ownCLI: func() string {
		if c := status.FindCLI(""); c.Origin == status.CLIOriginBundled {
			return c.Bin
		}
		return ""
	}}
}

func (againMac) SessionKey() string { return sessionKey() }
func (againMac) Away() bool         { return sessionAway() }

func (m againMac) StartedBySignIn() bool {
	at, ok := againSignedInAt()
	since := m.started.Sub(at)
	return ok && since >= -time.Second && since < signInStart // macOS notes the sign-in in whole seconds
}

// OwnStartOff: macOS tells no program whether another one opens at sign-in.
func (againMac) OwnStartOff(openagain.Target) bool { return false }

func (m againMac) Targets(ids []string) []openagain.Target {
	ts := againTargets(againCells(ids), func(kind string) bool { _, ok := againApps[kind]; return ok })
	if m.ownCLI() == "" {
		ts = slices.DeleteFunc(ts, func(t openagain.Target) bool { return strings.HasPrefix(t.Key, againCellKey) })
	}
	return ts
}

func (againMac) Look(t openagain.Target) openagain.Look {
	if app, ok := againAppOf(t); ok {
		return againLook(againAppRunning(app), true)
	}
	if c, ok := againCellOf(t); ok {
		return againLook(launch.Running(c.Name))
	}
	return openagain.Look{}
}

func (m againMac) Open(t openagain.Target) error {
	if app, ok := againAppOf(t); ok {
		return againAppOpen(app)
	}
	c, ok := againCellOf(t)
	if !ok {
		return errAgainGone
	}
	folder, args, err := againLaunch(c, t)
	if err != nil {
		return err
	}
	return againTerminal(folder, m.ownCLI(), args)
}

// For the button "Open" (cellopen.go). The a4sx inside the app is as new as the app.

func (againMac) OpensPrograms(kind string) bool { _, ok := againApps[kind]; return ok }
func (m againMac) OpensTerminals() bool         { return m.ownCLI() != "" }

func (againMac) OpenProgram(kind string) error {
	app, ok := againApps[kind]
	if !ok {
		return openagain.ErrNoTarget
	}
	return againAppOpen(app)
}

func (m againMac) OpenInTerminal(dir string, args []string) error {
	exe := m.ownCLI()
	if exe == "" {
		return openagain.ErrNoTarget
	}
	return againTerminal(dir, exe, args)
}

func againLook(running, known bool) openagain.Look {
	switch {
	case !known:
		return openagain.Look{}
	case running:
		return openagain.Look{State: openagain.Running}
	}
	return openagain.Look{State: openagain.Missing}
}

func againAppOf(t openagain.Target) (macApp, bool) {
	kind, ok := strings.CutPrefix(t.Key, againProgramKey)
	if !ok {
		return macApp{}, false
	}
	app, ok := againApps[kind]
	return app, ok
}

func againCellOf(t openagain.Target) (againCell, bool) {
	id, ok := strings.CutPrefix(t.Key, againCellKey)
	if !ok {
		return againCell{}, false
	}
	if cs := againCells([]string{id}); len(cs) == 1 && cs[0].Program == "" {
		return cs[0], true
	}
	return againCell{}, false
}
