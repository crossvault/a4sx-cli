//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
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

// againLinux is Linux's part of "open again after a restart".
type againLinux struct {
	args                  []string            // what this a4sx was started with
	euid                  func() int          // never open terminals automatically as root
	bootID                func() string       // /proc/sys/kernel/random/boot_id
	getenv                func(string) string // environment lookup
	sessionActiveUnlocked func(string) bool   // true only when loginctl confirms Active=yes and LockedHint=no
	firstCLI              func() string       // the own a4sx as it was when the app looked first; asked every few seconds
	ownCLI                func() string       // it, checked anew; "" when it isn't whole
	version               func(string) string // of the checked own a4sx, which says it itself; "" when it doesn't
	terminal              func(dir, exe string, args []string) error
}

var _ openagain.System = againLinux{}

func againSystem(time.Time) openagain.System {
	return againLinux{
		args:                  os.Args[1:],
		euid:                  os.Geteuid,
		bootID:                readLinuxBootID,
		getenv:                os.Getenv,
		sessionActiveUnlocked: linuxSessionActiveUnlocked,
		firstCLI:              sync.OnceValue(againOwnCLI),
		ownCLI:                againOwnCLI,
		version:               linuxCLIVersion(),
		terminal:              status.OpenTerminal,
	}
}

// linuxCLIVersion asks an a4sx for its version: a Linux program has none in its file that could be read. Only for a file
// that ownCLI has checked. It is asked every few seconds, so the answer is kept for as long as the file stays the same.
func linuxCLIVersion() func(string) string {
	var mu sync.Mutex
	var path, known string
	var seen os.FileInfo
	return func(exe string) string {
		mu.Lock()
		defer mu.Unlock()
		fi, err := os.Stat(exe)
		if err != nil {
			return ""
		}
		if known != "" && exe == path && os.SameFile(fi, seen) && fi.Size() == seen.Size() && fi.ModTime().Equal(seen.ModTime()) {
			return known
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "__version-plain")
		cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=/usr/bin:/bin"}
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		f := strings.Fields(string(out))
		if err != nil || len(f) == 0 { // not kept: right after the sign-in it may only have taken too long
			return ""
		}
		path, known, seen = exe, f[0], fi
		return known
	}
}

func readLinuxBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func linuxSessionActiveUnlocked(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "loginctl", "show-session", sessionID, "-p", "Active", "-p", "LockedHint", "--value").Output()
	if err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return len(lines) == 2 && strings.TrimSpace(lines[0]) == "yes" && strings.TrimSpace(lines[1]) == "no"
}

// SessionKey is the boot id and the systemd-logind session id; empty when unknown or running as root.
func (l againLinux) SessionKey() string {
	if l.euid() == 0 {
		return ""
	}
	boot := strings.TrimSpace(l.bootID())
	sid := strings.TrimSpace(l.getenv("XDG_SESSION_ID"))
	if boot == "" || sid == "" {
		return ""
	}
	return boot + "/" + sid
}

// Away fails closed: returns true when no graphical display is present or loginctl does not confirm Active=yes and LockedHint=no.
func (l againLinux) Away() bool {
	if strings.TrimSpace(l.getenv("DISPLAY")) == "" && strings.TrimSpace(l.getenv("WAYLAND_DISPLAY")) == "" {
		return true
	}
	sid := strings.TrimSpace(l.getenv("XDG_SESSION_ID"))
	if sid == "" {
		return true
	}
	return !l.sessionActiveUnlocked(sid)
}

// StartedBySignIn: only the sign-in autostart entry passes the flag; a restart of the app by itself doesn't.
func (l againLinux) StartedBySignIn() bool { return slices.Contains(l.args, install.SignInFlag) }

// OwnStartOff is always "not sure". Linux desktop environments start programs from XDG autostart, systemd user units
// and session restore, so a4sx waits the longer time.
func (againLinux) OwnStartOff(openagain.Target) bool { return false }

func (l againLinux) Targets(ids []string) []openagain.Target {
	ts, cli := againTargets(againCells(ids), func(string) bool { return false }), l.firstCLI()
	if cli == "" {
		return slices.DeleteFunc(ts, func(t openagain.Target) bool { return strings.HasPrefix(t.Key, againCellKey) })
	}
	checks := l.checks(cli)
	for i := range ts {
		if !checks && ts[i].Held == "" && strings.HasPrefix(ts[i].Key, againCellKey) {
			ts[i].Held = openagain.HeldOlder
		}
	}
	return ts
}

// checks reports whether this a4sx can check how a cell starts. One without a version counts as older.
func (l againLinux) checks(exe string) bool {
	c, err := release.CompareSemver(l.version(exe), againCLIFrom)
	return err == nil && c >= 0
}

func (l againLinux) Look(t openagain.Target) openagain.Look {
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

func (l againLinux) Open(t openagain.Target) error {
	c, ok := againTerminalCell(t)
	if !ok {
		return errAgainGone
	}
	dir, args, err := againLaunch(c, t)
	if err != nil {
		return err
	}
	exe := l.ownCLI()
	if exe == "" {
		return openagain.ErrNoTarget
	}
	if !slices.Equal(args, launch.OpenArgs(c.Name, c.MeshID)) && !l.checks(exe) {
		return errAgainOlder
	}
	return l.terminal(dir, exe, args)
}
