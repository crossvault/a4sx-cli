// Package hostpath names the places of this account that no environment variable moves: /run/user/<uid>, /tmp, the
// home folder of the OS user database, and what acts on the account's desktop (the autostart service, the browser). The program always gets the real
// ones. A test binary gets the ones internal/testiso set with Isolate, and stops when nothing was set: a test must
// never reach the running cells or the autostart entry of the person who runs it.
//
// There is no environment variable and no flag for this on purpose: it would let others redirect these places in the
// program.
package hostpath

import (
	"flag"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strconv"
)

// Places are the replaceable folders. RunUser may be empty (a host without /run/user/<uid>).
type Places struct{ RunUser, Tmp, Home string }

var isolated *Places

// inTest reports whether this process is a `go test` binary (without linking package testing into the program).
var inTest = func() bool { return flag.Lookup("test.v") != nil }

// Isolate sets the places of a test binary. In the program it panics.
func Isolate(p Places) {
	if !inTest() {
		panic("hostpath: Isolate is for tests only")
	}
	if p.Tmp == "" || p.Home == "" {
		panic("hostpath: Isolate needs Tmp and Home")
	}
	isolated = &p
}

// replaced returns a test's places, nil in the program; a test binary without them stops here, before it did anything.
func replaced(what string) *Places {
	if isolated == nil && inTest() {
		panic("hostpath: this test would reach the real " + what + "; give the package a TestMain with testiso.Main")
	}
	return isolated
}

// Real returns the real places, also in a test binary: for testiso's check that a run left them alone, never to write.
func Real() Places {
	p := Places{RunUser: fmt.Sprintf("/run/user/%d", os.Getuid()), Tmp: "/tmp"}
	if u, err := realUser(); err == nil && u != nil {
		p.Home = u.HomeDir
	}
	return p
}

// realUser queries the OS user database for the current account without falling back to $HOME
// (os/user.Current falls back to $HOME/$USER on Unix when CGO_ENABLED=0 and the UID has no /etc/passwd entry).
func realUser() (*user.User, error) {
	if runtime.GOOS != "windows" {
		return user.LookupId(strconv.Itoa(os.Getuid()))
	}
	return user.Current()
}

// RunUser is /run/user/<uid>, whether it exists or not.
func RunUser() string {
	if p := replaced("/run/user folder"); p != nil {
		return p.RunUser
	}
	return fmt.Sprintf("/run/user/%d", os.Getuid())
}

// Tmp is /tmp, the last runtime base.
func Tmp() string {
	if p := replaced("/tmp"); p != nil {
		return p.Tmp
	}
	return "/tmp"
}

// UserHome is the home folder of the OS user database, whatever HOME says.
func UserHome() (string, error) {
	if p := replaced("home folder"); p != nil {
		return p.Home, nil
	}
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// Service is called right before the account's real autostart service (launchctl) or its browser is started. It does
// nothing in the program and stops every test binary, isolated or not: the service goes by label, so another home folder
// wouldn't protect the real entry. It isn't an error, because callers read a failed start as "wasn't running".
func Service() {
	if inTest() {
		panic("hostpath: a test must not reach the real autostart service or browser; replace the runner")
	}
}
