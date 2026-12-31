//go:build linux || darwin

package logincmd

import (
	"os/exec"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
)

// startCmd is how startDetached starts a process (tests replace it).
var startCmd = func(c *exec.Cmd) error {
	hostpath.Service()
	return c.Start()
}

// startDetached is amdx's _browser_open on a POSIX desktop: the opener runs detached, in its own session, with its
// stdin, stdout and stderr on /dev/null (the browser's warnings never land in the terminal), and is reaped.
func startDetached(argv, env []string) bool {
	c := exec.Command(argv[0], argv[1:]...)
	c.Env = env
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := startCmd(c); err != nil {
		return false
	}
	if c.Process != nil {
		go func() { _ = c.Wait() }() // no zombie left behind
	}
	return true
}

// shellOpen has no POSIX counterpart.
var shellOpen = func(string) bool { return false }

// windowsDefaultOpen is Windows-only (the "windows-default" entry never occurs here outside tests, which see the
// page's path started).
func windowsDefaultOpen(p *loginPage, _ string, env []string, _ bool) bool {
	return p != nil && p.pageOK(p.path) && startDetached([]string{"explorer.exe", p.path}, env)
}
