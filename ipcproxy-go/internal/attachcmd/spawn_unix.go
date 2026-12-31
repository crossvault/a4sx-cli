//go:build !windows

package attachcmd

import (
	"os"
	"os/exec"
	"syscall"
)

// startDetached starts cmd in a new session (setsid), files as fds 3, 4, ….
func startDetached(cmd *exec.Cmd, files []*os.File) error {
	cmd.ExtraFiles = files
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

// openLogAppend opens (creating it 0600, never through a link) a log for appending: a regular file only
// (pf_open_regular: O_NONBLOCK, so a FIFO planted there never blocks the open, and is refused).
func openLogAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, syscall.EINVAL
	}
	return f, nil
}

// inheritFD is the number a file in `files` has in the child: 3 + its index.
func inheritFD(i int, _ *os.File) string { return itoa(3 + i) }

// exitCodeOf is Popen's returncode: the exit status, or -N when signal N ended it (Go's ExitCode says -1 there).
func exitCodeOf(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return -int(ws.Signal())
	}
	return ps.ExitCode()
}
