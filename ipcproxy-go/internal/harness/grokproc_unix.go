//go:build !windows

package harness

import (
	"io"
	"os"
	"os/exec"
	"syscall"
)

// grokSysProcAttr is Popen(start_new_session=True): the bridge runs in a session (and process group) of its own.
func grokSysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

type grokProc struct{}

func grokStartCmd(exe, home, auth string) (*exec.Cmd, *grokProc, io.WriteCloser, io.ReadCloser, func(), error) {
	cmd := exec.Command(exe, "agent", "--leader", "stdio")
	cmd.Env = GrokBridgeEnv(home, auth, os.Environ())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, nil, nil, nil, nil, err
	}
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = grokSysProcAttr()
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, nil, nil, nil, nil, err
	}
	waitFn := func() { _, _ = cmd.Process.Wait() }
	return cmd, nil, stdin, stdout, waitFn, nil
}

func grokAttach(*os.Process) *grokProc { return nil }

func (*grokProc) end(p *os.Process, hard bool) { grokEnd(p, hard) }

func (*grokProc) release() {}

// grokEnd is _GrokBridge._end on POSIX: os.killpg(pid, SIGKILL if hard else SIGTERM); an error (gone already) is
// ignored.
func grokEnd(p *os.Process, hard bool) {
	sig := syscall.SIGTERM
	if hard {
		sig = syscall.SIGKILL
	}
	_ = syscall.Kill(-p.Pid, sig)
}
