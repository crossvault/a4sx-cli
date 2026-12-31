//go:build !windows

package harness

import (
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

type stdioProc interface {
	kill()
	release()
}

type stdioUnixProc struct {
	pid int
}

func (p *stdioUnixProc) kill() {
	if p == nil || p.pid <= 0 {
		return
	}
	_ = syscall.Kill(-p.pid, syscall.SIGKILL)
}

func (*stdioUnixProc) release() {}

func stdioStartProc(exe string, args []string, cwd string, env []string, stderr io.Writer) (int, stdioProc, io.WriteCloser, io.ReadCloser, func(), error) {
	cmd := exec.Command(exe, args...)
	cmd.Dir = cwd
	cmd.Env = env
	var stderrR, stderrW *os.File
	var err error
	if stderr == nil {
		cmd.Stderr = io.Discard
	} else {
		stderrR, stderrW, err = os.Pipe()
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		cmd.Stderr = stderrW
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		if stderrR != nil {
			_ = stderrR.Close()
			_ = stderrW.Close()
		}
		return 0, nil, nil, nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		if stderrR != nil {
			_ = stderrR.Close()
			_ = stderrW.Close()
		}
		return 0, nil, nil, nil, nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		if stderrR != nil {
			_ = stderrR.Close()
			_ = stderrW.Close()
		}
		return 0, nil, nil, nil, nil, err
	}
	if stderrW != nil {
		_ = stderrW.Close()
	}
	var stderrDone chan struct{}
	if stderrR != nil {
		stderrDone = make(chan struct{})
		go func() {
			defer close(stderrDone)
			_, _ = io.Copy(stderr, stderrR)
			if c, ok := stderr.(io.Closer); ok {
				_ = c.Close()
			}
			_ = stderrR.Close()
		}()
	}
	waitFn := func() {
		_, _ = cmd.Process.Wait()
		if stderrDone != nil {
			timer := time.NewTimer(1 * time.Second)
			select {
			case <-stderrDone:
				timer.Stop()
			case <-timer.C:
				_ = stderrR.Close()
				<-stderrDone
			}
		}
	}
	return cmd.Process.Pid, &stdioUnixProc{pid: cmd.Process.Pid}, stdin, stdout, waitFn, nil
}
