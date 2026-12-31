//go:build !windows

package launch

import (
	"context"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func openCodeNotifySignals() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

func prepareOpenCodeCmd(cmd *exec.Cmd) (onStarted func(), stopTree func()) {
	pf.SetPdeathsig(cmd) // Linux: ends with a launch that is killed hard, or it would hold the cell for good
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	onStarted = func() {}
	stopTree = func() {
		if cmd == nil || cmd.Process == nil {
			return
		}
		pgid := cmd.Process.Pid
		if pgid > 0 {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		} else {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
	}
	return onStarted, stopTree
}

func forceKillOpenCodeCmd(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pgid := cmd.Process.Pid
	if pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	} else {
		_ = cmd.Process.Kill()
	}
}
