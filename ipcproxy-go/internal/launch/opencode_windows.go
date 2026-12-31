//go:build windows

package launch

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/windows"
)

func openCodeNotifySignals() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func prepareOpenCodeCmd(cmd *exec.Cmd) (onStarted func(), stopTree func()) {
	job := newKillOnCloseJob()
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	onStarted = func() {
		if cmd != nil && cmd.Process != nil {
			job.assignPID(cmd.Process.Pid)
		}
	}
	stopTree = func() {
		job.finish(true)
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	return onStarted, stopTree
}

func forceKillOpenCodeCmd(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
