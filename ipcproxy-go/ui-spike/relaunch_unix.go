//go:build !windows

package main

import (
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func isReparsePointPath(_ string) bool { return false }

func startDetachedSelf(exe string, args []string) error {
	cmdExe, cmdArgs := buildRelaunchCommand(exe, args, runtime.GOOS)
	install.BlockProgramInTests("app restart", cmdExe) // what really starts: for an app bundle that is /usr/bin/open
	if _, _, inBundle := status.AppBundleRoot(exe); inBundle {
		if _, err := status.ValidateBundleExecutable(exe, runtime.GOOS); err != nil {
			return err
		}
	} else if err := validateExistingRegularNonSymlink(exe, runtime.GOOS); err != nil {
		return err
	}
	cmd := exec.Command(cmdExe, cmdArgs...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

func waitForProcessExit(pid int, maxWait time.Duration) bool {
	return pollProcessExit(pid, maxWait, status.ProcessAlive)
}
