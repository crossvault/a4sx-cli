//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"golang.org/x/sys/unix"
)

// verifyLinuxPIDStartTime re-checks /proc/<pid> UID and start time right before signaling.
func verifyLinuxPIDStartTime(target restartTargetProc) error {
	if target.PID <= 0 || target.StartTimeUnixNano <= 0 {
		return errors.New("pid_start_time_mismatch")
	}
	procDir := filepath.Join("/proc", strconv.Itoa(target.PID))
	uid, _, ok := readLinuxProcUIDAndRSS(filepath.Join(procDir, "status"))
	if !ok {
		return errProcessGone
	}
	if uid != os.Getuid() {
		return errors.New("owner_mismatch")
	}
	bootSec := readLinuxBootTimeSec()
	_, startTicks := readLinuxProcStat(filepath.Join(procDir, "stat"))
	var startNano int64
	if bootSec > 0 && startTicks > 0 {
		startNano = bootSec*1e9 + int64(startTicks)*10_000_000
	}
	if startNano != target.StartTimeUnixNano {
		return errors.New("pid_start_time_mismatch")
	}
	return nil
}

// defaultGracefulCloseApp sends SIGTERM to a verified Antigravity root PID on Linux.
func defaultGracefulCloseApp(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("app_restart_close")
	if err := verifyLinuxPIDStartTime(target); err != nil {
		return err
	}
	if err := unix.Kill(target.PID, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// defaultGracefulCloseClaude sends SIGINT to an a4sx-owned Claude Code PID on Linux.
func defaultGracefulCloseClaude(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("claude_restart_close")
	if err := verifyLinuxPIDStartTime(target); err != nil {
		return err
	}
	if err := unix.Kill(target.PID, unix.SIGINT); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// defaultForceEndProc sends SIGKILL ONLY after the user confirmed the second question
// and /proc/<pid> UID + start time were re-verified.
func defaultForceEndProc(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("proc_force_end")
	if err := verifyLinuxPIDStartTime(target); err != nil {
		if isProcessGoneErr(err) {
			return nil
		}
		return err
	}
	if err := unix.Kill(target.PID, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// defaultRelaunchApp relaunches the exact previously-running executable path on Linux
// with a4sx environment variables and secrets scrubbed.
func defaultRelaunchApp(_ context.Context, spec AppRelaunchSpec) error {
	install.BlockRealInTests("app_restart_relaunch")
	exe := strings.TrimSpace(spec.ExePath)
	if exe == "" || !filepath.IsAbs(exe) || strings.ContainsRune(exe, 0) {
		return errors.New("invalid_exe_path")
	}
	if _, err := os.Stat(exe); err != nil {
		return err
	}
	cmd := exec.Command(exe)
	if len(spec.Env) > 0 {
		cmd.Env = scrubA4SXEnv(spec.Env)
	} else {
		cmd.Env = scrubA4SXEnv(os.Environ())
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
