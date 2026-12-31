//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// defaultRealPathWritable performs a real OS kernel write-permission check
// (access(W_OK)) on both the target binary and its parent directory so
// root-owned paths like /usr/bin are NEVER reported writable for a normal user.
func defaultRealPathWritable(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" || strings.ContainsRune(p, 0) {
		return false
	}
	if _, err := os.Stat(p); err != nil {
		return false
	}
	if unix.Access(p, unix.W_OK) != nil {
		return false
	}
	dir := filepath.Dir(p)
	if dir == "" || unix.Access(dir, unix.W_OK) != nil {
		return false
	}
	return true
}

// defaultGracefulCloseUpdateCell stops a verified a4sx-owned CLI cell on POSIX.
func defaultGracefulCloseUpdateCell(ctx context.Context, target restartTargetProc) error {
	return defaultGracefulCloseClaude(ctx, target)
}

// runProgramUpdaterWithWaitDelay executes an allowlisted updater command directly
// (no shell), bounds stdout/stderr pipe drainage via cmd.WaitDelay, and runs the
// updater in its own process group so timeout or cancel can kill the entire tree
// while a clean exit leaves surviving background helpers running.
func runProgramUpdaterWithWaitDelay(
	ctx context.Context,
	waitDelay time.Duration,
	env []string,
	dir string,
	bin string,
	args ...string,
) ([]byte, error) {
	if strings.TrimSpace(bin) == "" || strings.ContainsRune(bin, 0) {
		return nil, errors.New("invalid_updater_bin")
	}
	if waitDelay <= 0 {
		waitDelay = defaultUpdaterWaitDelay
	}

	buf := newLimitedUpdaterBuffer(maxUpdaterOutputBytes)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = nil
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.WaitDelay = waitDelay
	if len(env) > 0 {
		cmd.Env = env
	}
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			return cmd.Process.Kill()
		}
		return nil
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pgid := 0
	if cmd.Process != nil {
		pgid = cmd.Process.Pid
	}

	err := cmd.Wait()
	out := buf.Bytes()
	if ctx.Err() != nil {
		if pgid > 0 {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
		return out, ctx.Err()
	}
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		return out, nil
	}
	return out, err
}
