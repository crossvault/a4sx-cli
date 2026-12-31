//go:build unix

package ccplugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

func runClaudeStep(ctx context.Context, claude string, step []string) (stdout, stderr string, err error) {
	// Register signal handler before cmd.Start so a SIGINT/SIGTERM/SIGHUP arriving
	// right after spawn cannot kill Go and orphan the Setpgid child (S3).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	cmd := exec.Command(claude, step...)
	cmd.Stdin = nil
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		select {
		case sig := <-sigCh:
			return "", "", fmt.Errorf("%w: %v", ErrRegisterInterrupted, sig)
		default:
			return "", "", err
		}
	}

	pid := cmd.Process.Pid
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	select {
	case err = <-waitDone:
		if errors.Is(err, exec.ErrWaitDelay) {
			err = nil
		}
		return outBuf.String(), errBuf.String(), err
	case sig := <-sigCh:
		s := syscall.SIGINT
		switch sig {
		case syscall.SIGTERM:
			s = syscall.SIGTERM
		case syscall.SIGHUP:
			s = syscall.SIGHUP
		}
		// Forward signal to the child process group and abort registration (B1/B2).
		_ = syscall.Kill(-pid, s)
		select {
		case <-waitDone:
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		case <-ctx.Done():
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			<-waitDone
		case <-time.After(500 * time.Millisecond):
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			<-waitDone
		}
		return outBuf.String(), errBuf.String(), fmt.Errorf("%w: %v", ErrRegisterInterrupted, sig)
	case <-ctx.Done():
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
		<-waitDone
		return outBuf.String(), errBuf.String(), ctx.Err()
	}
}
