package ccplugin

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeHelperClaudeStub(t *testing.T, stubDir, name, helperMode, gcPidFile string) string {
	t.Helper()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Separator == '\\' {
		p := filepath.Join(stubDir, name+".cmd")
		script := "@echo off\r\nset A4SX_TEST_SLEEPER_HELPER=" + helperMode + "\r\nset A4SX_TEST_GRANDCHILD_PID_FILE=" + gcPidFile + "\r\n\"" + selfExe + "\"\r\n"
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := filepath.Join(stubDir, name)
	script := "#!/bin/sh\nA4SX_TEST_SLEEPER_HELPER=" + helperMode + " A4SX_TEST_GRANDCHILD_PID_FILE=\"" + gcPidFile + "\" exec \"" + selfExe + "\"\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func killRecordedPID(pidFile string) {
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
}

// TestRunClaudeStepDetachedPipeWriterNoRaceOrHang verifies:
//   - B1: timeout with a detached grandchild actively writing to stdout/stderr has no data race
//     or goroutine leak because cmd.WaitDelay bounds pipe teardown and <-waitDone is always awaited.
//   - N2: normal exit 0 with a grandchild holding stdout/stderr open returns cleanly within WaitDelay
//     instead of waiting for the full 60s registration timeout.
func TestRunClaudeStepDetachedPipeWriterNoRaceOrHang(t *testing.T) {
	stubDir, err := os.MkdirTemp(testTempRoot, "reg-b1-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stubDir) })
	mktDir := filepath.Join(stubDir, "mkt")
	if err := os.MkdirAll(mktDir, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("timeout_with_active_pipe_writer", func(t *testing.T) {
		gcPidFile := filepath.Join(stubDir, "gc-timeout.pid")
		t.Cleanup(func() { killRecordedPID(gcPidFile) })
		stub := writeHelperClaudeStub(t, stubDir, "claude-pipe-timeout", "pipe-writer-parent-timeout", gcPidFile)
		t.Setenv("A4SX_CLAUDE", stub)

		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()

		start := time.Now()
		ok, reinstalled, detail := RegisterWithClaudeCtx(ctx, mktDir, false)
		elapsed := time.Since(start)
		if ok || reinstalled || !strings.Contains(detail, "took longer than") {
			t.Fatalf("RegisterWithClaudeCtx timeout: ok=%v reinstalled=%v detail=%q", ok, reinstalled, detail)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("timeout with active pipe writer took %v (expected prompt WaitDelay teardown)", elapsed)
		}
	})

	t.Run("normal_exit_with_lingering_pipe_writer", func(t *testing.T) {
		gcPidFile := filepath.Join(stubDir, "gc-exit0.pid")
		t.Cleanup(func() { killRecordedPID(gcPidFile) })
		stub := writeHelperClaudeStub(t, stubDir, "claude-pipe-exit0", "pipe-writer-parent-exit0", gcPidFile)

		start := time.Now()
		_, _, err := runClaudeStep(context.Background(), stub, []string{"plugin", "marketplace", "add", mktDir})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("runClaudeStep normal exit with pipe-holding grandchild returned error: %v", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("runClaudeStep hung %v waiting for grandchild pipe EOF (N2)", elapsed)
		}
	})
}
