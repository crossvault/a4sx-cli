//go:build windows

package harness

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	winDetachedProcess      uint32 = 0x00000008
	winCreateNewProcessGrp  uint32 = 0x00000200
	winCreateBreakawayJob   uint32 = 0x01000000
)

func runWinDetachedStderrParentHelper() {
	_, _ = os.Stderr.WriteString("before-orphan-exit\n")
	cmd := exec.Command(os.Args[0], "-test.run=^TestStdioCoreCloseDoesNotHangOnDetachedGrandchildStderr$")
	cmd.Env = append(os.Environ(), "STDIO_HELPER_MODE=win_detached_stderr_sleeper")
	cmd.Stderr = os.Stderr
	// Try breaking away from job if permitted; fall back to DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winDetachedProcess | winCreateNewProcessGrp | winCreateBreakawayJob,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		cmd = exec.Command(os.Args[0], "-test.run=^TestStdioCoreCloseDoesNotHangOnDetachedGrandchildStderr$")
		cmd.Env = append(os.Environ(), "STDIO_HELPER_MODE=win_detached_stderr_sleeper")
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: winDetachedProcess | winCreateNewProcessGrp,
			HideWindow:    true,
		}
		if err2 := cmd.Start(); err2 != nil {
			_, _ = fmt.Fprintf(os.Stderr, "spawn grandchild failed: %v (fallback: %v)\n", err, err2)
			os.Exit(2)
		}
	}
	_, _ = fmt.Fprintf(os.Stdout, "{\"grandchild_pid\":%d}\n", cmd.Process.Pid)
	os.Exit(0)
}

func runWinDetachedStderrSleeperHelper() {
	time.Sleep(60 * time.Second)
	os.Exit(0)
}

func TestStdioCoreCloseDoesNotHangOnDetachedGrandchildStderr(t *testing.T) {
	switch os.Getenv("STDIO_HELPER_MODE") {
	case "win_detached_stderr_parent":
		runWinDetachedStderrParentHelper()
		return
	case "win_detached_stderr_sleeper":
		runWinDetachedStderrSleeperHelper()
		return
	}

	var stderrBuf bytes.Buffer
	core, err := StartStdioCore(StdioCoreConfig{
		Label:       "test-win-detached-stderr",
		Binary:      os.Args[0],
		Args:        []string{"-test.run=^TestStdioCoreCloseDoesNotHangOnDetachedGrandchildStderr$"},
		Env:         append(os.Environ(), "STDIO_HELPER_MODE=win_detached_stderr_parent"),
		StopTimeout: 2 * time.Second,
		Stderr:      &stderrBuf,
	})
	if err != nil {
		t.Fatalf("StartStdioCore: %v", err)
	}

	var grandchildPID int
	select {
	case ln, ok := <-core.ReadCh():
		if !ok || ln.Err != nil {
			_ = core.Close()
			t.Fatalf("unexpected stdout read: ok=%v err=%v", ok, ln.Err)
		}
		if pidFloat, ok := ln.Msg["grandchild_pid"].(float64); ok {
			grandchildPID = int(pidFloat)
		}
	case <-time.After(3 * time.Second):
		_ = core.Close()
		t.Fatal("timed out waiting for grandchild_pid from helper")
	}
	if grandchildPID <= 0 {
		_ = core.Close()
		t.Fatalf("invalid grandchild_pid: %d", grandchildPID)
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(grandchildPID); err == nil {
			_ = p.Kill()
		}
	})

	start := time.Now()
	select {
	case <-core.exitCh:
	case <-time.After(2 * time.Second):
		t.Errorf("exitCh did not close within 2s (elapsed=%v) while detached grandchild held stderr open", time.Since(start))
	}

	closeStart := time.Now()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- core.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Errorf("Close returned error: %v", err)
		}
		t.Logf("Close returned in %v (grandchild_pid=%d)", time.Since(closeStart), grandchildPID)
	case <-time.After(2500 * time.Millisecond):
		t.Fatalf("Close hung >2.5s while detached grandchild held stderr open")
	}

	if !strings.Contains(stderrBuf.String(), "before-orphan-exit") {
		t.Errorf("expected stderr to contain %q, got %q", "before-orphan-exit", stderrBuf.String())
	}
}
