//go:build windows

package ccplugin

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func setDetachedSysProcAttr(cmd *exec.Cmd) {
	// Windows job assignment covers all descendants without breakaway.
}

// TestRunClaudeStepWindowsJobAssignFailureAndSuccessKeepsGrandchild verifies N1:
//   - If AssignProcessToJobObject fails, the suspended child is terminated without executing and an error is returned.
//   - After a successful step, closing the job handle does NOT kill surviving grandchildren.
func TestRunClaudeStepWindowsJobAssignFailureAndSuccessKeepsGrandchild(t *testing.T) {
	stubDir, err := os.MkdirTemp(testTempRoot, "reg-win-n1-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stubDir) })
	mktDir := filepath.Join(stubDir, "mkt")
	if err := os.MkdirAll(mktDir, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("assign_failure_aborts_suspended_child", func(t *testing.T) {
		ranMarker := filepath.Join(stubDir, "should-not-run.marker")
		stub := filepath.Join(stubDir, "claude-marker.cmd")
		if err := os.WriteFile(stub, []byte("@echo off\r\necho ran>\""+ranMarker+"\"\r\nexit /b 0\r\n"), 0o700); err != nil {
			t.Fatal(err)
		}

		origAssign := assignProcessToJobFunc
		t.Cleanup(func() { assignProcessToJobFunc = origAssign })
		assignProcessToJobFunc = func(job windows.Handle, process windows.Handle) error {
			return windows.ERROR_ACCESS_DENIED
		}

		_, _, err := runClaudeStep(context.Background(), stub, []string{"plugin", "marketplace", "add", mktDir})
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected ERROR_ACCESS_DENIED from AssignProcessToJobObject, got: %v", err)
		}
		if _, statErr := os.Stat(ranMarker); statErr == nil {
			t.Fatalf("suspended child executed despite failed AssignProcessToJobObject")
		}
	})

	t.Run("success_does_not_kill_surviving_grandchild", func(t *testing.T) {
		gcPidFile := filepath.Join(stubDir, "gc-survive.pid")
		t.Cleanup(func() { killRecordedPID(gcPidFile) })
		stub := writeHelperClaudeStub(t, stubDir, "claude-survive", "pipe-writer-parent-exit0", gcPidFile)

		_, _, err := runClaudeStep(context.Background(), stub, []string{"plugin", "marketplace", "add", mktDir})
		if err != nil {
			t.Fatalf("runClaudeStep failed: %v", err)
		}
		raw, err := os.ReadFile(gcPidFile)
		if err != nil {
			t.Fatalf("read grandchild pid file: %v", err)
		}
		gcPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || gcPID <= 0 {
			t.Fatalf("invalid grandchild pid %q: %v", string(raw), err)
		}
		gcStart, err := pf.ProcStart(gcPID)
		if err != nil || gcStart == "" || !ProcLive(gcPID, gcStart) {
			t.Fatalf("surviving grandchild pid %d was killed after successful step (start=%q err=%v)", gcPID, gcStart, err)
		}
	})
}
