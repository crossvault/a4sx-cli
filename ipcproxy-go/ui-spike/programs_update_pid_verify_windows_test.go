//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

func verifyRealOSChildPIDReuseForTest(t *testing.T, pid int) {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("OpenProcess(%d): %v", pid, err)
	}
	defer windows.CloseHandle(h)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		t.Fatalf("GetProcessTimes(%d): %v", pid, err)
	}
	realStart := creation.Nanoseconds()
	if realStart <= 0 {
		t.Fatalf("expected positive creation timestamp for pid %d, got %d", pid, realStart)
	}

	// Matching (PID, StartTimeUnixNano) must be ACCEPTED by the real Windows kernel check.
	if err := verifyWindowsHandleIdentity(h, restartTargetProc{
		PID:               pid,
		StartTimeUnixNano: realStart,
	}); err != nil {
		t.Fatalf("verifyWindowsHandleIdentity rejected matching (pid=%d, start=%d): %v", pid, realStart, err)
	}

	// Mismatched StartTimeUnixNano (simulating PID reuse) must be REJECTED!
	if err := verifyWindowsHandleIdentity(h, restartTargetProc{
		PID:               pid,
		StartTimeUnixNano: realStart + 1_000_000,
	}); err == nil || err.Error() != "pid_start_time_mismatch" {
		t.Fatalf("expected pid_start_time_mismatch for reused PID simulation, got: %v", err)
	}
}
