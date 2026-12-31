//go:build darwin

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

func verifyRealOSChildPIDReuseForTest(t *testing.T, pid int) {
	t.Helper()
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		t.Fatalf("SysctlKinfoProc(%d): %v", pid, err)
	}
	realStart := k.Proc.P_starttime.Sec*1e9 + int64(k.Proc.P_starttime.Usec)*1e3
	if realStart <= 0 {
		t.Fatalf("expected positive start time for pid %d, got %d", pid, realStart)
	}

	if err := verifyDarwinPIDStartTime(restartTargetProc{
		PID:               pid,
		StartTimeUnixNano: realStart,
	}); err != nil {
		t.Fatalf("verifyDarwinPIDStartTime rejected matching (pid=%d, start=%d): %v", pid, realStart, err)
	}

	if err := verifyDarwinPIDStartTime(restartTargetProc{
		PID:               pid,
		StartTimeUnixNano: realStart + 1_000_000,
	}); err == nil || err.Error() != "pid_start_time_mismatch" {
		t.Fatalf("expected pid_start_time_mismatch for reused PID simulation, got: %v", err)
	}
}
