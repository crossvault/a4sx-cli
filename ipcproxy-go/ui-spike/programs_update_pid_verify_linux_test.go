//go:build linux

package main

import (
	"path/filepath"
	"strconv"
	"testing"
)

func verifyRealOSChildPIDReuseForTest(t *testing.T, pid int) {
	t.Helper()
	bootSec := readLinuxBootTimeSec()
	_, startTicks := readLinuxProcStat(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	realStart := bootSec*1e9 + int64(startTicks)*10_000_000
	if realStart <= 0 {
		t.Fatalf("expected positive /proc start time for pid %d, got %d", pid, realStart)
	}

	if err := verifyLinuxPIDStartTime(restartTargetProc{
		PID:               pid,
		StartTimeUnixNano: realStart,
	}); err != nil {
		t.Fatalf("verifyLinuxPIDStartTime rejected matching (pid=%d, start=%d): %v", pid, realStart, err)
	}

	if err := verifyLinuxPIDStartTime(restartTargetProc{
		PID:               pid,
		StartTimeUnixNano: realStart + 1_000_000,
	}); err == nil || err.Error() != "pid_start_time_mismatch" {
		t.Fatalf("expected pid_start_time_mismatch for reused PID simulation, got: %v", err)
	}
}
