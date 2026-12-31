//go:build windows

package status

import (
	"os"
	"testing"
)

func TestSnapshotProcessesContainsSelf(t *testing.T) {
	parentByPID, exeByPID, err := snapshotProcesses()
	if err != nil {
		t.Fatalf("snapshotProcesses failed: %v", err)
	}
	self := uint32(os.Getpid())
	if _, ok := parentByPID[self]; !ok {
		t.Fatalf("expected current PID %d in parentByPID snapshot", self)
	}
	if exe := exeByPID[self]; exe == "" {
		t.Fatalf("expected non-empty exe name for current PID %d", self)
	}
}
