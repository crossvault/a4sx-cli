//go:build windows

package pf

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// Mesh mode's PR_SET_DUMPABLE stand-in on Windows (amdx's pf_win_harden_process): after it, a same-user process
// can open this one to query or wait for it, never to read its memory. Before it, the Go proxy refused mesh mode on
// every Windows host (SetNonDumpable was a stub returning false).
func TestSetNonDumpableKeepsSameUserOutOfTheMemory(t *testing.T) {
	if !SetNonDumpable() {
		t.Fatal("SetNonDumpable failed on Windows")
	}
	pid := uint32(os.Getpid())
	h, err := windows.OpenProcess(windows.PROCESS_VM_READ, false, pid)
	if err == nil {
		windows.CloseHandle(h)
		t.Fatal("PROCESS_VM_READ was granted after SetNonDumpable")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("PROCESS_VM_READ: %v, want access denied", err)
	}
	h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		t.Fatalf("query/wait access was taken away too: %v", err)
	}
	windows.CloseHandle(h)
}
