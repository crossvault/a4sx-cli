//go:build windows

package pf

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// dropDebugPrivilege switches SeDebugPrivilege off in this test's own process. An administrator's process may have it on
// (GitHub's Windows machines do), and with it Windows opens every process, whatever its access list says.
func dropDebugPrivilege(t *testing.T) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &tp.Privileges[0].Luid); err != nil {
		t.Fatal(err)
	}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// Mesh mode's PR_SET_DUMPABLE stand-in on Windows (amdx's pf_win_harden_process): after it, a same-user process
// can open this one to query or wait for it, never to read its memory. Before it, the Go proxy refused mesh mode on
// every Windows host (SetNonDumpable was a stub returning false).
func TestSetNonDumpableKeepsSameUserOutOfTheMemory(t *testing.T) {
	dropDebugPrivilege(t)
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
