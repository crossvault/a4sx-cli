//go:build windows

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// batch 1 nit (a): while another process holds the lock file through a handle that shares nothing (its create, for
// an instant), TryLock says busy and Lock waits, never an open error.
func TestLockDuringAnotherCreateIsBusyThenWaits(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); !errors.Is(err, pf.ErrLocked) {
		windows.CloseHandle(h)
		t.Fatalf("TryLock during the unshared handle: %v, want pf.ErrLocked", err)
	}
	go func() { time.Sleep(300 * time.Millisecond); windows.CloseHandle(h) }()
	done := make(chan error, 1)
	go func() {
		l, err := Lock(p)
		if err == nil {
			l.Unlock()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Lock: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Lock never got the file")
	}
}
