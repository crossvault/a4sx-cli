package cli

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// A lock held by one opener is "busy" (pf.ErrLocked) for the next, never an open error: on Windows the lock file's
// create handle shares nothing, so it must not be the handle that holds the lock (#3349's start.lock busy test).
func TestLockHeldIsBusyForTheNextOpener(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	l, err := TryLock(p) // creates it
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); !errors.Is(err, pf.ErrLocked) {
		t.Fatalf("second TryLock: %v, want pf.ErrLocked", err)
	}
	l.Unlock()
	l2, err := TryLock(p)
	if err != nil {
		t.Fatalf("after Unlock: %v", err)
	}
	l2.Unlock()
}
