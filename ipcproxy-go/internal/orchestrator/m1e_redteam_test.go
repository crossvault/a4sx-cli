package orchestrator

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsurePrivateDirChainRefusesAncestorSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	existingSub := filepath.Join(victim, "existing_sub")
	if err := os.MkdirAll(existingSub, 0o700); err != nil {
		t.Fatal(err)
	}
	evilLink := filepath.Join(base, "evil_link")
	if err := os.Symlink(victim, evilLink); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(evilLink, "existing_sub", "new_child")
	err := EnsurePrivateDirChain(target)
	if !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for ancestor symlink %s, got %v", target, err)
	}
	if _, statErr := os.Lstat(filepath.Join(existingSub, "new_child")); !os.IsNotExist(statErr) {
		t.Fatalf("EnsurePrivateDirChain created directory through ancestor symlink: statErr=%v", statErr)
	}
}

func TestAcquireLockRefusesAncestorSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	existingSub := filepath.Join(victim, "existing_sub")
	if err := os.MkdirAll(existingSub, 0o700); err != nil {
		t.Fatal(err)
	}
	evilLink := filepath.Join(base, "evil_link")
	if err := os.Symlink(victim, evilLink); err != nil {
		t.Fatal(err)
	}

	lockPath := filepath.Join(evilLink, "existing_sub", "orchestrator.lock")
	lock, busy, err := AcquireLock(lockPath)
	if lock != nil {
		lock.Unlock()
	}
	if busy || !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for AcquireLock through ancestor symlink, got busy=%v err=%v", busy, err)
	}
	if _, statErr := os.Lstat(filepath.Join(existingSub, "orchestrator.lock")); !os.IsNotExist(statErr) {
		t.Fatalf("AcquireLock created lock file through ancestor symlink: statErr=%v", statErr)
	}
}
