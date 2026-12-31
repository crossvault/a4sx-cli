//go:build windows

package agyattach

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func createJunction(t *testing.T, link, target string) {
	t.Helper()
	cmd := exec.Command("cmd", "/c", "mklink", "/J", link, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func TestPurgeAllStoresRefusesWindowsJunction(t *testing.T) {
	tmp := t.TempDir()

	// Case 1: attachDir itself is a junction.
	victim := filepath.Join(tmp, "victim")
	victimCells := filepath.Join(victim, "cells")
	if err := os.MkdirAll(victimCells, 0o700); err != nil {
		t.Fatalf("mkdir victimCells: %v", err)
	}
	victimFile := filepath.Join(victimCells, "cell-1.messages.json")
	if err := os.WriteFile(victimFile, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write victimFile: %v", err)
	}
	jAttach := filepath.Join(tmp, "attach-junction")
	createJunction(t, jAttach, victim)

	if err := PurgeAllStores(jAttach); !errors.Is(err, ErrStoreSymlink) {
		t.Fatalf("PurgeAllStores(junction attachDir) = %v, want ErrStoreSymlink", err)
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("victimFile was unexpectedly modified/removed: %v", err)
	}

	// Case 2: attachDir\cells is a junction.
	realAttach := filepath.Join(tmp, "real-attach")
	if err := os.MkdirAll(realAttach, 0o700); err != nil {
		t.Fatalf("mkdir realAttach: %v", err)
	}
	victim2 := filepath.Join(tmp, "victim2")
	if err := os.MkdirAll(victim2, 0o700); err != nil {
		t.Fatalf("mkdir victim2: %v", err)
	}
	victimFile2 := filepath.Join(victim2, "cell-2.messages.json")
	if err := os.WriteFile(victimFile2, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write victimFile2: %v", err)
	}
	createJunction(t, filepath.Join(realAttach, "cells"), victim2)

	if err := PurgeAllStores(realAttach); !errors.Is(err, ErrStoreSymlink) {
		t.Fatalf("PurgeAllStores(junction cells) = %v, want ErrStoreSymlink", err)
	}
	if _, err := os.Stat(victimFile2); err != nil {
		t.Fatalf("victimFile2 was unexpectedly modified/removed: %v", err)
	}
}
