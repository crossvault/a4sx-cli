//go:build unix

package pf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecureDirForeignUIDRefused(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "a4sx", "attach")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	orig := currentEuid
	t.Cleanup(func() { currentEuid = orig })
	// Simulate foreign ownership: dir uid != currentEuid() must be refused (kills S4 mutant 1).
	currentEuid = func() int { return orig() + 1 }
	if err := SecureDir(target, base); err == nil {
		t.Fatal("SecureDir should refuse directory owned by another uid")
	}
}
