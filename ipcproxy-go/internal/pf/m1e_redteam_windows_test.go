//go:build windows

package pf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecureDirAcceptsDifferentCaseOnWindows(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "SubDir", "Leaf")
	altBase := strings.ToLower(base)
	if altBase == base {
		altBase = strings.ToUpper(base)
	}
	if err := SecureDir(target, altBase); err != nil {
		t.Fatalf("SecureDir(%q, %q) failed on case difference: %v", target, altBase, err)
	}
	if fi, err := os.Lstat(target); err != nil || !fi.IsDir() {
		t.Fatalf("expected directory %q to exist, err=%v", target, err)
	}
}
