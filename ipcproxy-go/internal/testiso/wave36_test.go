package testiso

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWave36UnderWindowsCaseInsensitive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows case-insensitive path test")
	}
	if root == "" {
		t.Fatal("testiso root is empty")
	}
	p := filepath.Join(root, "sub", "file.txt")
	alt := strings.ToLower(p[:1]) + strings.ToUpper(p[1:])
	if !Under(alt) {
		t.Fatalf("expected Under(%q) to be true for root %q", alt, root)
	}
	outside := filepath.Join(filepath.Dir(root), "outside-other-dir")
	if Under(outside) {
		t.Fatalf("expected Under(%q) to be false for root %q", outside, root)
	}
}
