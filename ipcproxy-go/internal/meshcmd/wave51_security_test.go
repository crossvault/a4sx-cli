package meshcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWave51CellIdentityRenameBoundedAndNoFollow(t *testing.T) {
	dir := t.TempDir()
	ident := filepath.Join(dir, "identity.json")

	// Oversized file (> 1 MiB) must be refused without overwriting.
	big := append([]byte(`{"name":"old","aid":"aid-1","pad":"`), bytes.Repeat([]byte("x"), 1<<20)...)
	big = append(big, []byte(`"}`)...)
	if err := os.WriteFile(ident, big, 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	if err := cellIdentityRename(ident, "old", "new"); err == nil {
		t.Fatalf("expected cellIdentityRename to refuse oversized file")
	}

	// Symlink (when OS allows creation) must be refused without modifying target.
	_ = os.Remove(ident)
	target := filepath.Join(dir, "real-identity.json")
	orig := `{"name":"old","aid":"aid-1"}`
	if err := os.WriteFile(target, []byte(orig), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, ident); err == nil {
		if err := cellIdentityRename(ident, "old", "new"); err == nil {
			t.Fatalf("expected cellIdentityRename to refuse symlink")
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != orig {
			t.Fatalf("symlink target modified: err=%v got=%q", err, string(got))
		}
	}
}
