package pf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecureDirNormalAndFileRefusal(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "a4sx", "attach", "modes")
	if err := SecureDir(target, base); err != nil {
		t.Fatalf("SecureDir create: %v", err)
	}
	// Idempotent reuse
	if err := SecureDir(target, base); err != nil {
		t.Fatalf("SecureDir reuse: %v", err)
	}
	// Regular file in path must be refused
	filePath := filepath.Join(base, "a4sx", "notadir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SecureDir(filepath.Join(filePath, "sub"), base); err == nil {
		t.Fatal("SecureDir should refuse regular file component")
	}
	// Symlink component must be refused (skip if OS disallows unprivileged symlink creation)
	outside := t.TempDir()
	linkPath := filepath.Join(base, "a4sx", "linked")
	if err := os.Symlink(outside, linkPath); err == nil {
		if err := SecureDir(filepath.Join(linkPath, "sub"), base); err == nil {
			t.Fatal("SecureDir should refuse symlink component")
		}
	}
}

func TestTightenPrivateTree(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(sub, "state.json")
	if err := os.WriteFile(f, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := TightenPrivateTree(root); err != nil {
		t.Fatalf("TightenPrivateTree failed: %v", err)
	}
	if err := TightenPrivateTree(root); err != nil {
		t.Fatalf("TightenPrivateTree second call failed: %v", err)
	}
	// Regular file as root must be refused.
	if err := TightenPrivateTree(f); err == nil {
		t.Fatal("TightenPrivateTree should refuse non-directory root")
	}
	// Symlink inside tree must be refused (skip if OS disallows unprivileged symlink creation).
	outside := t.TempDir()
	linkPath := filepath.Join(root, "esc")
	if err := os.Symlink(outside, linkPath); err == nil {
		if err := TightenPrivateTree(root); err == nil {
			t.Fatal("TightenPrivateTree should refuse symlink inside tree")
		}
		_ = os.Remove(linkPath)
	}
}
