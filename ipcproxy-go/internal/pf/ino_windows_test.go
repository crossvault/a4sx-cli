//go:build windows

package pf

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// M1a review M2: on Windows the file identity is the volume serial and file index (Python's st_ino / st_dev), not
// the mtime/size key: two files with the same size and mtime differ, a file replaced at the same path differs, and
// the same file matches by path and by handle.
func TestInoAtIsTheFileIndex(t *testing.T) {
	d := t.TempDir()
	a, b := filepath.Join(d, "a"), filepath.Join(d, "b")
	stamp := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("same"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	fa, _ := os.Stat(a)
	fb, _ := os.Stat(b)
	if Ino(fa) != Ino(fb) {
		t.Fatal("setup: the mtime/size keys should collide")
	}
	ka, kb := InoAt(a, fa), InoAt(b, fb)
	if ka == 0 || kb == 0 || ka == kb {
		t.Fatalf("InoAt: %x %x", ka, kb)
	}
	f, err := os.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	if InoOf(f) != ka {
		t.Fatalf("by handle %x, by path %x", InoOf(f), ka)
	}
	f.Close()
	if err := Replace(b, a); err != nil { // another file now sits at a, with the same size and mtime
		t.Fatal(err)
	}
	fa2, _ := os.Stat(a)
	if InoAt(a, fa2) == ka || InoAt(a, fa2) != kb {
		t.Fatalf("after the replace: %x (was %x, the moved file %x)", InoAt(a, fa2), ka, kb)
	}
}
