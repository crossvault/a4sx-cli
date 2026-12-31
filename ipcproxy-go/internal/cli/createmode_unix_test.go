//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// #3351 N1: a private file (WritePrivate's temp, a lock, a key) is 0600 the instant it exists, under umask 0 too:
// never created wider and narrowed afterwards. The open itself is wrapped, so a create-then-chmod helper fails here
// without strace.
func TestPrivateFilesArePrivateAtCreation(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	var seen []string
	orig := openFile
	openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		f, err := orig(name, flag, perm)
		if err == nil && flag&os.O_CREATE != 0 {
			fi, serr := f.Stat()
			if serr != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s created with mode %v (asked %v)", filepath.Base(name), fi.Mode().Perm(), perm)
			}
			seen = append(seen, filepath.Base(name))
		}
		return f, err
	}
	defer func() { openFile = orig }()
	d := t.TempDir()
	if err := WritePrivate(filepath.Join(d, "amdx.json"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	l, err := Lock(filepath.Join(d, "x.lock"))
	if err != nil {
		t.Fatal(err)
	}
	l.Unlock()
	if len(seen) != 2 {
		t.Fatalf("creates seen: %v", seen)
	}
	if fi, _ := os.Stat(filepath.Join(d, "amdx.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("amdx.json %v", fi.Mode().Perm())
	}
}
