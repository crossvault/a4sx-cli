//go:build !windows

package mcpplugin

import (
	"os"
	"testing"
)

func assertPrivateFilePerm(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		t.Fatalf("%s is not a regular non-symlink file: mode=%v", path, fi.Mode())
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s perm = %o, want 0600", path, perm)
	}
}
