//go:build !windows

package proxy

import (
	"os"
	"testing"
)

// holdFile makes path unreadable without changing its content, mtime or inode: no read permission.
func holdFile(t *testing.T, path string) (release func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	return func() { _ = os.Chmod(path, 0o600) }
}

// linkLoopAt makes path and back links to each other.
func linkLoopAt(t *testing.T, path, back string) {
	t.Helper()
	for _, l := range [][2]string{{back, path}, {path, back}} {
		if err := os.Symlink(l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
}
