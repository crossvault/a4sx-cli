//go:build unix

package proxy

import (
	"os"
	"testing"
)

// widenForTest leaves a file's mode as the test set it: on POSIX the mode bits are what the checks read.
func widenForTest(*testing.T, string) {}

// symlinkOrSkip is os.Symlink; on POSIX a failure is a test failure.
func symlinkOrSkip(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Fatal(err)
	}
}
