//go:build unix

package proxy

import (
	"os"
	"testing"
)

func makePathNonPrivate(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}
