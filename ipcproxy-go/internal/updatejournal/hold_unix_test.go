//go:build !windows

package updatejournal

import (
	"os"
	"testing"
)

// holdAlone makes path unreadable until release is called.
func holdAlone(t *testing.T, path string) (release func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	release = func() { _ = os.Chmod(path, 0o600) }
	t.Cleanup(release)
	return release
}

// denyRead takes away the right to read path, for good.
func denyRead(t *testing.T, path string, _ bool) { holdAlone(t, path) }
