//go:build !windows

package install

import (
	"os"
	"testing"
)

func makeWorldWritableForTest(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatalf("chmod 0777 %s: %v", path, err)
	}
}
