//go:build linux || darwin

package logincmd

import (
	"os"
	"testing"
)

func privateFile(t *testing.T, p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm() == 0o600
}
