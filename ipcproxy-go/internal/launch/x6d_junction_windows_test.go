//go:build windows

package launch

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestCreateJunctionWinRejectsMixedSlashUNC(t *testing.T) {
	root := t.TempDir()
	targets := []string{
		`\\server\share`,
		`//server/share`,
		`\/server\share`,
		`/\server/share`,
	}
	for i, tgt := range targets {
		dst := filepath.Join(root, "j"+string(rune('0'+i)))
		err := createJunctionWin(dst, tgt)
		if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			t.Fatalf("createJunctionWin(%q) = %v, want ERROR_INVALID_PARAMETER", tgt, err)
		}
		if _, statErr := os.Lstat(dst); !os.IsNotExist(statErr) {
			t.Fatalf("leftover dir %s exists after rejected UNC prefix %q", dst, tgt)
		}
	}
}
