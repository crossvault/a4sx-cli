//go:build unix

package update

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/unix"
)

func createPrivateTemp(dir string) (*os.File, error) {
	var buf [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		p := filepath.Join(dir, "a4sx-update-"+hex.EncodeToString(buf[:])+".tmp")
		f, err := pf.OpenNoFollow(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return nil, os.ErrExist
}

func prepareExecutable(path string) error {
	return os.Chmod(path, 0o755)
}

func isInUseErr(err error) bool {
	return errors.Is(err, unix.ETXTBSY) || errors.Is(err, unix.EBUSY)
}

func isReparsePath(_ string) bool {
	return false
}

func cleanEnv() []string {
	return []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "TMPDIR=/tmp"}
}

// swapExecutables on Unix keeps a backup link at <exe>.prev and replaces <exe> with a single
// atomic os.Rename(stagedPath, exePath) so there is zero window where <exe> does not exist.
func swapExecutableToPrev(exePath, stagedPath, prevPath string) error {
	_ = os.Remove(prevPath)
	if err := os.Link(exePath, prevPath); err != nil {
		// Fallback to copying if hardlinks are unsupported on the filesystem.
		data, rerr := os.ReadFile(exePath)
		if rerr != nil {
			return rerr
		}
		if werr := os.WriteFile(prevPath, data, 0o755); werr != nil {
			return werr
		}
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		_ = os.Remove(prevPath)
		return err
	}
	return nil
}

func swapExecutables(exePath, stagedPath string) (string, error) {
	prevPath := exePath + prevSuffix
	if err := swapExecutableToPrev(exePath, stagedPath, prevPath); err != nil {
		return "", err
	}
	return prevPath, nil
}
