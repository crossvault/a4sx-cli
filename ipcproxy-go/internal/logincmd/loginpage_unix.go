//go:build !windows

package logincmd

import (
	"os"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// loginPageParent is HOME itself: a folder there isn't hidden, so a snap-confined browser (Ubuntu's Firefox) can
// read it, as it can't read ~/.cache or /tmp.
func loginPageParent() string { return cli.Home() }

// mkdirPrivate makes dir 0700 (no umask can widen it), never over an existing name.
func mkdirPrivate(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// ownedByMe: the folder's owner is this uid.
func ownedByMe(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// isReparse is Windows-only (a reparse point: a junction, a symlink, an app-execution alias).
func isReparse(os.FileInfo) bool { return false }
