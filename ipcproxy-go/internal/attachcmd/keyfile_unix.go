//go:build !windows

package attachcmd

import (
	"fmt"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"os"
	"syscall"
)

func openKeyNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

// keyLinkRefusal: none here (O_NOFOLLOW refuses a link at the open, as Python's does).
func keyLinkRefusal(string) string { return "" }

// keyPrivateRefusal is _mesh_open_key_fd's POSIX line.
func keyPrivateRefusal(path string) string {
	return fmt.Sprintf(cli.KeyNotPrivateText, cli.Tilde(path))
}

// keyPrivate: a file of ours with mode 600 (no group/other bits).
func keyPrivate(_ *os.File, _ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode().Perm()&0o077 == 0
}

// createExclusive makes a new file 0600 (O_EXCL, never through a link).
func createExclusive(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
}
