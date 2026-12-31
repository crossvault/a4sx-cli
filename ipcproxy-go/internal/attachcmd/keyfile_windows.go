//go:build windows

package attachcmd

import (
	"fmt"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// openKeyNoFollow opens the key read-only, refusing a link or reparse point. Go opens it non-inheritable; only the
// proxy gets it, through its handle list.
func openKeyNoFollow(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_RDONLY, 0)
}

// keyLinkRefusal is _mesh_open_key_fd's Windows link refusal (_ipc_win_is_link: a link or other reparse point).
func keyLinkRefusal(path string) string {
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0 || pf.IsReparsePoint(path)) {
		return fmt.Sprintf(cli.KeyIsLinkWinText, cli.Tilde(path))
	}
	return ""
}

// keyPrivateRefusal is _mesh_open_key_fd's Windows line.
func keyPrivateRefusal(path string) string {
	return fmt.Sprintf(cli.KeyNotPrivateWinText, cli.Tilde(path))
}

// keyPrivate: a file only you (and SYSTEM) can read (pf_owned_private on the open handle).
func keyPrivate(f *os.File, _ string, fi os.FileInfo) bool {
	return pf.OwnedPrivateFile(f, fi, 0, 0o077)
}

// createExclusive makes a new file with the private DACL at create time (CREATE_NEW).
func createExclusive(path string) (*os.File, error) {
	f, err := pf.CreatePrivate(path)
	if err != nil {
		if pe, ok := err.(*os.PathError); ok && pe.Err == os.ErrExist {
			return nil, os.ErrExist
		}
	}
	return f, err
}
