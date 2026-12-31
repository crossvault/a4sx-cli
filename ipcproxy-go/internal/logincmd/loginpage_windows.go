//go:build windows

package logincmd

import (
	"os"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// loginPageParent is the per-user %TEMP%.
func loginPageParent() string { return os.TempDir() }

// mkdirPrivate makes dir with the private DACL (the user and SYSTEM only) at create time.
func mkdirPrivate(dir string) error { return pf.MkdirPrivate(dir) }

// ownedByMe: the folder's owner is this user's SID.
func ownedByMe(path string, _ os.FileInfo) bool {
	me, err := pf.UserSID()
	if err != nil {
		return false
	}
	owner, _, _, err := pf.ReadACL(path)
	return err == nil && owner == me
}

// isReparse: the entry carries FILE_ATTRIBUTE_REPARSE_POINT (a junction, a symlink, a mount point, an alias), as
// _login_redirect_ours refuses by attribute; such a folder or page is never swept, opened or trusted.
func isReparse(fi os.FileInfo) bool {
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
