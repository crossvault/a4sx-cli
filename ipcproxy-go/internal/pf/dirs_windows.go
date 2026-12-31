//go:build windows

package pf

import (
	"fmt"
	"os"
)

// SettleOwnDir is Proxy.__init__'s check after pf_makedirs_private on Windows: the dir was made private from the
// start (MkdirAllPrivate), and one that already existed is never tightened afterwards: it must already be a
// private dir of ours (only we and SYSTEM), else the refusal text. "" when it is.
func SettleOwnDir(path string) string {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || !OwnedPrivatePath(path, 0o077) {
		return fmt.Sprintf(WinOwnDirNotPrivateText, path)
	}
	return ""
}
