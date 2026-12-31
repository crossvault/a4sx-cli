//go:build windows

package sessionbackup

import "os"

// checkKeyFileMode is a no-op on Windows because POSIX permission bits do not encode ACLs.
// Private directory and file access is enforced by pf.MakedirsPrivate and pf.OpenRegularRead.
func checkKeyFileMode(_ os.FileInfo) error {
	return nil
}
