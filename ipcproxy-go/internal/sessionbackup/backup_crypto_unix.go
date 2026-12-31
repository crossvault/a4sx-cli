//go:build unix

package sessionbackup

import (
	"fmt"
	"os"
)

// checkKeyFileMode rejects key or crypto state files readable or writable by group or others.
func checkKeyFileMode(fi os.FileInfo) error {
	if fi == nil {
		return fmt.Errorf("%w: missing file info", ErrUnsafeKeyFile)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("%w: mode %04o", ErrUnsafeKeyFile, mode)
	}
	return nil
}
