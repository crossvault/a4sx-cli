//go:build !windows

package updatejournal

import (
	"errors"
	"os"
	"syscall"
)

// isReparsePath is Windows-only; POSIX symlink checks use os.Lstat and O_NOFOLLOW.
func isReparsePath(_ string) bool {
	return false
}

// isNoFollowSymlinkErr reports whether an OpenNoFollow error indicates a symlink.
func isNoFollowSymlinkErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}

// checkDirNotGroupWorldWritable refuses existing directories that allow group or
// world write access before pf.SecureDir tightens owner-only mode bits.
func checkDirNotGroupWorldWritable(fi os.FileInfo) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return ErrUnsafeDir
	}
	return nil
}
