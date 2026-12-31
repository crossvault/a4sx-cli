//go:build windows

package updatejournal

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// isReparsePath reports whether path exists and has FILE_ATTRIBUTE_REPARSE_POINT set
// (covering symlinks, directory junctions, and mount points that os.Lstat may not flag).
func isReparsePath(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// isNoFollowSymlinkErr reports whether an OpenNoFollow error indicates a reparse point/symlink.
func isNoFollowSymlinkErr(err error) bool {
	return errors.Is(err, windows.ERROR_CANT_ACCESS_FILE) ||
		errors.Is(err, windows.ERROR_REPARSE_TAG_MISMATCH)
}

// checkDirNotGroupWorldWritable is a no-op on Windows because directory privacy
// is enforced via owner/DACL checks in pf.SecureDir.
func checkDirNotGroupWorldWritable(_ os.FileInfo) error {
	return nil
}
