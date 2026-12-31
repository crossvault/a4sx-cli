//go:build windows

package mcpplugin

import (
	"errors"
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// CheckNotSymlinkOrJunction refuses symlinks, NTFS junctions, and reparse points on path.
// Missing paths are accepted as not being reparse points.
func CheckNotSymlinkOrJunction(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return wrapPathErr(ErrSymlinkRefused, path)
	}
	return nil
}

func openReadOnlyNoFollowNonBlock(path string) (*os.File, error) {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if rerr := CheckNotSymlinkOrJunction(path); rerr != nil {
				return nil, rerr
			}
		}
		return nil, err
	}
	return f, nil
}

// openLockFileNoFollow opens or creates the exclusive lock file without following reparse
// points, with a private owner-only DACL at creation, and verifies the opened file is regular.
func openLockFileNoFollow(path string) (*os.File, error) {
	f, err := pf.OpenNoFollow(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if rerr := CheckNotSymlinkOrJunction(path); rerr != nil {
				return nil, rerr
			}
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, wrapPathErr(ErrPathRefused, path)
	}
	return f, nil
}
