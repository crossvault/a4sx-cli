//go:build !windows

package mcpplugin

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// CheckNotSymlinkOrJunction refuses symlinks on path without following them.
// Missing paths are accepted as not being symlinks.
func CheckNotSymlinkOrJunction(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return wrapPathErr(ErrSymlinkRefused, path)
	}
	return nil
}

// openReadOnlyNoFollowNonBlock opens path read-only without following symlinks and
// with O_NONBLOCK so a FIFO/named pipe at path cannot block the caller.
func openReadOnlyNoFollowNonBlock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, wrapPathErr(ErrSymlinkRefused, path)
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openLockFileNoFollow opens or creates the exclusive lock file without following symlinks,
// using O_NONBLOCK so a FIFO at path cannot hang, and verifies the opened file is regular.
func openLockFileNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, wrapPathErr(ErrSymlinkRefused, path)
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, wrapPathErr(ErrPathRefused, path)
	}
	_ = f.Chmod(0o600)
	return f, nil
}
