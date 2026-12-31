//go:build darwin

package updatejournal

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// swapBundleDirs atomically exchanges prevBundlePath into targetBundlePath using
// APFS/HFS+ renamex_np(..., RENAME_SWAP), falling back to rename-aside on
// filesystems returning ENOTSUP/EXDEV/EINVAL or when targetBundlePath is missing.
func swapBundleDirs(targetBundlePath, prevBundlePath, failedBundlePath string) error {
	if _, err := os.Lstat(targetBundlePath); err == nil {
		err := unix.RenamexNp(prevBundlePath, targetBundlePath, unix.RENAME_SWAP)
		if err == nil {
			// Swapped cleanly: restored bundle is now at targetBundlePath and the
			// failed bundle is at prevBundlePath (cleaned up after Phase 2).
			return nil
		}
		if !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EXDEV) && !errors.Is(err, unix.EINVAL) {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return swapBundleDirsRenameAside(targetBundlePath, prevBundlePath, failedBundlePath)
}

func swapBundleDirsRenameAside(targetBundlePath, prevBundlePath, failedBundlePath string) error {
	movedTarget := false
	if _, err := os.Lstat(targetBundlePath); err == nil {
		if err := os.Rename(targetBundlePath, failedBundlePath); err != nil {
			return err
		}
		movedTarget = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(prevBundlePath, targetBundlePath); err != nil {
		if movedTarget {
			_ = os.Rename(failedBundlePath, targetBundlePath)
		}
		return err
	}
	return nil
}
