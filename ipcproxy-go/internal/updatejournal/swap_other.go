//go:build !darwin

package updatejournal

import (
	"errors"
	"os"
)

// swapBundleDirs moves targetBundlePath aside to failedBundlePath (if present)
// and renames prevBundlePath into targetBundlePath.
func swapBundleDirs(targetBundlePath, prevBundlePath, failedBundlePath string) error {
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
