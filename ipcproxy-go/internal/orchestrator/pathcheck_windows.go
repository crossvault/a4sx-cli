//go:build windows

package orchestrator

import (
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

// swapRollbackFiles moves targetExe aside to failedPath (if present) and renames prevExe
// into targetExe. On failure after moving targetExe aside, it attempts to restore targetExe.
func swapRollbackFiles(targetExe, prevExe, failedPath string) error {
	if _, err := os.Lstat(failedPath); err == nil {
		if err := os.Remove(failedPath); err != nil {
			return err
		}
	}
	movedTarget := false
	if _, err := os.Lstat(targetExe); err == nil {
		if err := os.Rename(targetExe, failedPath); err != nil {
			return err
		}
		movedTarget = true
	}
	if err := os.Rename(prevExe, targetExe); err != nil {
		if movedTarget {
			_ = os.Rename(failedPath, targetExe)
		}
		return err
	}
	return nil
}
