//go:build !windows

package orchestrator

import "os"

// isReparsePath is Windows-only; POSIX symlink checks use os.Lstat and O_NOFOLLOW.
func isReparsePath(_ string) bool {
	return false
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
