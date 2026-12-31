//go:build !windows

package status

import (
	"os"
	"path/filepath"
	"syscall"
)

// DefaultInstallDir returns $XDG_DATA_HOME/a4sx or ~/.local/share/a4sx, matching the native Unix installer.
func DefaultInstallDir() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "a4sx"), nil
}

func isReparseOrSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err != nil || fi.Mode()&os.ModeSymlink != 0
}

func isOwnedByCurrentEUID(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false
	}
	return int(st.Uid) == os.Geteuid()
}

func isOwnedByCurrentOrRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false
	}
	return st.Uid == 0 || int(st.Uid) == os.Geteuid()
}

func isPrivateInstallDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	// Refuse non-owner or group-/world-writable install directories on Unix.
	return fi.Mode().Perm()&0o022 == 0 && isOwnedByCurrentEUID(fi)
}

func isPrivateInstallFile(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	// Refuse non-owner or group-/world-writable binaries on Unix.
	return fi.Mode().Perm()&0o022 == 0 && isOwnedByCurrentEUID(fi)
}

func isTrustedExecutableDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(dir) {
		return false
	}
	// Refuse group-/world-writable or foreign-owned directories (e.g. /tmp, 0777, 0775).
	return fi.Mode().Perm()&0o022 == 0 && isOwnedByCurrentOrRoot(fi)
}

// isTrustedMacApplicationsDir checks macOS /Applications, which is standardly 0775 root:admin
// (group-writable by admin, not world-writable). Refuse symlinks, world-writable (0o002), or foreign owners.
func isTrustedMacApplicationsDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(dir) {
		return false
	}
	return fi.Mode().Perm()&0o002 == 0 && isOwnedByCurrentOrRoot(fi)
}

func isTrustedExecutableFile(path, goos string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(path) {
		return false
	}
	// Refuse group-/world-writable or foreign-owned binaries.
	if fi.Mode().Perm()&0o022 != 0 || !isOwnedByCurrentOrRoot(fi) {
		return false
	}
	if goos != "windows" && fi.Mode().Perm()&0o111 == 0 {
		return false
	}
	return true
}
