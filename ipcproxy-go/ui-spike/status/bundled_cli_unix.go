//go:build !windows

package status

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// verifyBundledSiblingFile opens path without following symlinks (O_NOFOLLOW), validates
// regular-file type, ownership, permissions, and executable bit on the open file handle,
// and streams SHA-256 directly from that same handle (zero TOCTOU between stat and hash).
func verifyBundledSiblingFile(path, goos, expectedHex string) (bundledFileStamp, error) {
	if hasControlRune(path) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || !filepath.IsAbs(clean) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if goos == "windows" && !strings.EqualFold(filepath.Ext(clean), ".exe") {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	lfi, err := os.Lstat(clean)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(clean) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if lfi.Mode().Perm()&0o022 != 0 || !isOwnedByCurrentOrRoot(lfi) {
		return bundledFileStamp{}, errBundledFileUntrusted
	}
	if !isTrustedExecutableDir(filepath.Dir(clean)) {
		return bundledFileStamp{}, errBundledFileUntrusted
	}

	f, err := os.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if fi.Mode().Perm()&0o022 != 0 || !isOwnedByCurrentOrRoot(fi) {
		return bundledFileStamp{}, errBundledFileUntrusted
	}
	if goos != "windows" && fi.Mode().Perm()&0o111 == 0 {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if !hashAndCompareReader(f, expectedHex) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	return bundledFileStamp{
		path:    clean,
		size:    fi.Size(),
		modTime: fi.ModTime(),
		sha256:  strings.TrimSpace(expectedHex),
	}, nil
}
