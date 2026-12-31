//go:build !windows

package status

import (
	"io"
	"os"
)

// readNoFollowTail opens a regular non-symlink file read-only (never touching any .lock file),
// reads the entire file (or the last maxBytes bytes when larger than maxBytes), and closes the
// handle immediately upon return.
func readNoFollowTail(path string, maxBytes int64) ([]byte, bool, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if !lfi.Mode().IsRegular() || lfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(path) {
		return nil, false, errCodexIndexRefused
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, false, errCodexIndexRefused
	}
	trimmedHead := false
	if ffi.Size() > maxBytes {
		if _, err := f.Seek(-maxBytes, io.SeekEnd); err != nil {
			return nil, false, err
		}
		trimmedHead = true
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false, err
	}
	return raw, trimmedHead, nil
}
