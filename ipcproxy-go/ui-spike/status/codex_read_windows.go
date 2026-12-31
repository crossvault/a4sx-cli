//go:build windows

package status

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// readNoFollowTail opens path read-only with FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE
// and FILE_FLAG_OPEN_REPARSE_POINT (never blocking the ChatGPT app from writing, replacing, or
// deleting session_index.jsonl, and never touching any .lock file), refuses symlinks/reparse
// points and directories, reads the entire file (or the last maxBytes bytes when larger than
// maxBytes), and closes the handle immediately upon return.
func readNoFollowTail(path string, maxBytes int64) ([]byte, bool, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, errCodexIndexRefused
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return nil, false, os.ErrNotExist
		}
		return nil, false, err
	}
	f := os.NewFile(uintptr(h), path)
	defer func() { _ = f.Close() }()

	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return nil, false, errCodexIndexRefused
	}
	if bhfi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, false, errCodexIndexRefused
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false, errCodexIndexRefused
	}
	trimmedHead := false
	if fi.Size() > maxBytes {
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
