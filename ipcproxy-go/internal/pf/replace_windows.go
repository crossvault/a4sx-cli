//go:build windows

package pf

import (
	"errors"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Replace is pf_replace on Windows: src renamed over dst. First a POSIX-semantics rename (SetFileInformationByHandle
// with FileRenameInfoEx, FILE_RENAME_FLAG_POSIX_SEMANTICS | REPLACE_IF_EXISTS), which replaces dst even while
// another handle has it open with delete sharing (as OpenNoFollow and the readers here open it); then, where the
// file system has no POSIX semantics or src/dst is momentarily held open without delete sharing (e.g. Python open()
// or antivirus scanning a fresh .tmp file), retried for up to 2 s on ERROR_ACCESS_DENIED and ERROR_SHARING_VIOLATION
// (matching Python's PermissionError retry loop: 40 tries, 50 ms apart).
func Replace(src, dst string) error {
	var err error
	for i := 0; i < 40; i++ {
		if err = posixRename(src, dst); err == nil {
			return nil
		}
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// isTransientReplaceStateErr reports Windows sharing, lock, or access-denied errors worth retrying briefly
// while another program holds a private single-owner state file open.
func isTransientReplaceStateErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// ReplacePrivateState is Replace for private single-owner state files: on Windows it additionally retries
// ERROR_SHARING_VIOLATION (32) and ERROR_LOCK_VIOLATION (33) alongside ERROR_ACCESS_DENIED (5) for up to 2 s.
// Shared user configs must continue to use Replace so they fail fast instead of stalling on another app's lock.
func ReplacePrivateState(src, dst string) error {
	var err error
	for i := 0; i < 40; i++ {
		if err = posixRename(src, dst); err == nil {
			return nil
		}
		if err = os.Rename(src, dst); err == nil || !isTransientReplaceStateErr(err) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// fileRenameInfo is FILE_RENAME_INFO with the Flags member of the union (FileRenameInfoEx).
type fileRenameInfo struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func posixRename(src, dst string) error {
	sp, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(sp, windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	abs, err := windows.FullPath(dst)
	if err != nil {
		return err
	}
	name, err := windows.UTF16FromString(abs)
	if err != nil {
		return err
	}
	n := len(name) - 1 // without the NUL
	var info fileRenameInfo
	size := int(unsafe.Offsetof(info.FileName)) + (n+1)*2
	buf := make([]byte, size)
	ri := (*fileRenameInfo)(unsafe.Pointer(&buf[0]))
	ri.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	ri.FileNameLength = uint32(n * 2)
	copy(unsafe.Slice(&ri.FileName[0], n+1), name)
	return windows.SetFileInformationByHandle(h, windows.FileRenameInfoEx, &buf[0], uint32(size))
}
