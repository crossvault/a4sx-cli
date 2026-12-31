//go:build windows

package status

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

func isPlatformDiskFullError(err error) bool {
	if errors.Is(err, syscall.ENOSPC) ||
		errors.Is(err, windows.ERROR_DISK_FULL) ||
		errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == windows.ERROR_DISK_FULL || errno == windows.ERROR_HANDLE_DISK_FULL || errno == syscall.ENOSPC
	}
	return false
}

func isPlatformFileInUseError(err error) bool {
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == windows.ERROR_SHARING_VIOLATION || errno == windows.ERROR_LOCK_VIOLATION
	}
	return false
}
