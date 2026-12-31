//go:build windows

package pf

import (
	"errors"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// PyErrName maps Windows errors to the same Python exception class names as cli/ipc_proxy.py.
func PyErrName(err error) string {
	if err == nil {
		return "OSError"
	}
	var ne net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "TimeoutError"
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		switch en {
		case windows.WSAECONNREFUSED:
			return "ConnectionRefusedError"
		case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
			return "FileNotFoundError"
		case windows.ERROR_FILE_EXISTS, windows.ERROR_ALREADY_EXISTS:
			return "FileExistsError"
		case windows.ERROR_BROKEN_PIPE, windows.ERROR_NO_DATA, windows.WSAESHUTDOWN:
			return "BrokenPipeError"
		case windows.WSAECONNRESET:
			return "ConnectionResetError"
		case windows.WSAECONNABORTED:
			return "ConnectionAbortedError"
		case windows.ERROR_ACCESS_DENIED, windows.ERROR_SHARING_VIOLATION:
			return "PermissionError"
		case windows.WSAEWOULDBLOCK, windows.WSAEINPROGRESS, windows.WSAEALREADY:
			return "BlockingIOError"
		case windows.WSAEINTR:
			return "InterruptedError"
		case windows.WSAETIMEDOUT, windows.WAIT_TIMEOUT:
			return "TimeoutError"
		case windows.ERROR_DIRECTORY:
			return "NotADirectoryError"
		case windows.ERROR_INVALID_PARAMETER, windows.ERROR_NOT_FOUND:
			return "ProcessLookupError"
		}
		return "OSError"
	}
	if errors.Is(err, os.ErrNotExist) {
		return "FileNotFoundError"
	}
	if errors.Is(err, os.ErrPermission) {
		return "PermissionError"
	}
	if errors.Is(err, os.ErrExist) {
		return "FileExistsError"
	}
	return "OSError"
}

// StrError returns the human-readable OS error string.
func StrError(err error) string {
	var en syscall.Errno
	if errors.As(err, &en) {
		return upperFirst(en.Error())
	}
	return err.Error()
}

// IsConnRefused reports whether err is a connection-refused error.
func IsConnRefused(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED)
}

// IsAddrInUse reports whether err is an address-already-in-use error (WSAEADDRINUSE).
func IsAddrInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE)
}
