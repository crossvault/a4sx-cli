//go:build unix

package pf

import (
	"errors"
	"net"
	"os"
	"syscall"
)

// PyErrName is the Python exception class name an OSError with this cause has (e.__class__.__name__), so proxy.log
// reasons like "harness_unreachable:ConnectionRefusedError" read the same from both implementations.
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
		case syscall.ECONNREFUSED:
			return "ConnectionRefusedError"
		case syscall.ENOENT:
			return "FileNotFoundError"
		case syscall.EEXIST:
			return "FileExistsError"
		case syscall.EPIPE, syscall.ESHUTDOWN:
			return "BrokenPipeError"
		case syscall.ECONNRESET:
			return "ConnectionResetError"
		case syscall.ECONNABORTED:
			return "ConnectionAbortedError"
		case syscall.EACCES, syscall.EPERM:
			return "PermissionError"
		case syscall.EAGAIN, syscall.EINPROGRESS, syscall.EALREADY:
			return "BlockingIOError"
		case syscall.EINTR:
			return "InterruptedError"
		case syscall.ETIMEDOUT:
			return "TimeoutError"
		case syscall.EISDIR:
			return "IsADirectoryError"
		case syscall.ENOTDIR:
			return "NotADirectoryError"
		case syscall.ECHILD:
			return "ChildProcessError"
		case syscall.ESRCH:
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
	if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
		return "OSError"
	}
	return "OSError"
}

// StrError is e.strerror of an OSError ("No such file or directory"), else the error's text.
func StrError(err error) string {
	var en syscall.Errno
	if errors.As(err, &en) {
		return upperFirst(en.Error())
	}
	return err.Error()
}

// IsConnRefused reports whether err is a connection-refused error.
func IsConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// IsAddrInUse reports whether err is an address-already-in-use error (EADDRINUSE).
func IsAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
