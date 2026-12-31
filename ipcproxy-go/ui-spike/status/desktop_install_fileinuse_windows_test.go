//go:build windows

package status

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestClassifyAndMapDesktopInstallFileInUseWindows(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"ERROR_SHARING_VIOLATION", windows.ERROR_SHARING_VIOLATION},
		{"ERROR_LOCK_VIOLATION", windows.ERROR_LOCK_VIOLATION},
		{"wrapped_ERROR_SHARING_VIOLATION", &os.PathError{Op: "rename", Path: "a4sx.exe", Err: syscall.Errno(32)}},
		{"wrapped_ERROR_LOCK_VIOLATION", &os.PathError{Op: "write", Path: "a4sx.exe", Err: syscall.Errno(33)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyInstallFailureSummary(tc.err); got != MsgInstallFailedFileInUse {
				t.Fatalf("classifyInstallFailureSummary(%v) = %q, want %q", tc.err, got, MsgInstallFailedFileInUse)
			}
			res := mapDesktopInstallError(tc.err)
			if res.OK || res.Summary != MsgInstallFailedFileInUse {
				t.Fatalf("mapDesktopInstallError(%v) = %+v, want Summary=%q", tc.err, res, MsgInstallFailedFileInUse)
			}
		})
	}
}
