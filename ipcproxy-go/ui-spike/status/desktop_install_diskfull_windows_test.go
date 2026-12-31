//go:build windows

package status

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestClassifyAndMapDesktopInstallDiskFullWindows(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"ERROR_DISK_FULL", windows.ERROR_DISK_FULL},
		{"ERROR_HANDLE_DISK_FULL", windows.ERROR_HANDLE_DISK_FULL},
		{"wrapped_ERROR_DISK_FULL", &os.PathError{Op: "write", Path: "x", Err: syscall.Errno(112)}},
		{"wrapped_ERROR_HANDLE_DISK_FULL", &os.PathError{Op: "write", Path: "x", Err: syscall.Errno(39)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyInstallFailureSummary(tc.err); got != MsgInstallFailedDiskFull {
				t.Fatalf("classifyInstallFailureSummary(%v) = %q, want %q", tc.err, got, MsgInstallFailedDiskFull)
			}
			res := mapDesktopInstallError(tc.err)
			if res.OK || res.Summary != MsgInstallFailedDiskFull {
				t.Fatalf("mapDesktopInstallError(%v) = %+v, want Summary=%q", tc.err, res, MsgInstallFailedDiskFull)
			}
		})
	}
}
