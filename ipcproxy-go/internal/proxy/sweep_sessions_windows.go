//go:build windows

package proxy

import (
	"errors"
	"math"

	"golang.org/x/sys/windows"
)

const winStillActive = 259

func winErrAccessDenied(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// winPidAlive reports whether pid is alive on Windows, treating ERROR_ACCESS_DENIED on OpenProcess as alive
// (matching cli/ipc_proxy.py pf_win_pid_alive).
func winPidAlive(pid int) bool {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == winStillActive
}
