//go:build windows

package cli

import (
	"strconv"

	"golang.org/x/sys/windows"
)

// SignalVerified is amdx's _pf_win_terminate_verified: ONE handle, its creation time read through it and compared,
// then TerminateProcess (exit code 15, what os.kill(pid, SIGTERM) gave) on that same handle; "" or why not.
func SignalVerified(pid int, start string) string {
	if pid <= 0 || start == "" {
		return PFTextSignalChanged
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return PFTextSignalChanged
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != 259 {
		return PFTextSignalChanged
	}
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return PFTextStartUnreadable
	}
	if strconv.FormatUint(uint64(c.HighDateTime)<<32|uint64(c.LowDateTime), 10) != start {
		return PFTextSignalChanged
	}
	if err := windows.TerminateProcess(h, 15); err != nil {
		return Clean(err.Error(), 120)
	}
	return ""
}
