//go:build darwin

package cli

import (
	"errors"

	"golang.org/x/sys/unix"
)

// SignalVerified is amdx's _pf_signal_verified with SIGTERM on macOS (no pidfds): the start checked, then kill.
func SignalVerified(pid int, start string) string {
	if pid <= 0 || start == "" {
		return PFTextSignalChanged
	}
	if f := Proc(pid); f == nil || f.Start != start {
		return PFTextSignalChanged
	}
	err := unix.Kill(pid, unix.SIGTERM)
	if errors.Is(err, unix.ESRCH) {
		return PFTextSignalChanged
	}
	if err != nil {
		return Clean(err.Error(), 120)
	}
	return ""
}
