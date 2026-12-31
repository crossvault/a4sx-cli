//go:build linux

package cli

import (
	"errors"

	"golang.org/x/sys/unix"
)

// SignalVerified is amdx's _pf_signal_verified with SIGTERM: signal exactly pid, only while it is still the process
// that started at start, through a pidfd (the start checked again while it pins the process); "" or why not.
func SignalVerified(pid int, start string) string {
	if pid <= 0 || start == "" {
		return PFTextSignalChanged
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return PFTextSignalChanged
	}
	if err != nil {
		fd = -1
	}
	if fd >= 0 {
		defer unix.Close(fd)
	}
	if f := Proc(pid); f == nil || f.Start != start {
		return PFTextSignalChanged
	}
	if fd >= 0 {
		err = unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0)
	} else {
		err = unix.Kill(pid, unix.SIGTERM)
	}
	if errors.Is(err, unix.ESRCH) {
		return PFTextSignalChanged
	}
	if err != nil {
		return Clean(err.Error(), 120)
	}
	return ""
}
