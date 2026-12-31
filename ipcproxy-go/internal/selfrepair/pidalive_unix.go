//go:build unix

package selfrepair

import (
	"errors"

	"golang.org/x/sys/unix"
)

func defaultPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := unix.Kill(pid, 0)
	if err == nil || errors.Is(err, unix.EPERM) {
		return true
	}
	return false
}
