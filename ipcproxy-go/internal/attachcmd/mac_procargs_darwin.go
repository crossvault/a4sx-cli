//go:build darwin

package attachcmd

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func readMacProcArgsRaw(pid int) ([]byte, error) {
	if pid <= 0 {
		return nil, syscall.ESRCH
	}
	return unix.SysctlRaw("kern.procargs2", pid)
}
