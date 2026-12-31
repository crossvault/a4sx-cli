//go:build !windows

package harness

import "syscall"

func stdioHelperSetsidAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}
