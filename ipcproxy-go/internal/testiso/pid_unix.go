//go:build !windows

package testiso

import "syscall"

// pidRuns reports whether pid is a running process of this account; the proxies in its registry are.
func pidRuns(pid int) bool { return syscall.Kill(pid, 0) == nil }
