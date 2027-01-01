//go:build !windows

package mesh

import "syscall"

var fullDisk error = syscall.ENOSPC
