//go:build !windows

package mesh

import "syscall"

// oNonblock keeps an open of a planted FIFO from waiting for a writer (the fstat after it refuses the FIFO).
const oNonblock = syscall.O_NONBLOCK
