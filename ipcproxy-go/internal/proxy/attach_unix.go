//go:build unix

package proxy

import "syscall"

// attachONonblock keeps an open of a planted FIFO from waiting for a writer (pf_open_regular's O_NONBLOCK).
const attachONonblock = syscall.O_NONBLOCK

// attachWin: attach_resolve's Windows rule (a start of "" or "0" is none) is off here.
const attachWin = false
