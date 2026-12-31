package mesh

import "golang.org/x/sys/unix"

// bootClock counts seconds since the start, a suspend included (CLOCK_MONOTONIC stops in one).
func bootClock() float64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return monoClock()
	}
	return float64(ts.Nano()) / 1e9
}
