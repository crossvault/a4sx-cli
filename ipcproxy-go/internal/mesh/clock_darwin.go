package mesh

import "golang.org/x/sys/unix"

// bootClock counts seconds since the start, a sleep included (mach_continuous_time; Go's own monotonic clock stops in
// one).
func bootClock() float64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts) != nil {
		return monoClock()
	}
	return float64(ts.Nano()) / 1e9
}
