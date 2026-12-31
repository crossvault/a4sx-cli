package mesh

import "golang.org/x/sys/windows"

// bootClock counts seconds since the start, sleep and hibernation included (GetTickCount64).
func bootClock() float64 { return windows.DurationSinceBoot().Seconds() }
