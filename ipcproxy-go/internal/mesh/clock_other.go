//go:build !linux && !darwin && !windows

package mesh

func bootClock() float64 { return monoClock() }
