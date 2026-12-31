//go:build !windows && !darwin && !linux

package main

import "testing"

func verifyRealOSChildPIDReuseForTest(t *testing.T, _ int) {
	t.Skip("unsupported OS for real kernel PID start-time verification")
}
