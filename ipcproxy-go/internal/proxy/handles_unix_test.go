//go:build !windows

package proxy

import "os"

// openHandles is this process's number of open fds (/proc/self/fd, or /dev/fd on macOS).
func openHandles() int {
	for _, d := range []string{"/proc/self/fd", "/dev/fd"} {
		if ents, err := os.ReadDir(d); err == nil {
			return len(ents)
		}
	}
	return -1
}
