//go:build !windows

package proxy

func winErrAccessDenied(err error) bool {
	return false
}

func winPidAlive(pid int) bool {
	return false
}
