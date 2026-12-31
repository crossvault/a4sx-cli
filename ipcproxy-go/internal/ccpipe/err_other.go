//go:build !windows

package ccpipe

func isPipeBusyOS(err error) bool {
	return false
}
