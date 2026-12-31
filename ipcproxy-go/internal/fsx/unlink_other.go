//go:build !windows

package fsx

func isRetryableUnlinkErr(err error) bool {
	return false
}
