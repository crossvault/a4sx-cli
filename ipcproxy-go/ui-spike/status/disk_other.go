//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd

package status

// LowDiskThresholdMB is the free-space threshold (MB) below which Fault #12 is raised.
const LowDiskThresholdMB int64 = 500

// DiskFreeMB returns (0, false) on platforms without a statfs implementation.
func DiskFreeMB(_ string) (int64, bool) {
	return 0, false
}
