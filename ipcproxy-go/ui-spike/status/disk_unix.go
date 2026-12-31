//go:build !windows && (linux || darwin || freebsd || openbsd || netbsd)

package status

import (
	"path/filepath"
	"strings"
	"syscall"
)

// LowDiskThresholdMB is the free-space threshold (MB) below which Fault #12 is raised.
const LowDiskThresholdMB int64 = 500

// DiskFreeMB returns available free space in MiB for the filesystem containing dir.
// Returns (0, false) if dir is empty or the filesystem cannot be queried.
func DiskFreeMB(dir string) (int64, bool) {
	p := strings.TrimSpace(dir)
	if p == "" {
		return 0, false
	}
	if !filepath.IsAbs(p) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return 0, false
		}
		p = abs
	}
	for i := 0; i < 4; i++ {
		var st syscall.Statfs_t
		if err := syscall.Statfs(p, &st); err == nil {
			freeBytes := uint64(st.Bavail) * uint64(st.Bsize)
			return int64(freeBytes / (1024 * 1024)), true
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	return 0, false
}
