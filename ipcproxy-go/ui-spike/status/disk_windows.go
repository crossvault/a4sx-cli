//go:build windows

package status

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modKernel32Disk    = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeExW = modKernel32Disk.NewProc("GetDiskFreeSpaceExW")
)

// LowDiskThresholdMB is the free-space threshold (MB) below which Fault #12 is raised.
const LowDiskThresholdMB int64 = 500

// DiskFreeMB returns available free space in MiB for the volume containing dir.
// It uses kernel32!GetDiskFreeSpaceExW directly without spawning cmd.exe.
// Returns (0, false) if dir is empty or the volume cannot be queried.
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
	// Try dir first; if it doesn't exist yet, fall back to its parent directory.
	for i := 0; i < 4; i++ {
		ptr, err := syscall.UTF16PtrFromString(p)
		if err != nil {
			return 0, false
		}
		var freeBytesAvailable uint64
		r1, _, _ := procGetDiskFreeExW.Call(
			uintptr(unsafe.Pointer(ptr)),
			uintptr(unsafe.Pointer(&freeBytesAvailable)),
			0,
			0,
		)
		if r1 != 0 {
			return int64(freeBytesAvailable / (1024 * 1024)), true
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	return 0, false
}
