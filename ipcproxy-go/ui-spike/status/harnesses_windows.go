//go:build windows

package status

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	maxPEVersionInfoBytes = 4 << 20
	vsFixedFileInfoSig    = 0xFEEF04BD
)

// hasReparseParent reports whether any parent directory of path is a symlink or NTFS reparse point (e.g. junction).
func hasReparseParent(path string) bool {
	dir := filepath.Dir(filepath.Clean(path))
	for {
		fi, err := os.Lstat(dir)
		if err != nil {
			return true
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return true
		}
		p16, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return true
		}
		attrs, err := windows.GetFileAttributes(p16)
		if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// readPEFileVersion reads the numeric FileVersion from a regular, non-symlink Windows PE file's
// VS_FIXEDFILEINFO resource without executing it. Returns "" on missing, non-regular, reparse-backed, or invalid files.
func readPEFileVersion(path string) string {
	if path == "" || hasReparseParent(path) {
		return ""
	}
	st, err := os.Lstat(path)
	if err != nil || st == nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return ""
	}
	if p16, err := windows.UTF16PtrFromString(path); err != nil {
		return ""
	} else if attrs, err := windows.GetFileAttributes(p16); err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ""
	}
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 || size > maxPEVersionInfoBytes {
		return ""
	}
	buf := make([]byte, size)
	defer runtime.KeepAlive(buf)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return ""
	}
	var ffi *windows.VS_FIXEDFILEINFO
	var ffiLen uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&ffi), &ffiLen); err != nil {
		return ""
	}
	if ffi == nil || ffiLen < uint32(unsafe.Sizeof(*ffi)) || ffi.Signature != vsFixedFileInfoSig {
		return ""
	}
	major := ffi.FileVersionMS >> 16
	minor := ffi.FileVersionMS & 0xffff
	patch := ffi.FileVersionLS >> 16
	build := ffi.FileVersionLS & 0xffff
	if major == 0 && minor == 0 && patch == 0 && build == 0 {
		return ""
	}
	if build != 0 {
		return fmt.Sprintf("%d.%d.%d.%d", major, minor, patch, build)
	}
	return fmt.Sprintf("%d.%d.%d", major, minor, patch)
}
