//go:build !windows

package status

import (
	"os"
	"syscall"
)

func validateBundleExecutableOS(st os.FileInfo, parentDir string) error {
	if st == nil {
		return ErrBundleInvalidExecutable
	}
	if st.Mode().Perm()&0o022 != 0 {
		return ErrBundleUnsafePermissions
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrBundleUnsafeOwner
	}
	euid := uint32(os.Geteuid())
	if sys.Uid != 0 && sys.Uid != euid {
		return ErrBundleUnsafeOwner
	}
	if parentDir != "" {
		pfi, err := os.Stat(parentDir)
		if err != nil || !pfi.IsDir() {
			return ErrBundleInvalidExecutable
		}
		if pfi.Mode().Perm()&0o022 != 0 {
			return ErrBundleUnsafePermissions
		}
		psys, ok := pfi.Sys().(*syscall.Stat_t)
		if !ok || (psys.Uid != 0 && psys.Uid != euid) {
			return ErrBundleUnsafeOwner
		}
	}
	return nil
}
