//go:build windows

package status

import "os"

func validateBundleExecutableOS(st os.FileInfo, parentDir string) error {
	if st == nil {
		return ErrBundleInvalidExecutable
	}
	return nil
}
