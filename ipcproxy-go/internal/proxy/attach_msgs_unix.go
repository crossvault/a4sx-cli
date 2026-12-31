//go:build !windows

package proxy

import (
	"os"
	"syscall"
)

// createPrivateNew makes a new file 0600, never through a link (O_EXCL|O_NOFOLLOW).
func createPrivateNew(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
}
