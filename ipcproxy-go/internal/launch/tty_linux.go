//go:build linux

package launch

import (
	"os"

	"golang.org/x/sys/unix"
)

func fileIsTTY(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}
