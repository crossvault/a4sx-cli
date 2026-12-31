//go:build darwin || freebsd || netbsd || openbsd

package launch

import (
	"os"

	"golang.org/x/sys/unix"
)

func fileIsTTY(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}
