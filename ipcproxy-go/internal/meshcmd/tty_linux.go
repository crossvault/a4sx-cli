//go:build linux

package meshcmd

import (
	"os"

	"golang.org/x/sys/unix"
)

func isTTY(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func disableStdinEcho() (func(), error) {
	if stdinReader != os.Stdin {
		return func() {}, nil
	}
	return disableEchoWithSignalGuard(func() (func(), error) {
		fd := int(os.Stdin.Fd())
		old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return nil, err
		}
		next := *old
		next.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &next); err != nil {
			return nil, err
		}
		return func() {
			_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
		}, nil
	})
}

func flushStdinTTY() {
	if stdinReader != os.Stdin {
		return
	}
	_ = unix.IoctlSetInt(int(os.Stdin.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
