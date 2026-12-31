//go:build darwin || freebsd || netbsd || openbsd

package meshcmd

import (
	"os"

	"golang.org/x/sys/unix"
)

func isTTY(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}

func disableStdinEcho() (func(), error) {
	if stdinReader != os.Stdin {
		return func() {}, nil
	}
	return disableEchoWithSignalGuard(func() (func(), error) {
		fd := int(os.Stdin.Fd())
		old, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
		if err != nil {
			return nil, err
		}
		next := *old
		next.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &next); err != nil {
			return nil, err
		}
		return func() {
			_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, old)
		}, nil
	})
}

func flushStdinTTY() {
	if stdinReader != os.Stdin {
		return
	}
	// FREAD (1) flushes unread terminal input on Darwin/FreeBSD/NetBSD/OpenBSD.
	_ = unix.IoctlSetPointerInt(int(os.Stdin.Fd()), unix.TIOCFLUSH, 1)
}
