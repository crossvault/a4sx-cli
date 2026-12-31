//go:build linux || darwin

package logincmd

import "golang.org/x/sys/unix"

// isatty is os.isatty on POSIX: tcgetattr succeeds.
func isatty(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	return err == nil
}

// loginTTY is amdx's _login_tty: stdin and stderr are both terminals.
func loginTTY() bool { return isatty(0) && isatty(2) }
