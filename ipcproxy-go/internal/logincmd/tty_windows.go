package logincmd

import (
	"os"

	"golang.org/x/sys/windows"
)

// isatty is Python's isatty on Windows (the C runtime's _isatty): the handle is a character device.
func isatty(f *os.File) bool {
	t, err := windows.GetFileType(windows.Handle(f.Fd()))
	return err == nil && t == windows.FILE_TYPE_CHAR
}

// loginTTY is amdx's _login_tty: stdin and stderr are both terminals.
func loginTTY() bool { return isatty(os.Stdin) && isatty(os.Stderr) }
