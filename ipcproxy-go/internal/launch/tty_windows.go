//go:build windows

package launch

import (
	"os"

	"golang.org/x/sys/windows"
)

func fileIsTTY(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}
