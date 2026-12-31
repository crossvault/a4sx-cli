//go:build windows

package logincmd

import (
	"os"
	"syscall"
)

// loginSignals end the device flow: Ctrl-C, and the console window closing, which Go delivers as SIGTERM on Windows
// (#3370 N7), so the login page is removed then too; it ends with 128 + SIGTERM, as on POSIX.
func loginSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }
