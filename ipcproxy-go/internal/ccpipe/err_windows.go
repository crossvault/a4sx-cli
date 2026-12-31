//go:build windows

package ccpipe

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isPipeBusyOS(err error) bool {
	return errors.Is(err, windows.ERROR_PIPE_BUSY)
}
