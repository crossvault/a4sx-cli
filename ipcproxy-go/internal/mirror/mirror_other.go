//go:build !windows

package mirror

import "errors"

// mainWindows is the Windows mirror (mirror_windows.go); never called elsewhere.
func mainWindows(string, string, string) {}

// NotePipe is the Windows notice pipe (mirror_windows.go); never called elsewhere.
func NotePipe() (string, func() error, error) { return "", nil, errors.ErrUnsupported }
