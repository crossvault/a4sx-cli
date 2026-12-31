//go:build !windows && !darwin

package status

// FocusSessionSupported reports whether bringing a session window to the front
// is supported on this operating system.
func FocusSessionSupported() bool {
	return false
}

func focusSessionWindow(int, string, string, string) error {
	return errFocusUnsupported
}
