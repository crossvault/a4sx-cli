//go:build !windows

package status

// ReadInstalledAutostartStatus is Windows-specific; non-Windows callers fall back to Wails Autostart.Status.
func ReadInstalledAutostartStatus() (enabled bool, path string, supported bool, err error) {
	return false, "", false, nil
}

// ReadSignInEntry: only the Windows entry tells the app that the sign-in started it.
func ReadSignInEntry(string) (SignInEntry, error) { return SignInFine, nil }
