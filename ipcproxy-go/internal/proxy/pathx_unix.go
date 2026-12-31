//go:build unix

package proxy

// The Windows path rules (pathx_windows.go) have no POSIX counterpart: Realpath, within and expandUser keep their
// POSIX code as it is, and these say so.
func realpathOS(string) (string, bool)     { return "", false }
func withinOS(string, string) (bool, bool) { return false, false }
func expandUserOS(string) (string, bool)   { return "", false }
