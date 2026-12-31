//go:build !windows

package status

// readPEFileVersion reads Windows PE FileVersion resources (Windows only).
func readPEFileVersion(string) string { return "" }
