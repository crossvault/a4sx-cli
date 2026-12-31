//go:build !windows

package proxy

// winRuntimeBase: POSIX's base (/run/user/<uid> or XDG_RUNTIME_DIR) must already exist and be ours.
func winRuntimeBase(string) {}
