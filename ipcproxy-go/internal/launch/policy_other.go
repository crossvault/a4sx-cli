//go:build !windows

package launch

// Only Windows has a registry.
func registryPolicy(...string) bool { return false }
func registryHasPolicy() bool       { return false }
