//go:build !windows

package pf

// NoCurrentDirPrograms is for Windows: elsewhere no shell looks for a program in the current folder by itself.
func NoCurrentDirPrograms(env []string) []string { return env }
