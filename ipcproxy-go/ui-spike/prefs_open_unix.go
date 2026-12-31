//go:build !windows

package main

import (
	"os"
	"syscall"
)

func openUIPrefsFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
