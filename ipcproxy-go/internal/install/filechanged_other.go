//go:build !darwin && !linux

package install

import (
	"os"
	"time"
)

// fileChanged: only macOS and the tests on Linux need the change time.
func fileChanged(fi os.FileInfo) time.Time { return fi.ModTime() }
