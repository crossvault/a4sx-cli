//go:build windows

package main

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func openUIPrefsFile(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_RDONLY, 0)
}
