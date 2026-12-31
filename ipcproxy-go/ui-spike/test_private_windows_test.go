//go:build windows

package main

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func createPrivateTestFile(path string) (*os.File, error) {
	return pf.CreatePrivate(path)
}
