//go:build windows

package proxy

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// createPrivateNew makes a new file with the private DACL at create time (CREATE_NEW).
func createPrivateNew(path string) (*os.File, error) { return pf.CreatePrivate(path) }
