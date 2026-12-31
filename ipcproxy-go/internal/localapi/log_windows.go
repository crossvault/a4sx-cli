//go:build windows

package localapi

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func openLogFile(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}

func chmodPrivate(_ *os.File) {}
func tightenRotated(_ string) {}
