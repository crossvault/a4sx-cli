//go:build !windows

package launch

import (
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func procParent(pid int) (int, string) {
	exe, err := pf.ExePath(pid)
	parent, perr := pf.PPid(pid)
	if err != nil || perr != nil {
		return 0, ""
	}
	return parent, filepath.Base(exe)
}
