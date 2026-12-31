//go:build unix

package ccplugin

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func isPrivateRegularFile(path string) bool {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return pf.FileUid(fi) == os.Geteuid() && fi.Mode().Perm()&0o077 == 0
}
