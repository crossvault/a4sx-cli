//go:build unix

package meshcmd

import "os"

func isLinkOrReparse(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}
