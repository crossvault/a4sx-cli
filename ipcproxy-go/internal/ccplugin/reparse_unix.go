//go:build !windows

package ccplugin

import "os"

func isSymlinkOrReparse(_ string, fi os.FileInfo) bool {
	return fi != nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
}
