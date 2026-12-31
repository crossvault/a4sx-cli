//go:build windows

package ccplugin

import (
	"os"

	"golang.org/x/sys/windows"
)

func isSymlinkOrReparse(path string, fi os.FileInfo) bool {
	if fi != nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return true
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
