//go:build windows

package sessionbackup

import (
	"os"

	"golang.org/x/sys/windows"
)

func fileHardlinkCount(f *os.File, _ os.FileInfo) uint64 {
	if f == nil {
		return 1
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return 1
	}
	return uint64(info.NumberOfLinks)
}

func fileInfoHardlinkCount(_ os.FileInfo) uint64 {
	return 1
}
