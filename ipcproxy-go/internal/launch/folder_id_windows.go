package launch

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// FolderID says which folder stands at path, whatever its name: volume, file id and when it was made, from an opened
// handle. "": can't be told, as on some network drives.
func FolderID(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil || fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		fi.FileIndexHigh|fi.FileIndexLow == 0 || fi.CreationTime.HighDateTime == 0 {
		return ""
	}
	return fmt.Sprintf("%x-%x%08x-%x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow, fi.CreationTime.HighDateTime, fi.CreationTime.LowDateTime)
}
