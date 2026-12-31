package launch

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// FolderID says which folder stands at path, whatever its name: its file number and, where the file system keeps it, when it was
// made. "": can't be told. Not the device number: with btrfs it can be another one after a restart.
func FolderID(path string) string {
	var st unix.Statx_t
	const need = unix.STATX_TYPE | unix.STATX_INO
	if unix.Statx(unix.AT_FDCWD, path, 0, need|unix.STATX_BTIME, &st) != nil || st.Mask&need != need || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Ino == 0 {
		return ""
	}
	if st.Mask&unix.STATX_BTIME == 0 {
		return fmt.Sprintf("%x", st.Ino)
	}
	return fmt.Sprintf("%x-%x.%x", st.Ino, st.Btime.Sec, st.Btime.Nsec)
}
