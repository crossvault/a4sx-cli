package launch

import (
	"fmt"
	"os"
	"syscall"
)

// FolderID says which folder stands at path, whatever its name: its file number and when it was made. "": can't be told.
// Not the device number: it can be another one after a restart.
func FolderID(path string) string {
	fi, err := os.Stat(path)
	if err != nil || !fi.IsDir() {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 || st.Birthtimespec.Sec <= 0 {
		return ""
	}
	return fmt.Sprintf("%x-%x.%x", st.Ino, st.Birthtimespec.Sec, st.Birthtimespec.Nsec)
}
