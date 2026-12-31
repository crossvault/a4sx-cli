package install

import (
	"os"
	"syscall"
	"time"
)

// fileChanged is when the file or folder itself last changed, a move included.
func fileChanged(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctimespec.Unix())
	}
	return time.Now()
}
