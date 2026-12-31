//go:build unix

package install

import (
	"os"
	"syscall"
)

func defaultFileOwnerUID(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return -1, false
	}
	return int(st.Uid), true
}
