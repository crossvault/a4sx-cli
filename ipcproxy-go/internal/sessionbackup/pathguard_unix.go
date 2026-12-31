//go:build unix

package sessionbackup

import (
	"os"
	"syscall"
)

func fileHardlinkCount(_ *os.File, fi os.FileInfo) uint64 {
	if fi == nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}

func fileInfoHardlinkCount(fi os.FileInfo) uint64 {
	return fileHardlinkCount(nil, fi)
}
