//go:build linux

package ccplugin

import (
	"os"
	"strconv"
	"syscall"
)

func procMine(pid int) bool {
	fi, err := os.Stat("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

func startedAfter(child, parent string) bool {
	c, err1 := strconv.ParseUint(child, 10, 64)
	p, err2 := strconv.ParseUint(parent, 10, 64)
	return err1 == nil && err2 == nil && c >= p
}
