//go:build darwin

package ccplugin

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func procMine(pid int) bool {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		return false
	}
	return int(kp.Eproc.Ucred.Uid) == os.Getuid()
}

func parseMacStart(s string) (int64, bool) {
	fields := strings.Fields(s)
	if len(fields) != 5 {
		return 0, false
	}
	t, err := time.Parse("Mon Jan 2 15:04:05 2006", strings.Join(fields, " "))
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

func startedAfter(child, parent string) bool {
	c, ok1 := parseMacStart(child)
	p, ok2 := parseMacStart(parent)
	return ok1 && ok2 && c >= p
}
