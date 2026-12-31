//go:build darwin || freebsd || openbsd || netbsd || dragonfly

package pf

import (
	"bytes"

	"golang.org/x/sys/unix"
)

func isTerminalFD(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	return err == nil
}

func statMtimeNano(st *unix.Stat_t) int64 {
	if st == nil {
		return 0
	}
	return st.Mtim.Nano()
}

func hasExtendedACLFD(fd int) bool {
	sz, err := unix.Flistxattr(fd, nil)
	if err != nil || sz <= 0 {
		return false
	}
	if sz > 1<<20 {
		sz = 1 << 20
	}
	buf := make([]byte, sz)
	n, err := unix.Flistxattr(fd, buf)
	if err != nil || n <= 0 {
		return false
	}
	for _, name := range bytes.Split(buf[:n], []byte{0}) {
		// macOS extended ACLs (com.apple.system.Security) are not inspected.
		switch string(name) {
		case "system.posix_acl_access", "system.posix_acl_default":
			return true
		}
	}
	return false
}
