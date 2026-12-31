//go:build !windows

package proxy

import (
	"os"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func selfTestCreate(p string) (*os.File, error) {
	return pf.OpenNoFollow(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func dupHandle(f *os.File) (uintptr, error) {
	fd, err := syscall.Dup(int(f.Fd()))
	return uintptr(fd), err
}
