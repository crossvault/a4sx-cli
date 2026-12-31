//go:build windows

package proxy

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func selfTestCreate(p string) (*os.File, error) { return pf.CreatePrivate(p) }

func dupHandle(f *os.File) (uintptr, error) {
	cur := windows.CurrentProcess()
	var h windows.Handle
	err := windows.DuplicateHandle(cur, windows.Handle(f.Fd()), cur, &h, 0, false, windows.DUPLICATE_SAME_ACCESS)
	return uintptr(h), err
}
