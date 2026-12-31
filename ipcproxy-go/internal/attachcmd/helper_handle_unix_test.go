//go:build !windows

package attachcmd

import (
	"os"
	"syscall"
)

func helperReadHandle() int { return 9 }

// readInheritedKey is the fake proxy's read of --mesh-key-fd.
func readInheritedKey() string {
	v := atoiOr(argOf("--mesh-key-fd"))
	if v == 0 {
		return ""
	}
	return readKeyFrom(os.NewFile(uintptr(v), "key"))
}

// detachPipeReadFD duplicates r's underlying fd into a raw, unowned descriptor
// (no *os.File finalizer) and closes r so the caller can hand sole ownership of
// the returned fd to an in-process consumer (e.g. cli.ReadUITokenFromPipeEnv)
// without risking double-close or fd-reuse corruption.
func detachPipeReadFD(r *os.File) (uintptr, error) {
	fd, err := syscall.Dup(int(r.Fd()))
	_ = r.Close()
	if err != nil {
		return 0, err
	}
	return uintptr(fd), nil
}

func closeRawFD(fd uintptr) {
	_ = syscall.Close(int(fd))
}
