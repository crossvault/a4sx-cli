//go:build windows

package attachcmd

import (
	"os"
	"strings"
	"syscall"
)

// helperReadHandle is the child's side of the spawn test: argv's last item is the handle value.
func helperReadHandle() int {
	v := atoiOr(os.Args[len(os.Args)-1])
	if v == 0 {
		os.Stderr.WriteString("bad handle\n")
		return 2
	}
	b := make([]byte, 64)
	n, err := os.NewFile(uintptr(v), "key").Read(b)
	if err != nil {
		os.Stderr.WriteString("read failed: " + err.Error() + "\n")
		return 3
	}
	os.Stderr.WriteString("read: " + strings.TrimSpace(string(b[:n])) + "\n")
	return 0
}

// readInheritedKey is the fake proxy's read of --mesh-key-handle.
func readInheritedKey() string {
	v := atoiOr(argOf("--mesh-key-handle"))
	if v == 0 {
		return ""
	}
	return readKeyFrom(os.NewFile(uintptr(v), "key"))
}

// detachPipeReadFD duplicates r's underlying HANDLE into a raw, unowned handle
// (no *os.File finalizer) and closes r so the caller can hand sole ownership of
// the returned handle to an in-process consumer (e.g. cli.ReadUITokenFromPipeEnv)
// without risking double-close or handle-reuse corruption.
func detachPipeReadFD(r *os.File) (uintptr, error) {
	p, err := syscall.GetCurrentProcess()
	if err != nil {
		_ = r.Close()
		return 0, err
	}
	var dup syscall.Handle
	err = syscall.DuplicateHandle(p, syscall.Handle(r.Fd()), p, &dup, 0, false, syscall.DUPLICATE_SAME_ACCESS)
	_ = r.Close()
	if err != nil {
		return 0, err
	}
	return uintptr(dup), nil
}

func closeRawFD(fd uintptr) {
	_ = syscall.CloseHandle(syscall.Handle(fd))
}
