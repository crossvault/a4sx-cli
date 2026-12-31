package attachcmd

import (
	"bytes"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY returns the two ends of a new pseudo-terminal: what a person types into and what a program has as stdin.
func openPTY(t *testing.T) (person, program *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminal: ", err)
	}
	var name [128]byte
	for _, c := range []struct{ req, arg uintptr }{{unix.TIOCPTYGRANT, 0}, {unix.TIOCPTYUNLK, 0},
		{unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))}} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), c.req, c.arg); e != 0 {
			t.Fatal(e)
		}
	}
	return m, openSlave(t, m, string(name[:bytes.IndexByte(name[:], 0)]))
}
