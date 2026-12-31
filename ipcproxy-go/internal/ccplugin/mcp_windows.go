//go:build windows

package ccplugin

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// sendToMirror writes one frame line to a mirror's pipe: its server is checked first, then the token the mirror
// published in the sessions folder goes ahead of the line.
func sendToMirror(sessions string, p launchPeer, line []byte) error {
	return ccpipe.Send(p.sock, p.pid, func() string {
		start, _ := pf.ProcStart(p.pid)
		return ccpipe.HarnessToken(sessions, p.pid, p.sock, start, false)
	}, true, line)
}

func isConnRefused(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, windows.WSAECONNREFUSED) ||
		errors.Is(err, syscall.Errno(10061)) ||
		errors.Is(err, syscall.ECONNREFUSED)
}

func isConnReset(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, syscall.Errno(10054)) ||
		errors.Is(err, syscall.ECONNRESET)
}
