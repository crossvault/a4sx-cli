//go:build unix

package ccplugin

import (
	"errors"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
)

// sendToMirror writes one frame line to a mirror's socket.
func sendToMirror(_ string, p launchPeer, line []byte) error {
	return ccproto.InboxSend(p.sock, line, launchSendWait)
}

func isConnRefused(err error) bool {
	return err != nil && errors.Is(err, syscall.ECONNREFUSED)
}

func isConnReset(err error) bool {
	return err != nil && errors.Is(err, syscall.ECONNRESET)
}
