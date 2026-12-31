//go:build windows

package proxy

import "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"

// attachPipeSendOS is ccpipe.Send: the server check, then the auth line, then the frame.
func attachPipeSendOS(path string, pid int, token func() string, needToken bool, line []byte) error {
	return ccpipe.Send(path, pid, token, needToken, line)
}
