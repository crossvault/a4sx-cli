//go:build !windows

package proxy

import "errors"

// attachPipeSendOS: the host's inbox is a named pipe on Windows only (attachPipeOn is false here).
func attachPipeSendOS(string, int, func() string, bool, []byte) error {
	return errors.ErrUnsupported
}
