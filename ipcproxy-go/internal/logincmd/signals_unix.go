//go:build !windows

package logincmd

import (
	"os"
	"os/signal"
	"syscall"
)

// loginSignals end the device flow: Ctrl-C, and SIGTERM and SIGHUP (the terminal closing) where they are still at
// their default, as cli/amdx.py's _login_signals_raise: a nohup'ed (ignored) SIGHUP stays ignored.
func loginSignals() []os.Signal {
	out := []os.Signal{os.Interrupt}
	for _, sg := range []os.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sg) {
			out = append(out, sg)
		}
	}
	return out
}
