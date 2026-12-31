//go:build linux || darwin || freebsd || netbsd || openbsd

package meshcmd

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

var echoRestoreSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT}

func defaultOnEchoSignal(sig os.Signal) {
	if sig == syscall.SIGQUIT {
		os.Exit(131)
	}
	signal.Reset(sig)
	if s, ok := sig.(syscall.Signal); ok {
		_ = syscall.Kill(os.Getpid(), s)
		time.Sleep(250 * time.Millisecond)
		if s == syscall.SIGTERM {
			os.Exit(143)
		}
	}
	os.Exit(130)
}
