//go:build !windows

package logincmd

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
)

func hasSignal(list []os.Signal, sg os.Signal) bool {
	for _, x := range list {
		if x == sg {
			return true
		}
	}
	return false
}

// As cli/amdx.py's _login_signals_raise: a SIGHUP that is ignored (nohup) stays ignored, so it isn't one of the
// signals that end the login; a handled one is. The default comes back at the end (Notify, then Stop).
func TestIgnoredSIGHUPIsNotSubscribed(t *testing.T) {
	c := make(chan os.Signal, 1)
	defer func() {
		signal.Notify(c, syscall.SIGHUP) // clears the ignore
		signal.Stop(c)                   // and with no channel left the default is back
	}()
	signal.Notify(c, syscall.SIGHUP)
	if got := loginSignals(); !hasSignal(got, syscall.SIGHUP) || !hasSignal(got, syscall.SIGTERM) || got[0] != os.Interrupt {
		t.Fatalf("handled: %v", got)
	}
	signal.Stop(c)
	signal.Ignore(syscall.SIGHUP)
	if hasSignal(loginSignals(), syscall.SIGHUP) {
		t.Fatal("an ignored SIGHUP would end the login")
	}
}
