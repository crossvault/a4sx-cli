//go:build !windows

package pf

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// systemd sends SIGHUP right after SIGTERM: it must not end the program before it has finished.
func TestNotifyStopTakesHangup(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("the tests run with SIGHUP ignored (nohup)")
	}
	ch := make(chan os.Signal, 2)
	NotifyStop(ch)
	defer signal.Stop(ch)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-ch:
		if s != syscall.SIGHUP {
			t.Errorf("got %v", s)
		}
	case <-time.After(5 * time.Second):
		t.Error("no signal arrived")
	}
}
