//go:build !windows

package logincmd

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// #3351: an amdx.json that is a FIFO is refused at once, never waited on.
func TestRewriteLegacyBaseRefusesAFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "amdx.json")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	done := make(chan bool, 1)
	go func() { got, _ := rewriteLegacyBase(p); done <- got }()
	select {
	case got := <-done:
		if got {
			t.Fatal("a FIFO was rewritten")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rewriteLegacyBase hangs on a FIFO")
	}
}
