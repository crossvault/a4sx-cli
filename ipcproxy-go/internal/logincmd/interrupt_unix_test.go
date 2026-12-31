//go:build !windows

package logincmd

import (
	"syscall"
	"testing"
)

// sendSignal sends this process SIGINT ("int"), SIGTERM ("term") or SIGHUP ("hup").
func sendSignal(t *testing.T, kind string) {
	t.Helper()
	sig := map[string]syscall.Signal{"int": syscall.SIGINT, "term": syscall.SIGTERM, "hup": syscall.SIGHUP}[kind]
	if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
		t.Fatal(err)
	}
}
