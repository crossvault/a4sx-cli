//go:build !windows

package proxy

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestANamedPipeWhereAFolderShouldBeNeverMakesItWait(t *testing.T) {
	for _, where := range []string{"keys", "keys/bob", "keys/bob/mesh", "keys/bob/mesh/msh_1", "agents/bob",
		"agents/bob/identity.json", "keys/bob/mesh/msh_1/cert.der"} {
		r := newRig(t, denyDoc(bA, bC, ""))
		p := filepath.Join(r.computer(), where)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan bool, 1)
		go func() { done <- r.start().fs.Denied(who(bA, "alice"), who(bB, "bob")) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: it waits", where)
		}
	}
}
