//go:build !windows

package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// #3344 S1: readMessage must never hang on a planted FIFO (O_NONBLOCK + fstat regular check)
// and must refuse symlinks (O_NOFOLLOW).
func TestAttachReadMessageRefusesFIFOAndSymlinkWithoutHanging(t *testing.T) {
	p := &Proxy{Agent: "bob"}
	ep := newAttachEndpoint(p, t.TempDir(), "ins_"+strings.Repeat("d", 32))
	if err := os.MkdirAll(ep.msgsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. FIFO at the message store path: must return nil quickly without blocking for a writer.
	fifoPath := ep.msgPath("fifo-msg")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan pyjson.Obj, 1)
	go func() {
		done <- ep.readMessage("fifo-msg")
	}()
	select {
	case got := <-done:
		if got != nil {
			t.Fatalf("readMessage on FIFO returned %v, want nil", got)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("readMessage hung on FIFO")
	}

	// 2. Symlink pointing to a valid stored message JSON: must be refused (O_NOFOLLOW).
	target := filepath.Join(t.TempDir(), "outside.json")
	doc := pyjson.Obj{
		{K: "msg_id", V: "sym-msg"},
		{K: "from", V: "alice"},
		{K: "to", V: "bob"},
		{K: "mesh", V: "gotest-isl"},
		{K: "received_at", V: "2026-12-19T00:00:00Z"},
		{K: "raw", V: "secret"},
	}
	if err := os.WriteFile(target, []byte(pyjson.Dumps(doc)), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := ep.msgPath("sym-msg")
	if err := os.Symlink(target, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if got := ep.readMessage("sym-msg"); got != nil {
		t.Fatalf("readMessage followed symlink and returned %v, want nil", got)
	}
}
