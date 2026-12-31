//go:build unix

package proxy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// #3183: a local error while the receiver takes a peer's message (here the dedup's compaction, whose temp file can't
// be written) is the receiver's own fault: `msg_local_error` with its class, errno and step, `nack offline not_ready`
// (never bad_frame), and the id given back, so the sender's resend is delivered once the fault is gone. A frame the
// receiver really can't read stays bad_frame.
func TestLocalErrorIsNotReadyNotBadFrame(t *testing.T) {
	p := bareProxy(t)
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[1])
	p.hostHold = NewHostHold(p, fds[0]) // held there: no mirror to start
	defer p.hostHold.conn.Close()
	l := newLink(p, "p-x", nil, nil)
	frame := `{"v": 1, "op": "msg", "msg_id": "m-local-1", "body": "hi", "rcpt": true,` +
		`"from": {"aid": "` + p.byName["alice"] + `", "name": "alice"}, "to": {"aid": "` + p.Aid + `"},` +
		`"hop": {"count": 1, "path": ["p-x"]}, "origin_proxy": "p-x"}`
	next := func() string {
		select {
		case b := <-l.q:
			return string(b)
		default:
			return ""
		}
	}
	logText := func() string {
		b, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
		return string(b)
	}

	// #2996/#3188 (PR #4529): dedup compaction is soft, so a temp-file directory fault never fails the message
	tmp := p.dedup.path + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	p.dedup.lines = 1 << 20
	p.oneFrame(l, []byte(frame))
	if got := next(); !strings.Contains(got, `"op": "rcpt"`) || !strings.Contains(got, `"status": "held"`) {
		t.Fatalf("soft dedup compaction must still hold/deliver, got %q", got)
	}
	if n := p.hostHold.held.Len(); n != 1 {
		t.Fatalf("expected 1 held delivery after soft compaction fault, got %d", n)
	}
	_ = os.Remove(tmp) // soft compact already cleans up tmp on failure
	p.oneFrame(l, []byte(frame))
	if n := p.hostHold.held.Len(); n != 1 {
		t.Fatalf("a second copy was delivered (%d held)", n)
	}

	// #3183: a local pyOSError before hand-over answers offline/not_ready (never bad_frame), logs class/errno/step,
	// and releases the id so a resend is delivered once.
	for next() != "" {
	}
	frame2 := strings.ReplaceAll(frame, "m-local-1", "m-local-2")
	p.dedup.Add("m-local-2")
	mk := &msgMarks{step: "dedup", taken: true}
	fr := map[string]any{"v": 1, "op": "msg", "msg_id": "m-local-2"}
	p.localMsgError(l, fr, mk, newPyOSError(syscall.EISDIR))
	got := next()
	if !strings.Contains(got, `"reason": "offline"`) || !strings.Contains(got, `"detail": "not_ready"`) {
		t.Fatalf("a local error must be answered offline/not_ready, got %q", got)
	}
	log := logText()
	if strings.Contains(log, "bad_frame") {
		t.Fatalf("a local error was reported as bad_frame:\n%s", log)
	}
	if !strings.Contains(log, `"ev": "msg_local_error"`) || !strings.Contains(log, `"error": "IsADirectoryError"`) ||
		!strings.Contains(log, `"errno": 21`) || !strings.Contains(log, `"step": "dedup"`) {
		t.Fatalf("no msg_local_error with class, errno and step:\n%s", log)
	}
	if _, ok := p.dedup.seen.Get("m-local-2"); ok {
		t.Fatal("the id stayed taken: a resend would be dropped as a duplicate")
	}
	p.oneFrame(l, []byte(frame2))
	if n := p.hostHold.held.Len(); n != 2 {
		t.Fatalf("the resend was not delivered (%d held):\n%s", n, logText())
	}
	p.oneFrame(l, []byte(frame2))
	if n := p.hostHold.held.Len(); n != 2 {
		t.Fatalf("a second copy was delivered (%d held)", n)
	}

	// a frame the receiver can't read stays bad_frame
	for next() != "" {
	}
	p.oneFrame(l, []byte(`{"v": 1, "op": "msg", "msg_id": "m-bad-1", "from": "alice", "to": {}}`))
	if got := next(); !strings.Contains(got, `"reason": "bad_frame"`) {
		t.Fatalf("a malformed frame must stay bad_frame, got %q", got)
	}
}
