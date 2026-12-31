//go:build unix

package proxy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// M1a review (deferred to M1b): D-B at the wire. A peer's message for an attached session whose own setting refuses
// (or holds) goes through the real receive path (oneFrame) and is answered on its link with `nack refused_by_host`
// (`held_by_host`), never `rcpt inbox`, and never reaches the watcher; a session whose setting is unset gets the
// message on its watch.
func TestAttachDBNackOnTheWire(t *testing.T) {
	for _, c := range []struct{ value, want string }{{"refuse", "refused_by_host"}, {"hold", "held_by_host"},
		{"", ""}} {
		p := bareProxy(t)
		dir := t.TempDir()
		start, err := pf.ProcStart(os.Getpid())
		if err != nil {
			t.Skipf("no process start time here: %v", err)
		}
		writeJSON(t, filepath.Join(dir, "sessions.json"), map[string]any{"v": 1, "seq": 1, "regs": []any{
			map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": "s1", "seq": 1}}})
		bindTo(t, dir, "s1", attachTestIID, 2)
		p.conf = map[string]any{"harness": AttachHarness, "attach_dir": dir, "attach_cell": attachTestIID}
		ep := newAttachEndpoint(p, dir, attachTestIID)
		if err := ep.start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ep.stop)
		p.attachEP = ep
		managed := filepath.Join(t.TempDir(), "managed-settings.json")
		oldMan, oldOn := attachManagedSettings, attachPipeOn
		attachManagedSettings = func() []string { return []string{managed} }
		attachPipeOn = func() bool { return false } // the watcher path (Linux / macOS)
		t.Cleanup(func() { attachManagedSettings, attachPipeOn = oldMan, oldOn })
		t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
		if c.value != "" {
			writeJSON(t, managed, map[string]any{"crossSessionInbound": c.value})
		}
		f := &attachFixture{dir: dir, p: p, ep: ep, host: strconv.Itoa(os.Getpid()) + ":" + start}
		conn, br := f.openWatch(t)
		// the sender's mirror stands ready (no process: the attach delivery never uses it)
		p.mirrors["alice"] = &Mirror{Sock: filepath.Join(dir, "m.sock"), dead: make(chan struct{}), Deliver: true}
		l := newLink(p, "p-x", nil, nil)
		frame := `{"v": 1, "op": "msg", "msg_id": "m-db-` + c.value + `", "body": "hi", "rcpt": true,` +
			`"from": {"aid": "` + p.byName["alice"] + `", "name": "alice"}, "to": {"aid": "` + p.Aid + `"},` +
			`"hop": {"count": 1, "path": ["p-x"]}, "origin_proxy": "p-x"}`
		p.oneFrame(l, []byte(frame))
		var got []string
		for done := false; !done; {
			select {
			case b := <-l.q:
				got = append(got, string(b))
			default:
				done = true
			}
		}
		all := strings.Join(got, "\n")
		if c.want != "" {
			if !strings.Contains(all, `"op": "nack"`) || !strings.Contains(all, `"reason": "`+c.want+`"`) ||
				strings.Contains(all, `"status": "inbox"`) {
				t.Fatalf("%s: the link got %q", c.value, all)
			}
			if !noPeerLine(t, conn, br) {
				t.Fatalf("%s: the watcher got the message", c.value)
			}
			continue
		}
		if strings.Contains(all, `"op": "nack"`) {
			t.Fatalf("unset: refused: %q", all)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if m := peerLine(t, conn, br); !strings.Contains(m["body"].(string), "hi") {
			t.Fatalf("unset: the watch got %v", m)
		}
	}
}
