//go:build unix

package proxy

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The Go half of tests/test_ipc_proxy_own_words.py: the send tool's answer, and where the first words are kept.

const testWords = "zebra-quartz-41" // in no text of a4sx's own

// answering: a cell with a link to alice whose other end answers each message with what says gives, after a moment.
func answering(t *testing.T, says func(msgID string) string) *Proxy {
	t.Helper()
	p, _, l, _ := raceSetup(t, false, 0)
	p.mesh = &mesh.Mode{Host: p, MeshID: "m-test", Ident: &mesh.Identity{Aid: p.Aid}}
	p.flows = NewFlowSource(p, "", []any{map[string]any{"from_aid": p.Aid, "to_aid": p.byName["alice"], "direction": "both"}})
	p.presenceTick(p.Harness())
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			case b := <-l.q:
				var fr map[string]any
				if json.Unmarshal(b, &fr) != nil || fr["op"] != "msg" || says == nil {
					continue
				}
				v, err := pyjson.Loads([]byte(says(fr["msg_id"].(string))))
				if err != nil {
					t.Error(err)
					return
				}
				time.Sleep(20 * time.Millisecond)
				p.onFrame(l, v.(map[string]any))
			}
		}
	}()
	return p
}

// The mesh tool's answer says what is known when it is given: delivered, not confirmed (nil), or what the other cell said.
func TestTheToolsAnswerSaysWhatIsKnown(t *testing.T) {
	for _, c := range []struct {
		name, says        string
		delivered, failed bool
		text              string
	}{
		{"confirmed", `{"v":1,"op":"rcpt","status":"inbox","msg_id":"ID"}`, true, false, ""},
		{"no word yet", "", false, false, ""},
		{"a detail from a newer a4sx", `{"v":1,"op":"rcpt","status":"inbox","detail":"from_a_newer_a4sx","msg_id":"ID"}`, false, false, ""},
		{"a detail that says nothing here", `{"v":1,"op":"rcpt","status":"inbox","detail":"setting","msg_id":"ID"}`, false, false, ""},
		{"a detail that is no text", `{"v":1,"op":"rcpt","status":"inbox","detail":7,"msg_id":"ID"}`, false, false, ""},
		{"refused", `{"v":1,"op":"nack","reason":"denied","msg_id":"ID"}`, false, true, "NOT delivered"},
		{"held", `{"v":1,"op":"rcpt","status":"held","detail":"person","msg_id":"ID"}`, false, false, "alice"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var says func(string) string
			if c.says != "" {
				says = func(id string) string { return strings.Replace(c.says, "ID", id, 1) }
			}
			p := answering(t, says)
			t0 := time.Now()
			a := p.sendForTool("alice", testWords+" hello", "m-1", 0, "", true)
			if c.text == "" && !c.delivered {
				if a != nil || time.Since(t0) < sendToolWait {
					t.Fatalf("after %v: %+v", time.Since(t0), a)
				}
				return
			}
			if a == nil || a.delivered != c.delivered || a.failed != c.failed || !strings.Contains(a.text, c.text) ||
				(c.text == "") != (a.text == "") || strings.Contains(a.text, testWords) || time.Since(t0) >= sendToolWait {
				t.Fatalf("after %v: %+v", time.Since(t0), a)
			}
			if a.text != "" && !strings.HasPrefix(a.text, NoticePrefix) {
				t.Fatalf("an older tool knows it by its start: %q", a.text)
			}
			if len(p.keptNotices) != 0 {
				t.Fatalf("said a second time: %+v", p.keptNotices)
			}
		})
	}
}

// A cell whose a4sx is too old to confirm anything: said each time, without waiting, and in the answer of /v1/send.
func TestTheToolsAnswerForACellThatCantConfirm(t *testing.T) {
	p := answering(t, nil)
	p.mu.Lock()
	p.routes[p.byName["alice"]].Caps = map[string]bool{}
	p.mu.Unlock()
	for _, id := range []string{"m-1", "m-2"} {
		t0 := time.Now()
		a := p.sendForTool("alice", testWords+" hello", id, 0, "", true)
		if a == nil || !a.cantConfirm || a.delivered || a.text != "" || time.Since(t0) >= sendToolWait {
			t.Fatalf("after %v: %+v", time.Since(t0), a)
		}
		if got := pyjson.Compact(a.into(pyjson.Obj{}, true)); got != `{"state":"cant_confirm"}` {
			t.Fatal(got)
		}
	}
}

// Not connected: the answer says that the message waits, and never "sent".
func TestTheToolsAnswerForACellThatIsNotConnected(t *testing.T) {
	p := answering(t, nil)
	p.mu.Lock()
	delete(p.links, "p-x")
	delete(p.routes, p.byName["alice"])
	p.mu.Unlock()
	a := p.sendForTool("alice", testWords+" hello", "m-1", 0, "", true)
	if a == nil || a.failed || a.delivered ||
		!strings.HasPrefix(a.text, NoticePrefix+"«alice» isn't connected to this cell right now; your message waits until ") {
		t.Fatalf("%+v", a)
	}
}

// The words stay with a message sent again, the list has an end, and nothing of them is written into the cell's folder.
func TestOwnWordsAreKeptInMemoryOnly(t *testing.T) {
	p := answering(t, func(id string) string { return `{"v":1,"op":"nack","reason":"denied","msg_id":"` + id + `"}` })
	p.sendOut("alice", testWords+" one", "m-1")
	p.keepWords("m-1", "other words")
	if got := p.wordsOf("rcpt-lost-m-1"); got != "" { // an id is ULID.launch: what follows the last "-"
		t.Fatalf("%q", got)
	}
	p.sendOut("alice", testWords+" two", "M2.L")
	p.keepWords("M2.L", "other words")
	if got := p.wordsOf("rcpt-lost-M2.L"); got != testWords+" two" {
		t.Fatalf("%q", got)
	}
	time.Sleep(200 * time.Millisecond)
	if fi, err := os.Stat(filepath.Join(p.State, "proxy.log")); err != nil || fi.Size() == 0 {
		t.Fatalf("no log to look at: %v", err)
	}
	err := filepath.WalkDir(p.State, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		if b, err := os.ReadFile(path); err != nil || strings.Contains(string(b), testWords) {
			t.Errorf("%s has them, or can't be read: %v", path, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range RcptTrackMax + 5 {
		p.keepWords(strings.Repeat("n", 3)+pyjson.Compact(i), "x")
	}
	if p.ownWords.Len() != RcptTrackMax {
		t.Fatalf("%d kept", p.ownWords.Len())
	}
}
