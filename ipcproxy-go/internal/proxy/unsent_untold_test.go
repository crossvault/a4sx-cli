//go:build unix

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The Go half of tests/test_ipc_proxy_unsent.py, second part: what nobody was told of is in the note until somebody is, and
// the note never says "not sent" of a message that is about to leave.

// noteNow is what a pass of the main loop writes once a second has passed.
func noteNow(t *testing.T, p *Proxy) []string {
	t.Helper()
	p.unsent.at = -1e18
	p.unsentTick()
	return readUnsent(t, p)
}

func queueFor(p *Proxy, to, mid string, expMs int64) {
	p.queues[to] = append(p.queues[to], &queueItem{mid: mid, body: "SECRET", aid: "I" + to, firstT: nowMs(), expMs: expMs, ttlS: 900})
}

// The other cell is back, and up to 5 go at once: a hard end right then must not leave them as "not sent".
func TestTheNoteSaysMaybeBeforeTheFirstOneLeaves(t *testing.T) {
	p, alice := queueCell(t), ""
	p.unsent = newUnsent(p, t.TempDir(), "ins_a")
	alice = p.byName["alice"]
	delete(p.byName, "alice") // away
	later := nowMs() + 9e5
	queueFor(p, "alice", "m1", later)
	queueFor(p, "alice", "m2", later)
	queueFor(p, "carol", "m3", later)
	p.queues["alice"][0].aid, p.queues["alice"][1].aid = alice, alice
	if got := noteNow(t, p); !slices.Equal(got, []string{"alice m1", "alice m2", "carol m3"}) {
		t.Fatalf("while they wait: %v", got)
	}
	p.byName["alice"] = alice
	var seen [][]string
	d := connect(t, p, func(string) (string, string) {
		seen = append(seen, readUnsent(t, p))
		return "", ""
	})
	p.drainQueue("alice")
	said := []string{"alice m1 maybe", "alice m2 maybe", "carol m3"}
	if got := d.came(); !slices.Equal(got, []string{"m1", "m2"}) || !slices.EqualFunc(seen, [][]string{said, said}, slices.Equal) {
		t.Fatalf("%v went out; the note as each left: %v", got, seen)
	}
	if got := noteNow(t, p); !slices.Equal(got, []string{"carol m3"}) {
		t.Fatalf("after that: %v", got)
	}
}

// One that a drain has taken out of the queue, and that isn't answered yet, is in the note all the time.
func TestAMessageInHandIsInTheNote(t *testing.T) {
	p := queueCell(t)
	p.unsent = newUnsent(p, t.TempDir(), "ins_a")
	queueFor(p, "alice", "m1", nowMs()+9e5)
	p.queues["alice"][0].aid = p.byName["alice"]
	var seen []string
	connect(t, p, func(string) (string, string) {
		seen = noteNow(t, p)
		return "", ""
	})
	p.drainQueue("alice")
	if !slices.Equal(seen, []string{"alice m1 maybe"}) {
		t.Fatalf("as it is out: %v", seen)
	}
	if got := noteNow(t, p); got != nil {
		t.Fatalf("it arrived: %v", got)
	}
}

// Its time limit runs out with no session there: noted until somebody hears of it, also when the kept notice is given up.
func TestWhatEndsWithNobodyThereIsNoted(t *testing.T) {
	p, away := queueCell(t), t.TempDir()
	p.unsent = newUnsent(p, t.TempDir(), "ins_a")
	inbox := p.Harness()["messagingSocketPath"].(string)
	p.noteSock, p.sessions, away = "note", away, p.sessions
	delete(p.byName, "alice")
	queueFor(p, "alice", "m1", 1)
	p.queueDue()
	if got := noteNow(t, p); len(p.keptNotices) != 1 || !slices.Equal(got, []string{"alice m1"}) {
		t.Fatalf("%d kept, noted: %v", len(p.keptNotices), got)
	}
	p.keptNotices[0].at -= KeptNoticeS + 1 // no session for over an hour
	p.keptTick()
	if got := noteNow(t, p); len(p.keptNotices) != 0 || !slices.Equal(got, []string{"alice m1"}) {
		t.Fatalf("given up, and forgotten: %v", got)
	}
	ln, err := net.Listen("unix", inbox)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	heard := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, _ := io.ReadAll(c)
			c.Close()
			heard <- string(b)
		}
	}()
	p.sessions = away // it is back
	for range 3 {
		p.unsent.tryAt = 0
		p.unsentTick()
	}
	select {
	case s := <-heard:
		if !strings.Contains(s, "Not delivered: 1 message to alice (") || strings.Contains(s, "SECRET") {
			t.Fatalf("told: %s", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never told")
	}
	if _, err := os.Stat(p.unsent.path); !errors.Is(err, os.ErrNotExist) || len(heard) != 0 {
		t.Fatalf("told, and still noted, or told again: %v, %d", err, len(heard))
	}
}

// A refusal that comes in the stop's seconds is in the note for a chat of Claude Code, whose tools don't show the store of
// refusals. A chat that reads that store finds it there, once.
func TestARefusalInTheStopIsNotLost(t *testing.T) {
	refuse := func(p *Proxy) {
		p.flows, p.noteSock = NewFlowSource(p, "", nil), "note"
		p.unsent = newUnsent(p, t.TempDir(), "ins_a")
		p.leaving.Store(true)
		p.notifySender("bob", "unknown_sender", "M1", false, true)
		p.stopping.Store(true)
		p.unsentAtStop()
	}
	f := newAttachFixture(t)
	f.p.outbox, f.p.dstate = NewOMap[string, outboxEnt](), NewOMap[string, *dstate]()
	f.p.swept, f.p.nativeOut = NewOMap[string, sweptEnt](), NewOMap[string, string]()
	f.p.senderPend = NewOMap[string, senderPending]()
	refuse(f.p)
	if got := readUnsent(t, f.p); !slices.Equal(got, []string{"bob M1"}) {
		t.Errorf("an attached Claude Code: %v", got)
	}
	m := newMCPFixture(t, "cursor")
	refuse(m.p)
	stored, err := m.p.sendRefusalStore().drain()
	if got := readUnsent(t, m.p); got != nil || err != nil || len(stored) != 1 || stored[0].MsgID != "M1" {
		t.Errorf("a Cursor chat: noted %v, in the store %v %v", got, stored, err)
	}
}

// A chat whose notices are in memory only has heard of one once it asked for its status, not when a4sx did.
func TestAStatusThatTheChatAskedForTellsIt(t *testing.T) {
	f := newMCPFixture(t, "cursor")
	p := f.p
	p.unsent = newUnsent(p, t.TempDir(), "ins_a")
	p.outcome("out", "bob", nil, "M1", "lost", "link_down")
	p.sayFrom("bob", NoticePrefix+"Not confirmed: ...", "lost-M1")
	ask := func(by string) {
		t.Helper()
		r, _ := http.NewRequest(http.MethodGet, "http://"+f.ep.lnAddr.String()+"/v1/status", nil)
		r.Header.Set("Authorization", "Bearer "+f.ep.token)
		if by != "" {
			r.Header.Set("X-A4sx-By", by)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(err, resp)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "Not confirmed: ...") {
			t.Fatalf("not in the status: %s", b)
		}
	}
	ask("a4sx")
	if got := noteNow(t, p); !slices.Equal(got, []string{"bob M1 maybe"}) {
		t.Fatalf("nobody in the chat has seen it: %v", got)
	}
	ask("")
	eventually(t, "told", func() bool { return noteNow(t, p) == nil })
}

// More than the note names: the rest is counted, whether they wait until the stop or have ended before.
func TestThoseThatTheNoteDoesNotNameAreCounted(t *testing.T) {
	for _, stop := range []bool{false, true} {
		p := queueCell(t)
		p.unsent, p.sessions = newUnsent(p, t.TempDir(), "ins_a"), t.TempDir()
		exp := int64(1)
		if stop {
			exp = nowMs() + 9e5
		}
		for i := range unsentMax + 5 {
			queueFor(p, "bob", "m"+strconv.Itoa(i), exp)
		}
		if stop {
			p.leaving.Store(true)
			p.stopping.Store(true)
			p.failQueuedOnStop()
			p.unsentAtStop()
		} else {
			p.queueDue()
			noteNow(t, p)
		}
		if u := newUnsent(p, filepath.Dir(p.unsent.path), "ins_a"); len(u.old) != unsentMax || u.more != 5 {
			t.Errorf("at a stop: %v: %d named, %d more", stop, len(u.old), u.more)
		}
	}
}

// When the new note can't take the old one's place, that goes first: it would tell of messages that have arrived since. (A
// folder stands in for a disk with no room for a second file.)
func TestAFullDiskLeavesNoOldNote(t *testing.T) {
	p := queueCell(t)
	p.unsent = newUnsent(p, t.TempDir(), "ins_a")
	queueFor(p, "bob", "m1", nowMs()+9e5)
	if got := noteNow(t, p); !slices.Equal(got, []string{"bob m1"}) {
		t.Fatalf("%v", got)
	}
	if err := errors.Join(os.Remove(p.unsent.path), os.Mkdir(p.unsent.path, 0o700)); err != nil {
		t.Fatal(err)
	}
	delete(p.queues, "bob") // he has it now
	queueFor(p, "carol", "m2", nowMs()+9e5)
	if got := noteNow(t, p); !slices.Equal(got, []string{"carol m2"}) {
		t.Fatalf("%v", got)
	}
}

// What a hard end in the middle of a write left goes at the next start, and nothing else.
func TestTheHalfWrittenNoteGoes(t *testing.T) {
	p, dir := bareProxy(t), t.TempDir()
	for _, n := range []string{unsentFile + ".0123456789abcdef.tmp", "deliveries.json.1.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	newUnsent(p, dir, "ins_a")
	if left, _ := os.ReadDir(dir); len(left) != 1 || left[0].Name() != "deliveries.json.1.tmp" {
		t.Fatalf("%v", left)
	}
}

// An orderly stop leaves nothing in the note that went out or was told: else the same message is told twice, once at the stop
// and once more at the next start. The same cases as in the Python half.
func TestAnOrderlyStopLeavesNothingThatWentOutOrWasTold(t *testing.T) {
	for _, c := range []struct {
		name           string
		out, tool      bool
		heard, answers int
	}{{"all of it went out", true, false, 0, 0}, {"the session hears it", false, false, 3, 0}, {"the tool that waits hears it", false, true, 0, 3}} {
		t.Run(c.name, func(t *testing.T) {
			p, dir := queueCell(t), t.TempDir()
			p.unsent, p.noteSock, p.shutdownDrainMax = newUnsent(p, dir, "ins_a"), "note", 200*time.Millisecond
			alice := p.byName["alice"]
			ln, err := net.Listen("unix", p.Harness()["messagingSocketPath"].(string))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			heard := make(chan string, 16)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					b, _ := io.ReadAll(conn)
					conn.Close()
					heard <- string(b)
				}
			}()
			p.dstate.Set("mout", &dstate{to: "alice", peer: "p-x", state: "sent", caps: true, t: mono() - 2}) // out, not confirmed yet
			p.queues["alice"] = []*queueItem{{mid: "m1", body: "SECRET", aid: alice, firstT: nowMs(), expMs: nowMs() + 9e5}}
			if c.out {
				p.shutdownDrainMax = 3 * time.Second
				connect(t, p, func(string) (string, string) { return "", "" })
			} else {
				delete(p.byName, "alice")
				queueFor(p, "carol", "m2", nowMs()+9e5)
			}
			answers := map[string]*sendAnswer{}
			if c.tool {
				for _, m := range []string{"mout", "m1", "m2"} {
					answers[m] = &sendAnswer{waitReply: true, done: make(chan struct{})}
				}
				p.sendAnswers = answers
			}
			if len(noteNow(t, p)) == 0 {
				t.Fatal("nothing was noted before the stop, so this shows nothing")
			}
			p.stayToSend() // the order of Shutdown
			if c.out {
				p.mu.Lock()
				p.dstate.Pop("mout") // its receipt
				p.mu.Unlock()
			}
			p.drainBeforeStop()
			p.stopping.Store(true)
			p.failQueuedOnStop()
			p.unsentAtStop()
			p.failQueuedOnStop()
			p.failUnconfirmedOnStop()
			p.unsentAtStop()
			if got := readUnsent(t, p); got != nil {
				t.Fatalf("left for the next start: %v", got)
			}
			p.leaving.Store(false)
			p.stopping.Store(false)
			p.unsent = newUnsent(p, dir, "ins_a") // the next start
			for range 3 {
				p.unsent.tryAt = 0
				p.unsentTick()
			}
			time.Sleep(200 * time.Millisecond)
			n := 0
			for _, a := range answers {
				if a.text != "" {
					n++
				}
			}
			if len(heard) != c.heard || n != c.answers {
				t.Fatalf("heard %d times, want %d; %d answers, want %d", len(heard), c.heard, n, c.answers)
			}
		})
	}
}

// One that went out in the stop's seconds without an answer: its drain waits on for up to half a minute. The session hears of
// it, so the note must not have it.
func TestOneStillInHandThatTheSessionHearsOfIsNotToldAgain(t *testing.T) {
	p := queueCell(t)
	p.unsent, p.noteSock = newUnsent(p, t.TempDir(), "ins_a"), "note"
	ln, err := net.Listen("unix", p.Harness()["messagingSocketPath"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	it := &queueItem{mid: "m1", aid: p.byName["alice"], firstT: nowMs(), expMs: nowMs() + 9e5}
	p.inHand = map[string]*queueItem{"alice": it}
	p.dstate.Set("m1", &dstate{to: "alice", peer: "p-x", state: "sent", caps: true, t: mono()})
	p.leaving.Store(true)
	p.stopping.Store(true)
	p.failUnconfirmedOnStop()
	p.unsentAtStop()
	if got := readUnsent(t, p); got != nil || len(p.inHand) != 0 {
		t.Fatalf("left for the next start: %v, in hand %v", got, p.inHand)
	}
}

// "It takes no connection from this cell" asks for the opposite of "send it again": it keeps its own words.
func TestACellThatTakesNoConnectionIsNotOneToSendToAgain(t *testing.T) {
	p, away := queueCell(t), t.TempDir()
	p.unsent, p.sessions = newUnsent(p, t.TempDir(), "ins_a"), away
	for mid, reason := range map[string]string{"m1": "queue_declined", "m2": "queue_ttl"} {
		p.outcome("out", "bob", nil, mid, "expired", reason)
		p.noteEnd("notice-"+mid, false, NoticePrefix+"its own words", "")
	}
	own := map[string]bool{}
	p.unsent.untold.Each(func(mid string, e unsentEnt) { own[mid] = e.Text != "" })
	if !own["m1"] || own["m2"] {
		t.Fatalf("own words: %v", own)
	}
}

// The session ended before its tool or hook took the refusal. The next start empties that folder.
func TestARefusalThatNoHookTookIsNotedAtTheStop(t *testing.T) {
	p, sn := queueCell(t), t.TempDir()
	p.unsent, p.senderDir, p.sessions = newUnsent(p, t.TempDir(), "ins_a"), sn, t.TempDir()
	p.flows, p.senderPend = NewFlowSource(p, "", nil), NewOMap[string, senderPending]()
	const nid = "0f6c1d2e-1111-4222-8333-944455566677"
	p.nativeOut.Set("m1", nid)
	p.notifySender("bob", "denied", "m1", true, true)
	f := filepath.Join(sn, nid+".json")
	if _, err := os.Stat(f); err != nil {
		t.Fatal(err)
	}
	p.leaving.Store(true)
	p.sweepNoticesAfter(0)
	p.stopping.Store(true)
	p.unsentAtStop()
	if got := readUnsent(t, p); !slices.Equal(got, []string{"bob m1"}) {
		t.Fatalf("noted: %v", got)
	}
	if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("its file is still there")
	}
}

// The chat's tool gave up before the answer came: what stood in there is told later, and the refusals that wait in the store
// don't go into it either.
func TestAnAnswerThatNobodyReadsIsKept(t *testing.T) {
	m := newMCPFixture(t, "cursor")
	m.p.unsent = newUnsent(m.p, t.TempDir(), "ins_a")
	m.p.outcome("out", "bob", nil, "m1", "lost", "link_down")
	ans := pyjson.Obj{{K: "msg_id", V: "m1"}, {K: "notice", V: pyjson.Obj{{K: "text", V: NoticePrefix + "may not have arrived"}, {K: "failed", V: false}}}}
	ctx, gone := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodPost, "/v1/send", nil).WithContext(ctx)
	if m.p.answerUnread(r, "bob", ans) {
		t.Fatal("the tool is still there")
	}
	gone()
	if !m.p.answerUnread(r, "bob", ans) {
		t.Fatal("the tool has gone")
	}
	if got := noteNow(t, m.p); !slices.Equal(got, []string{"bob m1 maybe"}) {
		t.Fatalf("noted: %v", got)
	}
	for _, f := range []string{"attach.go", "agy_attach.go", "mcp_attach.go"} { // each way a chat can send
		if b, err := os.ReadFile(f); err != nil || strings.Count(string(b), "if gone := ep.p.answerUnread(") != 1 {
			t.Errorf("%s: %v", f, err)
		}
	}
}
