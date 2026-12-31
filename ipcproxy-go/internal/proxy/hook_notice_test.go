package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// A notice at the send (queued, or not kept) is handed to the SendMessage hook as it would be said, as Python's _tell
// does: the whole text, which has room there. Only one the hook doesn't take in time is said: the same text, with its
// short form for a chat that shows one short line.
func TestANoticeAtTheSendGoesToTheHook(t *testing.T) {
	p := queueCell(t)
	p.harnessPid, p.senderDir = 999999999, t.TempDir()
	const nid = "01234567-89ab-cdef-0123-456789abcdef"
	p.nativeOut.Set("M1", nid)
	p.queueOffline("alice", p.byName["alice"], "hello", "M1", 0, 0, "queued", false, false, 0, 0)
	raw, err := os.ReadFile(filepath.Join(p.senderDir, nid+".json"))
	if err != nil || len(p.keptNotices) != 0 {
		t.Fatalf("not handed to the hook: %v, %d said", err, len(p.keptNotices))
	}
	var doc struct{ Text string }
	until := formatExpUTC(p.queues["alice"][0].expMs)
	want := NoticePrefix + p.deliveryText("queued", "alice", map[string]string{"until": until}) +
		"\n[a4sx msg " + Marker("M1") + "]"
	if json.Unmarshal(raw, &doc) != nil || doc.Text != want || harness.HcNormalise(want) != want {
		t.Fatalf("%s\nwant %q", raw, want)
	}
	v, _ := p.senderPend.Pop(nid)
	v.t -= SenderHookWaitS
	p.senderPend.Set(nid, v)
	p.sweepSenderNotices()
	short := deliveryShort("queued", "alice", until, 0)
	if len(p.keptNotices) != 1 || p.keptNotices[0].text != want || p.keptNotices[0].short != short || short == "" {
		t.Fatalf("%d said after the wait, short form %q", len(p.keptNotices), short)
	}
}

// The hook reports a send as failed when its message is neither delivered nor kept, and never a kept one: `failed`
// stands in the notice where Python's notify_sender and _tell write it.
func TestOnlyARefusedSendIsMarkedFailedForTheHook(t *testing.T) {
	const nid = "01234567-89ab-cdef-0123-456789abcdef"
	send := func(key string) func(p *Proxy) {
		return func(p *Proxy) {
			p.queueOffline("alice", p.byName["alice"], "hello", "M1", 0, 0, key, false, false, 0, 0)
		}
	}
	for _, c := range []struct {
		name   string
		do     func(p *Proxy)
		failed bool
	}{
		{"refused", func(p *Proxy) { p.notifySender("alice", "offline", "M1", true, true) }, true},
		{"too much for one cell", func(p *Proxy) {
			for i := range p.mesh.Delivery().QueueMax {
				p.queueOffline("alice", p.byName["alice"], "x", "K"+strconv.Itoa(i), 0, 0, "queued", true, false, 0, 0)
			}
			send("")(p)
		}, true},
		{"too much for all cells", func(p *Proxy) { p.queueBytes = DeliveryQueueBytesMax; send("")(p) }, true},
		{"queued", send("queued"), false},
		{"queued_behind", send("queued_behind"), false},
		{"queued_signed_off", send("queued_signed_off"), false},
		{"queued_auth_failed", send("queued_auth_failed"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := queueCell(t)
			p.harnessPid, p.senderDir = 999999999, t.TempDir()
			p.nativeOut.Set("M1", nid)
			c.do(p)
			raw, err := os.ReadFile(filepath.Join(p.senderDir, nid+".json"))
			var doc map[string]any
			if err != nil || json.Unmarshal(raw, &doc) != nil {
				t.Fatalf("no notice for the hook: %v %s", err, raw)
			}
			if got, ok := doc["failed"]; ok != c.failed || (ok && got != true) {
				t.Fatalf("failed %v (written: %v), want %v: %s", got, ok, c.failed, raw)
			}
		})
	}
}

// Whether the writer is this cell's own session is looked up at each send. A look that breaks is repeated once. When that one
// breaks too, nothing is proven, so nothing goes out; but its sender hears it, instead of a `mirror_error` in the log alone.
// (Python: test_a_look_that_breaks_twice_takes_nothing_and_its_sender_hears_it)
func TestALookThatBreaksTwiceTakesNothingAndItsSenderHearsIt(t *testing.T) {
	works, left := selfOrDescendant, 0 // how many looks still break
	defer func() { selfOrDescendant = works }()
	selfOrDescendant = func(pid, root int) bool {
		if left > 0 {
			left--
			panic("the look")
		}
		return works(pid, root)
	}
	for name, c := range map[string]struct{ breaks, repair func(p *Proxy) }{
		"the parents": {func(*Proxy) { left = 2 }, func(*Proxy) {}},
		"the session": { // for good: also when the receipt is to be handed to it
			func(p *Proxy) {
				p.conf["harness"], p.attachEP = AttachHarness, &attachEndpoint{p: p, watchers: map[string]*attachWatcher{"s": nil}}
			},
			func(p *Proxy) { p.conf["harness"], p.attachEP = nil, nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := queueCell(t)
			p.harnessPid, p.senderDir = os.Getpid(), t.TempDir()
			write := func(typ, nid string, pid int) { // as the mirror's process reports it
				p.mirrorLine("alice", nil, []byte(pyjson.Dumps(pyjson.Obj{{K: "peer_pid", V: pid}, {K: "data", V: pyjson.Dumps(
					pyjson.Obj{{K: "type", V: typ}, {K: "msg_id", V: nid}, {K: "message", V: pyjson.Obj{{K: "content",
						V: "<cross-session-message from=\"uds:/x\" from-name=\"n\" from-mode=\"prompting\">\nhi\n</cross-session-message>"}}}})}})))
			}
			waiting := func() int { // a queue that is being sent puts itself in order beside the test
				p.mu.Lock()
				defer p.mu.Unlock()
				return len(p.queues["alice"])
			}
			said := func(nid string) string {
				raw, _ := os.ReadFile(filepath.Join(p.senderDir, nid+".json"))
				return string(raw)
			}
			left = 1
			write("user", "01234567-89ab-cdef-0123-456789abcde1", os.Getpid())
			if waiting() != 1 || left != 0 {
				t.Fatalf("one look that breaks: %d taken", waiting())
			}
			before := len(p.deliveries)
			c.breaks(p)
			write("control", "01234567-89ab-cdef-0123-456789abcde2", os.Getpid()) // no message: nobody waits for a word
			if len(p.deliveries) != before || said("01234567-89ab-cdef-0123-456789abcde2") != "" {
				t.Errorf("a control frame got an answer: %+v", p.deliveries)
			}
			const nid = "01234567-89ab-cdef-0123-456789abcdef"
			c.breaks(p)
			write("user", nid, os.Getpid())
			if waiting() != 1 {
				t.Fatal("taken without a proof")
			}
			if !pipeLogHas(t, p, "drop", "reason", "mirror_error:Exception", "name", "alice", "pid", os.Getpid()) {
				t.Error("not in the log")
			}
			if n := len(p.deliveries); n == before || p.deliveries[n-1].Status != "refused" || p.deliveries[n-1].Reason != "session_check_failed" {
				t.Errorf("deliveries: %+v", p.deliveries)
			}
			var doc struct {
				Text   string
				Failed bool
			}
			want := NoticePrefix + "not sent to «alice»: a4sx couldn't find out whether it came from this cell's own Claude Code session, " +
				"so it didn't send it. Fix: send it again. "
			if json.Unmarshal([]byte(said(nid)), &doc) != nil || !strings.HasPrefix(doc.Text, want) || !doc.Failed {
				t.Errorf("the sender hears %q\nwant %q", said(nid), want)
			}
			v, _ := p.senderPend.Pop(nid) // the hook doesn't take it in time: not said in this session either, it may not be its own
			v.t -= SenderHookWaitS
			p.senderPend.Set(nid, v)
			p.sweepSenderNotices()
			if seen := said("seen"); strings.Contains(seen, nid) || len(p.keptNotices) != 0 {
				t.Errorf("an unproven writer counts as this session: seen %s, said there %d", seen, len(p.keptNotices))
			}
			c.repair(p)
			write("user", "01234567-89ab-cdef-0123-456789abcde3", os.Getpid())
			if waiting() != 2 {
				t.Error("the next one isn't taken")
			}
			left = 1 // the second look decides like the first
			write("user", "01234567-89ab-cdef-0123-456789abcde4", 1)
			if n := len(p.deliveries); waiting() != 2 || p.deliveries[n-1].Reason != "not_this_session" {
				t.Errorf("another process: %d taken, %+v", waiting(), p.deliveries[n-1])
			}
		})
	}
}
