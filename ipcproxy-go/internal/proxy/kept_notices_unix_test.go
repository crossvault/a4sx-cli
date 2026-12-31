//go:build unix

package proxy

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// The Go half of tests/test_ipc_proxy_kept_notices.py.

// A refusal that comes while no session is found is told once the session is back, once.
func TestRefusalWithoutASessionIsKept(t *testing.T) {
	f := newAttachFixture(t)
	f.p.outbox, f.p.dstate = NewOMap[string, outboxEnt](), NewOMap[string, *dstate]()
	f.p.swept, f.p.nativeOut = NewOMap[string, sweptEnt](), NewOMap[string, string]()
	f.p.senderPend = NewOMap[string, senderPending]()
	f.p.flows = NewFlowSource(f.p, "", nil)
	f.p.noteSock = "note"
	f.p.notifySender("bob", "unknown_sender", "M1", false, true)
	c, br := f.openWatch(t)
	f.p.deliveryTick()
	f.p.deliveryTick()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("the refusal never reached the session: %v", err)
	}
	var m map[string]any
	if json.Unmarshal([]byte(line), &m) != nil || m["type"] != "a4sx.notice" ||
		!strings.Contains(m["text"].(string), "NOT delivered") {
		t.Fatalf("not the refusal: %s", line)
	}
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if line, err := br.ReadString('\n'); err == nil {
		t.Fatalf("told twice: %s", line)
	}
}

// 51 notices without a session: the oldest goes; one that is too old goes too.
func TestKeptNoticesHaveALimitAndAnAge(t *testing.T) {
	p := bareProxy(t)
	p.harnessPid = 999999999
	for i := range KeptNoticesMax + 1 {
		if !p.sayFrom("alice", "text", "n-"+strconv.Itoa(i)) {
			t.Fatal("not kept")
		}
	}
	if len(p.keptNotices) != KeptNoticesMax || p.keptNotices[0].nid != "n-1" {
		t.Fatalf("%d kept, first %q", len(p.keptNotices), p.keptNotices[0].nid)
	}
	p.keptTick()
	if len(p.keptNotices) != KeptNoticesMax {
		t.Fatal("dropped without a session")
	}
	for _, n := range p.keptNotices[:49] {
		n.at -= KeptNoticeS + 1
	}
	p.keptTick()
	if len(p.keptNotices) != 1 || p.keptNotices[0].nid != "n-50" {
		t.Fatalf("%d left", len(p.keptNotices))
	}
}

// A few are written in one pass of the main loop, the rest in the next ones, in their order; one that comes meanwhile
// goes behind them.
func TestKeptNoticesAreWrittenAFewAtATime(t *testing.T) {
	p := bareProxy(t)
	p.noteSock = "note"
	for i := range KeptNoticesMax {
		p.keptNotices = append(p.keptNotices, &keptNotice{to: "alice", text: "text", nid: "n-" + strconv.Itoa(i), at: mono()})
	}
	ln, err := net.Listen("unix", p.Harness()["messagingSocketPath"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var written atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
			written.Add(1)
		}
	}()
	want := KeptNoticesMax
	for pass := 1; len(p.keptNotices) > 0; pass++ {
		p.keptTick()
		if pass == 1 {
			if !p.sayFrom("alice", "text", "late") {
				t.Fatal("not kept")
			}
			want++
		}
		left := max(0, want-pass*KeptNoticesPerTick)
		if len(p.keptNotices) != left || pass > want {
			t.Fatalf("pass %d: %d left, want %d", pass, len(p.keptNotices), left)
		}
		if left > 1 && p.keptNotices[0].nid != "n-"+strconv.Itoa(pass*KeptNoticesPerTick) {
			t.Fatalf("pass %d: next is %s", pass, p.keptNotices[0].nid)
		}
		if left > 0 && p.keptNotices[left-1].nid != "late" {
			t.Fatalf("pass %d: the late one isn't last", pass)
		}
	}
	eventually(t, "all written", func() bool { return int(written.Load()) == want })
	if b, _ := os.ReadFile(p.State + "/proxy.log"); strings.Contains(string(b), "notice_dropped") {
		t.Fatalf("one was dropped: %s", b)
	}
}

// The time limit's text names this cell's session only when it was missing for most of the wait.
func TestTheTimeLimitNamesTheRealCause(t *testing.T) {
	type spell struct {
		on      bool
		seconds float64
	}
	for _, c := range []struct {
		spells []spell
		own    bool
	}{
		{[]spell{{false, 7200}}, true},
		{[]spell{{true, 7200}}, false},
		{[]spell{{true, 7190}, {false, 10}}, false}, // the other cell was away the whole time
		{[]spell{{false, 3500}, {true, 3700}}, false},
		{[]spell{{false, 3700}, {true, 3500}}, true},
		{[]spell{{false, 2000}, {true, 3000}, {false, 2200}}, true},
		{[]spell{{false, 1500}, {true, 4000}, {false, 1700}}, false},
	} {
		p, now := bareProxy(t), 50000.0
		p.testMono = func() float64 { return now }
		p.mesh = &mesh.Mode{Host: p, MeshID: "m-test", Ident: &mesh.Identity{Aid: p.Aid}}
		set := func(on bool) {
			p.presenceMu.Lock()
			p.setPresent(on)
			p.presenceMu.Unlock()
		}
		set(false) // long before the message: that time doesn't count
		now += 9000
		set(c.spells[0].on)
		if !p.queueOffline("alice", p.byName["alice"], "hello", "M1", 0, 0, "", true, false, 0, 0) {
			t.Fatal("not queued")
		}
		it := p.queues["alice"][0]
		for _, s := range c.spells {
			if p.harnessPresent() != s.on {
				set(s.on)
			}
			now += s.seconds
		}
		if p.awayMost(it) != c.own {
			t.Errorf("%v: this cell's own session named: %v", c.spells, !c.own)
		}
		p.harnessPid = 999999999 // nobody to tell: the notice is kept
		p.queueExpired("alice", it)
		if n := len(p.keptNotices); n != 1 || strings.Contains(p.keptNotices[0].text, "this cell's own session") != c.own {
			t.Errorf("%v: %d notices, own session named: %v", c.spells, n, !c.own)
		}
	}
}

// A notice that may have arrived is never written again; one whose writing fails with an error holds up nothing.
func TestAKeptNoticeIsNotRepeatedAndHoldsNothingUp(t *testing.T) {
	keep := func(p *Proxy) {
		p.noteSock = "note"
		p.keptNotices = []*keptNotice{{to: "alice", text: "text", nid: "n-1", at: mono()}, {to: "alice", text: "text", nid: "n-2", at: mono()}}
	}
	ticks := func(p *Proxy) {
		for range 4 {
			p.keptTick()
			for _, n := range p.keptNotices {
				n.next = 0
			}
		}
	}
	p := bareProxy(t)
	keep(p)
	ln, err := net.Listen("unix", p.Harness()["messagingSocketPath"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var written atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			written.Add(1)
			_, _ = c.Read(make([]byte, 1)) // the rest is never read: the writer sees the connection break off
			c.Close()
		}
	}()
	ticks(p)
	if n := written.Load(); n != 2 || len(p.keptNotices) != 0 {
		t.Fatalf("written %d times, want each of the 2 once; %d left", n, len(p.keptNotices))
	}

	p = bareProxy(t)
	keep(p)
	p.mirrors["broken"] = nil // every write ends with an error
	p.keptTick()
	if len(p.keptNotices) != 2 || p.keptNotices[0].tries != 1 {
		t.Fatalf("an error isn't a failed try: %+v", p.keptNotices[0])
	}
	ticks(p)
	ticks(p)
	if len(p.keptNotices) != 0 {
		t.Fatalf("%d left", len(p.keptNotices))
	}
}

// What the text queued_signed_off promises ("You'll be told if it can't be delivered."), in the two ways it can fail
// while the session is away: the time limit runs out, and a refusal after it was sent.
func TestToldWhenBackThatItCouldNotBeDelivered(t *testing.T) {
	for _, c := range []struct {
		name, words string
		fail        func(p *Proxy)
	}{
		{"time limit", "couldn't find this cell's own session in that time", func(p *Proxy) {
			p.sendOut("bob", "hello", "M1")
			if len(p.queues["bob"]) != 1 {
				t.Fatal("not queued")
			}
			p.queues["bob"][0].expMs = 1
		}},
		{"refused", "was NOT delivered", func(p *Proxy) {
			l := newLink(p, "ins_bob", nil, &RegEntry{ProxyID: "ins_bob"})
			p.outbox.Set("M1", outboxEnt{target: "bob", peer: "ins_bob"})
			p.trackSent("M1", "bob", l, true, 0)
			p.oneFrame(l, []byte(`{"v": 1, "op": "nack", "reason": "denied", "msg_id": "M1"}`))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, b := newAttachFixture(t), bareProxy(t)
			b.conf, b.attachEP, b.noteSock = f.p.conf, f.p.attachEP, "note"
			b.attachEP.p = b
			b.byName, b.senderChk = map[string]string{"bob": "Ibob"}, false
			b.mesh = &mesh.Mode{Host: b, MeshID: "m-test", Ident: &mesh.Identity{Aid: b.Aid}}
			b.flows = NewFlowSource(b, "", nil)
			if b.Harness() != nil {
				t.Fatal("a session to start with")
			}
			c.fail(b)
			b.deliveryTick()
			conn, br := f.openWatch(t)
			b.deliveryTick()
			b.deliveryTick()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			line, err := br.ReadString('\n')
			if err == nil && strings.Contains(line, "queued: ") { // told first, in order
				line, err = br.ReadString('\n')
			}
			if err != nil || !strings.Contains(line, c.words) {
				t.Fatalf("never told: %v %q", err, line)
			}
		})
	}
}
