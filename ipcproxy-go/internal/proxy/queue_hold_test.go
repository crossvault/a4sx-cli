package proxy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// The Go half of tests/test_ipc_proxy_new_cell_no_link.py: a message to a cell that is linked on demand waits for that
// link a moment. Its sender hears that it waits only when it still does after QueuedNoticeHoldS.

const saidWaits = "«new» isn't connected to this cell right now; your message waits until "

// holdCell is a proxy whose mesh lists «new», which the relay reaches on demand; no link, no route yet. It has no
// session: what it says is in told. tick moves its clock.
type holdCell struct {
	*Proxy
	t   *testing.T
	rec *mesh.PeerRecord
	at  float64
}

var holdAid = "I" + strings.Repeat("N", 43)

func newHoldCell(t *testing.T) *holdCell {
	t.Helper()
	p := queueCell(t)
	p.flows = NewFlowSource(p, "", []any{map[string]any{"from_aid": p.Aid, "to_aid": holdAid, "direction": "both"}})
	c := &holdCell{Proxy: p, t: t, at: 1000, rec: &mesh.PeerRecord{MeshID: "m-test", InstanceID: "ins_new", Aid: holdAid,
		Name: "new", HasRelay: true, Until: time.Now().Add(time.Hour)}}
	p.mesh.Host = p
	setMode(p.mesh, "peers", map[string]*mesh.PeerRecord{"ins_new": c.rec})
	setMode(p.mesh, "relayOnDemand", true)
	setMode(p.mesh, "relayUp", true)
	p.testMono = func() float64 { return c.at }
	p.sessions = t.TempDir()
	return c
}

// waits fails unless exactly mids wait for «new».
func (c *holdCell) waits(what string, mids ...string) {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	got := []string{}
	for _, it := range c.queues["new"] {
		got = append(got, it.mid)
	}
	if !slices.Equal(got, mids) {
		c.t.Fatalf("%s: %q waits, want %q", what, got, mids)
	}
}

func (c *holdCell) told() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []string{}
	for _, n := range c.keptNotices {
		out = append(out, n.text)
	}
	return out
}

func (c *holdCell) tick(s float64) {
	c.at += s
	c.queueDue()
}

// says fails unless exactly these were said, each named by a part of it.
func (c *holdCell) says(what string, want ...string) {
	c.t.Helper()
	got := c.told()
	ok := len(got) == len(want)
	for i := 0; ok && i < len(want); i++ {
		ok = strings.Contains(got[i], want[i])
	}
	if !ok {
		c.t.Fatalf("%s: said %q, want %q", what, got, want)
	}
}

// link gives «new» a route whose other end answers each message with what answer gives.
func (c *holdCell) link(answer func(mid string) (string, string)) *drainPeer {
	d := connect(c.t, c.Proxy, answer)
	c.mu.Lock()
	c.byName["new"] = holdAid
	c.routes[holdAid] = &Route{Name: "new", Origin: "p-x", Link: d.link, Slots: map[string]Slot{"s1": {Launch: "L"}},
		Caps: map[string]bool{"rcpt": true, "ttl": true, DupRcptCap: true}}
	c.mu.Unlock()
	return d
}

func (c *holdCell) unlink() {
	c.mu.Lock()
	delete(c.byName, "new")
	delete(c.routes, holdAid)
	c.mu.Unlock()
}

func TestAMessageThatWaitsForItsLinkIsToldOnlyAfterTheHold(t *testing.T) {
	c := newHoldCell(t)
	c.sendOut("new", "hello", "M1")
	c.waits("queued at once", "M1")
	c.says("at the send")
	c.tick(QueuedNoticeHoldS - 0.5)
	c.says("inside the hold")
	c.tick(1)
	c.says("after it", saidWaits)
	c.tick(1)
	c.tick(QueuedNoticeHoldS)
	c.says("once", saidWaits)
	c.waits("it still waits", "M1")
}

func TestAHeldMessageThatArrivesSaysNothing(t *testing.T) {
	c := newHoldCell(t)
	c.sendOut("new", "hello", "M1")
	c.at += 1
	d := c.link(func(string) (string, string) { return "", "" })
	if due := c.queueDue(); !slices.Equal(due, []string{"new"}) { // the hold keeps the notice back, never the message
		t.Fatalf("due: %q", due)
	}
	c.drainQueue("new")
	c.waits("sent")
	if got := d.taken(); !slices.Equal(got, []string{"M1"}) {
		t.Fatalf("arrived: %q", got)
	}
	c.unlink()
	c.tick(2 * QueuedNoticeHoldS)
	c.says("it arrived")
}

// The send tool of an attached cell: "not confirmed yet" (no answer) while the link comes up, and the notice later, once.
func TestTheToolDoesntCallACellOutOfReachWhileItsLinkComesUp(t *testing.T) {
	old := sendToolWait
	sendToolWait = 50 * time.Millisecond
	t.Cleanup(func() { sendToolWait = old })
	c := newHoldCell(t)
	if a := c.sendForTool("new", "hello", "M1", 0, "", true); a != nil {
		t.Fatalf("%+v", a)
	}
	c.says("at the send")
	c.tick(QueuedNoticeHoldS + 0.5)
	c.says("after the hold", saidWaits)
	c.tick(QueuedNoticeHoldS)
	c.says("once", saidWaits)
}

func TestWhatIsKnownAtOnceIsSaidAtOnce(t *testing.T) {
	for name, set := range map[string]func(c *holdCell){
		"no longer listed":      func(c *holdCell) { c.rec.Until = time.Now().Add(-time.Minute) },
		"not over the relay":    func(c *holdCell) { c.rec.HasRelay = false },
		"no relay on this side": func(c *holdCell) { setMode(c.mesh, "relayUp", false) },
	} {
		t.Run(name, func(t *testing.T) {
			c := newHoldCell(t)
			set(c)
			c.queueOffline("new", holdAid, "hello", "M1", 0, 0, "", false, false, 0, 0)
			c.says("at the send", saidWaits)
			c.tick(2 * QueuedNoticeHoldS)
			c.says("once", saidWaits)
		})
	}
	t.Run("the queue is full", func(t *testing.T) {
		c := newHoldCell(t)
		for i := range mesh.DeliveryQueueDefault {
			c.queueOffline("new", holdAid, "hello", "M"+strings.Repeat("x", i), 0, 0, "", false, false, 0, 0)
		}
		c.says("they fit")
		c.queueOffline("new", holdAid, "hello", "N1", 0, 0, "", false, false, 0, 0)
		c.says("one too many", "not sent: 20 messages for «new» are already waiting")
	})
}

func TestACellThatStopsInsideTheHoldSaysSo(t *testing.T) {
	c := newHoldCell(t)
	c.sendOut("new", "hello", "M1")
	c.tick(QueuedNoticeHoldS - 1)
	c.shutdownDrainMax = 300 * time.Millisecond
	c.testMono = func() float64 { c.at += 1; return c.at } // the hold ends while the cell stops: one notice all the same
	c.drainBeforeStop()
	c.stopping.Store(true)
	c.failQueuedOnStop()
	if c.at < 1000+QueuedNoticeHoldS {
		t.Fatalf("the hold didn't end: %v", c.at)
	}
	c.says("at the stop", strings.SplitN(DeliveryTexts["queue_stopped"], "{p}", 2)[0]+"new")
}

// What the drain puts back keeps the hold: the receiver's answer in its own words, a link that was gone again as before.
func TestAHeldMessageThatComesBackIsStillTold(t *testing.T) {
	for _, tc := range []struct{ nack, detail, says string }{
		{"offline", "not_ready", "«new» answered that it isn't ready yet"},
		{"rate_limited", "", "«new» isn't taking messages right now (rate limited)"},
	} {
		t.Run(tc.nack, func(t *testing.T) {
			c := newHoldCell(t)
			c.sendOut("new", "hello", "M1")
			c.link(func(string) (string, string) { return tc.nack, tc.detail })
			for range 3 { // tried again after 2 and 4 s: the time runs from the first answer
				c.drainQueue("new")
				c.waits("put back", "M1")
				c.says("not yet")
				c.tick(4)
			}
			c.says("after the hold", tc.says)
			c.tick(QueuedNoticeHoldS)
			c.says("once", tc.says)
		})
	}
	t.Run("no link again", func(t *testing.T) {
		c := newHoldCell(t)
		c.sendOut("new", "hello", "M1")
		c.tick(4)
		c.drainQueue("new")
		c.waits("put back", "M1")
		c.tick(5)
		c.says("not yet")
		c.tick(2)
		c.says("after the first hold", saidWaits)
	})
	t.Run("its link lost right after the send", func(t *testing.T) {
		c := newHoldCell(t)
		c.sendOut("new", "hello", "M1")
		c.at += 4
		d := c.link(func(string) (string, string) { return "silent", "" })
		drained := make(chan struct{})
		go func() { defer close(drained); c.drainQueue("new") }()
		eventually(t, "it goes out", func() bool { return len(d.came()) == 1 })
		d.link.alive.Store(false)
		c.sweepLink(d.link, nil)
		<-drained
		c.unlink()
		c.waits("put back", "M1")
		if it := c.queues["new"][0]; !it.race {
			t.Fatalf("not a race: %+v", it)
		}
		c.tick(5)
		c.says("not yet")
		c.tick(2)
		c.says("after the first hold", saidWaits)
		c.tick(QueuedNoticeHoldS)
		c.says("once", saidWaits)
	})
	t.Run("while it is on its way", func(t *testing.T) {
		c := newHoldCell(t)
		c.sendOut("new", "hello", "M1")
		c.draining["new"] = true
		c.tick(QueuedNoticeHoldS + 1)
		c.says("not while the queue drains")
		delete(c.draining, "new")
		c.tick(1)
		c.says("still there", saidWaits)
	})
}
