package proxy

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// clock is the queue's clock in these tests: it moves only when a test steps it.
type clock struct {
	mu sync.Mutex
	t  float64
}

func (c *clock) now() float64 { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *clock) step(s float64) { c.mu.Lock(); c.t += s; c.mu.Unlock() }

func pacedCell(t *testing.T) (*Proxy, *clock) {
	p, c := queueCell(t), &clock{t: 5000}
	p.testMono = c.now
	return p, c
}

func takesAll(string) (string, string) { return "", "" }

// tick is one pass of the main loop (queueTick), with the drains it starts run to their end. A drain that a send
// started may begin only now and take over: the pass is repeated until nothing due is left.
func tick(t *testing.T, ps ...*Proxy) {
	t.Helper()
	for _, p := range ps {
		eventually(t, "nothing due is left", func() bool {
			p.mu.Lock()
			busy := p.draining["alice"]
			p.mu.Unlock()
			if busy {
				return false
			}
			for _, name := range p.queueDue() {
				p.drainQueue(name)
			}
			now := p.queueMono()
			p.mu.Lock()
			defer p.mu.Unlock()
			_, live := p.byName["alice"]
			q := p.queues["alice"]
			return !p.draining["alice"] && (!live || len(q) == 0 || q[0].nextTry > now)
		})
	}
}

func head(p *Proxy) queueItem {
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.queues["alice"][0]
}

func cellLog(p *Proxy) string {
	b, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	return string(b)
}

// receiver is the two limits of a receiving proxy (onMsg): one per link, one shared across its links.
type receiver struct{ link, total *Bucket }

func (r receiver) answer(string) (string, string) {
	if r.link.Take() && r.total.Take() {
		return "", ""
	}
	return "rate_limited", ""
}

func newReceiver(c *clock, total *Bucket) receiver {
	return receiver{newBucketOn(c.now, RateDefault["burst"], float64(RateDefault["per_min"])), total}
}

func sharedLimit(c *clock) *Bucket {
	return newBucketOn(c.now, RateDefault["total_burst"], float64(RateDefault["total_per_min"]))
}

func TestABacklogGoesOutAtTheReceiversPace(t *testing.T) {
	p, c := pacedCell(t)
	r := newReceiver(c, sharedLimit(c))
	var at []float64
	d := connect(t, p, func(mid string) (string, string) { at = append(at, c.now()); return r.answer(mid) })
	mids := backlog(t, p, 0, 20)
	p.drainQueue("alice")
	for i := 0; i < 200 && len(queued(p)) > 0; i++ {
		c.step(0.3)
		tick(t, p)
	}
	if got := d.taken(); !slices.Equal(got, mids) || !slices.Equal(d.came(), mids) {
		t.Fatalf("taken %q of %q", got, d.came())
	}
	for i, x := range at {
		if due := 5000 + max(0, float64(i-DeliveryDrainBurst+1)*DeliveryDrainGapS); x < due-0.01 || x > due+0.7 {
			t.Errorf("message %d at %.1f, due at %.1f", i, x-5000, due-5000)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := strings.Count(cellLog(p), `"ev": "dequeued"`); n != 20 || p.queueBytes != 0 || len(p.drainPace) != 0 {
		t.Errorf("%d dequeued, %d bytes and %d paces left", n, p.queueBytes, len(p.drainPace))
	}
}

func TestThePaceStaysBelowLowerLimits(t *testing.T) {
	p := bareProxy(t)
	for _, x := range []struct {
		rate   map[string]int
		burst  float64
		perMin float64
	}{
		{RateDefault, 5, 60 / 1.1},
		{map[string]int{"burst": 6, "per_min": 30, "total_burst": 20, "total_per_min": 120}, 3, 30 / 1.1},
		{map[string]int{"burst": 10, "per_min": 60, "total_burst": 2, "total_per_min": 20}, 2, 20 / 1.1},
		{map[string]int{"burst": 1, "per_min": 60, "total_burst": 20, "total_per_min": 120}, 1, 60 / 1.1},
	} {
		p.rate = x.rate
		if b := p.drainPacing(); b.burst != x.burst || math.Abs(b.perS*60-x.perMin) > 1e-6 {
			t.Errorf("%v: %v at once, %.2f a minute", x.rate, b.burst, b.perS*60)
		}
	}
}

func TestACellThatIsBackGetsItsBacklogAfterARandomWait(t *testing.T) {
	waits := map[float64]bool{}
	for i := 0; i < 20; i++ {
		p, c := pacedCell(t)
		d := connect(t, p, takesAll)
		backlog(t, p, 0, 1)
		p.drainSoon("alice")
		w := head(p).nextTry
		if w < c.now() || w > c.now()+DeliveryDrainJitterS {
			t.Fatalf("waits %.2f s", w-c.now())
		}
		waits[w] = true
		p.drainSoon("alice") // a repeated announcement
		if head(p).nextTry != w {
			t.Fatal("a repeated announcement changed the wait")
		}
		p.sendOut("alice", "live", "M01") // nor does a new message start it early
		p.mu.Lock()
		p.queues["alice"][0].nextTry = c.now() + 1
		p.mu.Unlock()
		tick(t, p)
		if n := len(d.came()); n != 0 {
			t.Fatalf("%d sent before the wait was over", n)
		}
		c.step(DeliveryDrainJitterS)
		tick(t, p)
		if got := d.taken(); !slices.Equal(got, []string{"M00", "M01"}) {
			t.Fatalf("taken %q", got)
		}
		if !strings.Contains(cellLog(p), `"ev": "drain_jitter", "name": "alice", "wait_s": `) {
			t.Fatal("no drain_jitter in the log")
		}
	}
	if len(waits) < 10 {
		t.Errorf("only %d different waits", len(waits))
	}
}

func TestAMessageSentWhileTheQueueEmptiesGoesBehindIt(t *testing.T) {
	p, c := pacedCell(t)
	d := connect(t, p, takesAll)
	mids := backlog(t, p, 0, 8)
	p.drainQueue("alice")
	for _, mid := range []string{"M08", "M09"} {
		p.sendOut("alice", "live", mid)
		mids = append(mids, mid)
	}
	if n := len(d.came()); n != DeliveryDrainBurst {
		t.Fatalf("%d sent at once", n)
	}
	for i := 0; i < 10; i++ {
		c.step(DeliveryDrainGapS)
		tick(t, p)
	}
	if got := d.taken(); !slices.Equal(got, mids) {
		t.Fatalf("taken %q", got)
	}
	p.sendOut("alice", "live", "M10") // nothing waits any more: at once
	eventually(t, "the live message", func() bool { return slices.Contains(d.taken(), "M10") })
}

func TestTheTimeLimitHoldsWhileThePaceWaits(t *testing.T) {
	p, c := pacedCell(t)
	d := connect(t, p, takesAll)
	backlog(t, p, 0, 8)
	p.drainQueue("alice")
	p.mu.Lock()
	p.queues["alice"][0].expMs, p.queues["alice"][1].expMs = nowMs()-1, nowMs()-1
	p.mu.Unlock()
	c.step(DeliveryDrainGapS)
	tick(t, p)
	if e := ended(p); !slices.Equal(e, []string{"M05 expired queue_ttl", "M06 expired queue_ttl"}) {
		t.Errorf("ended: %q", e)
	}
	c.step(DeliveryDrainGapS)
	tick(t, p)
	if got := d.taken(); !slices.Equal(got, []string{"M00", "M01", "M02", "M03", "M04", "M07"}) {
		t.Errorf("taken %q", got)
	}
}

func TestACellThatGoesAwayAgainKeepsTheRestWaiting(t *testing.T) {
	p, c := pacedCell(t)
	d := connect(t, p, takesAll)
	mids := backlog(t, p, 0, 12)
	p.drainQueue("alice")
	d.link.alive.Store(false)
	for i := 0; i < 20; i++ {
		c.step(DeliveryDrainGapS)
		tick(t, p)
	}
	if q := queued(p); !slices.Equal(q, mids[5:]) || len(ended(p)) != 0 {
		t.Fatalf("queued %q, ended %q", q, ended(p))
	}
	if h := head(p); h.tries < 2 || h.tries > 5 { // 22 s: after 2, 4, 8, 16 s, not at every pass
		t.Errorf("%d tries while it was away", h.tries)
	}
	d2 := connect(t, p, takesAll)
	p.drainSoon("alice")
	for i := 0; i < 60; i++ {
		c.step(DeliveryDrainGapS)
		tick(t, p)
	}
	if all := append(d.came(), d2.came()...); !slices.Equal(all, mids) {
		t.Errorf("sent %q", all)
	}
}

// Many cells come back together, each with a backlog for the same receiver: its shared limit refuses some, none is lost.
func TestManyBacklogsForOneReceiverAllArrive(t *testing.T) {
	c := &clock{t: 5000}
	total := sharedLimit(c)
	var ps []*Proxy
	var ds []*drainPeer
	var mids []string
	var mu sync.Mutex
	refused := 0
	for i := 0; i < 12; i++ {
		p := queueCell(t)
		p.testMono = c.now
		r := newReceiver(c, total)
		ds = append(ds, connect(t, p, func(mid string) (string, string) {
			nack, detail := r.answer(mid)
			if nack != "" {
				mu.Lock()
				refused++
				mu.Unlock()
			}
			return nack, detail
		}))
		mids = backlog(t, p, 0, 6)
		p.drainSoon("alice")
		ps = append(ps, p)
	}
	for i := 0; i < 1000; i++ {
		c.step(0.3)
		tick(t, ps...)
		if !slices.ContainsFunc(ps, func(p *Proxy) bool { return len(queued(p)) > 0 }) {
			break
		}
	}
	for i, d := range ds {
		if got := d.taken(); !slices.Equal(got, mids) || len(ended(ps[i])) != 0 {
			t.Errorf("cell %d: taken %q, ended %q", i, got, ended(ps[i]))
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if refused == 0 || refused > 200 {
		t.Errorf("%d refused: the shared limit wasn't met, or there was no backoff", refused)
	}
}

func TestARefusalHoldsUpWhatIsBehindIt(t *testing.T) {
	for _, x := range [][3]string{{"rate_limited", "", `, "reason": "rate_limited"`}, {"offline", "not_ready", ""}} {
		p, c := pacedCell(t)
		tries := 0
		d := connect(t, p, func(mid string) (string, string) {
			if tries++; tries <= 2 {
				p.saveSentCopy(mid, "alice", p.byName["alice"], "hello", nowMs()+60000, 1, true, 0) // as a mesh link keeps it
				return x[0], x[1]
			}
			return "", ""
		})
		backlog(t, p, 0, 3)
		p.drainQueue("alice")
		if h := head(p); h.mid != "M00" || h.tries != 1 || h.nextTry != c.now()+2 {
			t.Fatalf("%s: head %+v", x[0], h)
		}
		if p.dropCopy("M00") != nil {
			t.Fatalf("%s: the queued message still has a copy to send", x[0])
		}
		c.step(1.9)
		tick(t, p)
		if n := len(d.came()); n != 1 {
			t.Fatalf("%s: %d sent before the retry was due", x[0], n)
		}
		c.step(0.2)
		tick(t, p)
		if h := head(p); h.tries != 2 || h.nextTry != c.now()+4 {
			t.Fatalf("%s: head %+v", x[0], h)
		}
		c.step(4)
		tick(t, p)
		if got := d.came(); !slices.Equal(got, []string{"M00", "M00", "M00", "M01", "M02"}) || len(ended(p)) != 0 {
			t.Errorf("%s: sent %q, ended %q", x[0], got, ended(p))
		}
		if log := cellLog(p); !strings.Contains(log, `"ev": "drain_requeued", "peer": "p-x", "msg_id": "M00"`+x[2]+"}") {
			t.Errorf("%s: no drain_requeued", x[0])
		}
	}
}

func TestOtherRefusalsAndLiveOnesStayFinal(t *testing.T) {
	p, _ := pacedCell(t)
	d := connect(t, p, func(mid string) (string, string) {
		return map[string]string{"M00": "denied", "M02": "offline", "L1": "rate_limited"}[mid], ""
	})
	backlog(t, p, 0, 4)
	p.drainQueue("alice")
	p.sendOut("alice", "live", "L1")
	d.answered(t)
	eventually(t, "the live refusal is told", func() bool { return len(ended(p)) == 3 })
	if e := ended(p); !slices.Equal(e, []string{"M00 refused denied", "M02 refused offline", "L1 refused rate_limited"}) {
		t.Errorf("ended: %q", e)
	}
	if got := d.taken(); !slices.Equal(got, []string{"M01", "M03"}) || len(queued(p)) != 0 {
		t.Errorf("taken %q, queued %q", got, queued(p))
	}
}

// drainInBackground starts the drain of a backlog whose first message gets no answer.
func drainInBackground(t *testing.T, p *Proxy, d *drainPeer) (ended chan struct{}) {
	t.Helper()
	ended = make(chan struct{})
	go func() { defer close(ended); p.drainQueue("alice") }()
	eventually(t, "the first message goes out", func() bool { return len(d.came()) == 1 })
	return ended
}

func wait(t *testing.T, ch chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatal("the drain still waits")
	}
}

func silentFirst(mid string) (string, string) {
	if mid == "M00" {
		return "silent", ""
	}
	return "", ""
}

func TestTheNextMessageWaitsForTheAnswer(t *testing.T) {
	p, _ := pacedCell(t)
	d := connect(t, p, silentFirst)
	backlog(t, p, 0, 3)
	ch := drainInBackground(t, p, d)
	time.Sleep(20 * time.Millisecond)
	if n := len(d.came()); n != 1 {
		t.Fatalf("%d sent without an answer to the first", n)
	}
	p.handleMeshNotice(d.link, "gate_refused", "M00") // the other kind of refusal: final, the next one may go
	wait(t, ch)
	if got := d.taken(); !slices.Equal(got, []string{"M01", "M02"}) || !slices.Equal(ended(p), []string{"M00 refused gate_refused"}) {
		t.Errorf("taken %q, ended %q", got, ended(p))
	}
}

// No answer in time: the next one goes. A refusal that comes after that still queues the message again, from its copy.
func TestARateLimitAfterTheDrainStoppedWaiting(t *testing.T) {
	old := deliveryDrainAck
	deliveryDrainAck = 10 * time.Millisecond
	defer func() { deliveryDrainAck = old }()
	p, c := pacedCell(t)
	d := connect(t, p, silentFirst)
	backlog(t, p, 0, 2)
	first := head(p).firstT
	p.drainQueue("alice")
	eventually(t, "the next one is taken", func() bool { return slices.Equal(d.taken(), []string{"M01"}) })
	p.saveSentCopy("M00", "alice", p.byName["alice"], "hello", nowMs()+60000, first, true, 3) // as a mesh link keeps it
	p.onNack(d.link, map[string]any{"msg_id": "M00", "reason": "rate_limited"})
	if q := queued(p); !slices.Equal(q, []string{"M00"}) || len(ended(p)) != 0 {
		t.Fatalf("queued %q, ended %q", q, ended(p))
	}
	if h := head(p); h.tries != 4 || h.nextTry != c.now()+16 {
		t.Errorf("head %+v: its backoff goes on", h)
	}
	if !strings.Contains(cellLog(p), `"ev": "sent_requeued", "peer": "p-x", "msg_id": "M00", "reason": "rate_limited"}`) {
		t.Error("no sent_requeued")
	}
}

// The link closes right after a message went out and another one stays: again over that one, once.
func TestAReconnectRaceGivesTheMessageBackToTheDrain(t *testing.T) {
	p, c := pacedCell(t)
	d := connect(t, p, silentFirst)
	backlog(t, p, 0, 3)
	ch := drainInBackground(t, p, d)
	d2 := connect(t, p, takesAll)
	d.link.alive.Store(false)
	p.sweepLink(d.link, nil)
	wait(t, ch)
	if q := queued(p); !slices.Equal(q, []string{"M00", "M01", "M02"}) || !head(p).race || len(ended(p)) != 0 {
		t.Fatalf("queued %q, ended %q", q, ended(p))
	}
	if left := head(p).expMs - nowMs(); left > int64(DeliveryTTLDefaultS*1000) {
		t.Errorf("its time limit grew: %d ms", left)
	}
	c.step(2)
	tick(t, p)
	if got := d2.came(); !slices.Equal(got, []string{"M00", "M01", "M02"}) {
		t.Errorf("sent %q", got)
	}
}

// The link is gone and the sender was told so; then the refusal comes over the next link.
func TestALateRefusalQueuesTheMessageAgain(t *testing.T) {
	t.Setenv("A4SX_RESEND_UNCONFIRMED", "0")
	for _, x := range []struct{ reason, detail, result string }{
		{"rate_limited", "", "requeue"}, {"offline", "not_ready", "requeue_late"},
	} {
		p, c := pacedCell(t)
		d := connect(t, p, silentFirst)
		backlog(t, p, 0, 2)
		ch := drainInBackground(t, p, d)
		d.link.alive.Store(false)
		p.mu.Lock()
		slot := p.drainWaits["M00"]
		delete(p.links, "p-x")
		p.mu.Unlock()
		p.sweepLink(d.link, nil)
		d2 := connect(t, p, takesAll)
		p.onNack(d2.link, map[string]any{"msg_id": "M00", "reason": x.reason, "detail": x.detail})
		wait(t, ch)
		if slot.result != x.result || !slices.Equal(queued(p), []string{"M00", "M01"}) {
			t.Fatalf("%s: %q, queued %q", x.reason, slot.result, queued(p))
		}
		c.step(2)
		tick(t, p)
		if got := d2.came(); !slices.Equal(got, []string{"M00", "M01"}) {
			t.Errorf("%s: sent %q", x.reason, got)
		}
	}
}

// A reply was counted when it was sent: its tries from the queue don't use up the replies that are left.
func TestTriesFromTheQueueDontSpendTheReplyWindow(t *testing.T) {
	p, c := pacedCell(t)
	p.senderChk = true
	p.flows = NewFlowSource(p, "", []any{map[string]any{"from_aid": p.byName["alice"], "to_aid": p.Aid,
		"direction": "one-way", "replies": "allowed"}})
	if f := p.Flow(p.Agent, "alice"); f != "reply" {
		t.Fatalf("flow %q", f)
	}
	n := 0
	d := connect(t, p, func(string) (string, string) {
		if n++; n < 4 {
			return "rate_limited", ""
		}
		return "", ""
	})
	p.windows[winKey{"alice", p.Agent}] = &window{until: mono() + 600, left: 2}
	backlog(t, p, 0, 1)
	for i := 0; i < 20; i++ {
		tick(t, p)
		c.step(2)
	}
	p.mu.Lock()
	left := p.windows[winKey{"alice", p.Agent}].left
	p.mu.Unlock()
	if left != 2 || !slices.Equal(d.taken(), []string{"M00"}) {
		t.Errorf("%d replies left, taken %q, ended %q", left, d.taken(), ended(p))
	}
}

// Live sends, passes of the main loop and a refusing receiver at the same time (go test -race): each arrives once.
func TestTheQueueUnderLoad(t *testing.T) {
	p, c := pacedCell(t)
	r := newReceiver(c, sharedLimit(c))
	d := connect(t, p, r.answer)
	mids := backlog(t, p, 0, 10)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			p.sendOut("alice", "live", fmt.Sprintf("N%02d", i))
		}
	}()
	for i := 0; i < 8; i++ {
		mids = append(mids, fmt.Sprintf("N%02d", i))
	}
	for i := 0; i < 20; i++ {
		tick(t, p) // the pace holds back half of the backlog: it is never empty while the live ones come
	}
	wg.Wait()
	for i := 0; i < 400 && len(d.taken()) < len(mids); i++ {
		c.step(0.3)
		tick(t, p)
	}
	if got := d.taken(); !slices.Equal(got, mids) || len(ended(p)) != 0 {
		t.Errorf("taken %q, ended %q", got, ended(p))
	}
}

// Refused messages go back to their OLD place, also when an earlier one came back meanwhile (its refusal was late),
// and each keeps the time limit it was queued with, however often it is refused.
func TestARefusedMessageKeepsItsPlaceAndItsTimeLimit(t *testing.T) {
	p, c := pacedCell(t)
	refuse := map[string]int{"M01": 2, "M02": 1}
	limits := map[string]int64{}
	var d *drainPeer
	d = connect(t, p, func(mid string) (string, string) {
		if mid == "M00" && refuse[mid] == 0 {
			refuse[mid]--
			p.mu.Lock()
			p.drainWaits[mid].answer("") // no answer in time: the drain goes on, the refusal comes below
			p.mu.Unlock()
			return "silent", ""
		}
		if mid == "M01" && refuse[mid] == 2 {
			p.onNack(d.link, map[string]any{"msg_id": "M00", "reason": "rate_limited"})
		}
		if refuse[mid] > 0 {
			refuse[mid]--
			return "rate_limited", ""
		}
		return "", ""
	})
	mids := backlog(t, p, 0, 5) // all in the same millisecond or two: the place doesn't depend on that
	p.mu.Lock()
	for i, it := range p.queues["alice"] {
		it.expMs -= int64(i+1) * 1000
		limits[it.mid] = it.expMs
	}
	m0 := *p.queues["alice"][0]
	p.mu.Unlock()
	p.saveSentCopy(m0.mid, "alice", m0.aid, m0.body, m0.expMs, m0.firstT, true, 0) // as a mesh link keeps it
	check := func() {
		t.Helper()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, it := range p.queues["alice"] {
			if it.expMs != limits[it.mid] {
				t.Errorf("%s: its time limit moved by %d ms", it.mid, it.expMs-limits[it.mid])
			}
		}
	}
	p.drainQueue("alice")
	if q := queued(p); !slices.Equal(q, mids) {
		t.Fatalf("queued %q", q)
	}
	check()
	for i := 0; i < 40; i++ {
		c.step(1)
		tick(t, p)
		check()
	}
	if got := d.taken(); !slices.Equal(got, mids) || len(ended(p)) != 0 {
		t.Errorf("taken %q, ended %q", got, ended(p))
	}
}

// A message held at the receiver (for a person or its host) is an answer: the next one goes. Its later news still count.
func TestAHeldMessageLetsTheNextOneGo(t *testing.T) {
	p, _ := pacedCell(t)
	d := connect(t, p, silentFirst)
	backlog(t, p, 0, 2)
	ch := drainInBackground(t, p, d)
	p.onRcpt(d.link, map[string]any{"msg_id": "M00", "status": "held"})
	wait(t, ch)
	p.onRcpt(d.link, map[string]any{"msg_id": "M00", "status": "released"})
	log := cellLog(p)
	for _, st := range []string{"held", "released"} {
		if !strings.Contains(log, `"msg_id": "M00", "status": "`+st+`"`) {
			t.Errorf("no %s for it", st)
		}
	}
	if got := d.taken(); !slices.Equal(got, []string{"M01"}) || len(queued(p)) != 0 || len(ended(p)) != 0 {
		t.Errorf("taken %q, queued %q, ended %q", got, queued(p), ended(p))
	}
}
