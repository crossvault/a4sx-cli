package proxy

import (
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// How a backlog leaves the queue once its cell is back (cli/ipc_proxy.py DELIVERY_DRAIN_*): below the receiver's
// per-link limit (burst 10, 60/min), so none is refused for it. What still meets the limit the receiver shares across
// all its links is refused before hand-over and queued again (drainAnswerLocked).
const (
	DeliveryDrainBurst   = 5   // this many at once
	DeliveryDrainGapS    = 1.1 // then one per this
	DeliveryDrainMargin  = 1.1 // paced this much below a limit lower than that
	DeliveryDrainJitterS = 3.0 // a cell that came back: first a random 0..this, so its peers don't all send at once
)

// deliveryDrainAck: a drained message waits this long for the receiver's answer before the next goes. A var for tests.
var deliveryDrainAck = 30 * time.Second

// drainSlot is where the answer to a drained message arrives (under p.mu). result: "" (it is done with: the next one
// may go), "requeue", "requeue_late" (it was reported "not confirmed") or "requeue_race" (first sent at raceMs).
type drainSlot struct {
	done       chan struct{}
	answered   bool
	result     string
	raceMs     int64
	resentOnce bool
	why        string // the refusal it is queued again for: `offline` or `rate_limited`
}

func (s *drainSlot) answer(result string) {
	s.answered, s.result = true, result
	close(s.done)
}

// queueMono is the queue's clock.
func (p *Proxy) queueMono() float64 {
	if p.testMono != nil {
		return p.testMono()
	}
	return mono()
}

// retryWait is the wait before try number tries of a message the receiver couldn't take: 2, 4, 8 ... s.
func retryWait(tries int) float64 {
	return min(DeliveryRetryMaxS, float64(int(1)<<min(tries, 5)))
}

// drainPacing is drain_pacing: a new backlog's pace. The receiver's limits are taken as this proxy's own (the cells of
// a mesh are launched alike).
func (p *Proxy) drainPacing() *Bucket {
	burst := max(1, min(DeliveryDrainBurst, p.rate["burst"]/2, p.rate["total_burst"]))
	perMin := min(60/DeliveryDrainGapS, float64(p.rate["per_min"])/DeliveryDrainMargin,
		float64(p.rate["total_per_min"])/DeliveryDrainMargin)
	return newBucketOn(p.queueMono, burst, perMin)
}

// drainSoon is drain_soon: target is back, its backlog goes after a random wait, started by queueTick. Once per
// backlog: a head already tried or already waiting keeps its time.
func (p *Proxy) drainSoon(target string) {
	wait := rand.Float64() * DeliveryDrainJitterS
	p.mu.Lock()
	q := p.queues[target]
	if len(q) == 0 || p.draining[target] || q[0].tries > 0 || q[0].jit || p.leaving.Load() { // (a stop has no time for it)
		p.mu.Unlock()
		return
	}
	q[0].jit = true
	q[0].nextTry = max(q[0].nextTry, p.queueMono()+wait)
	p.mu.Unlock()
	p.wakeWatch()
	p.Event("drain_jitter", "name", target, "wait_s", math.Round(wait*100)/100)
}

// sentStampLocked is the time (ms) a message is first sent, never the same twice: its place in sending order.
func (p *Proxy) sentStampLocked() int64 {
	p.sentStamp = max(nowMs(), p.sentStamp+1)
	return p.sentStamp
}

// queueInOrderLocked puts a message that was sent before back in its old place in target's queue (p.mu held).
func (p *Proxy) queueInOrderLocked(target string, it *queueItem) {
	q := p.queues[target]
	at := slices.IndexFunc(q, func(x *queueItem) bool { return x.firstT > it.firstT })
	if at < 0 {
		at = len(q)
	}
	p.queues[target] = slices.Insert(q, at, it)
	p.queueBytes += it.size
}

// QueuedNoticeHoldS is QUEUED_NOTICE_HOLD_S: a message to a cell that is linked on demand waits this long before its sender
// hears that it waits. Most often it has gone out by then.
const QueuedNoticeHoldS = 10.0

// holdAgain: a held message is back in the queue. The receiver's answer (why) starts the wait once more, once, and is
// what the notice then says; without one (its link was gone again) the first wait goes on.
func (it *queueItem) holdAgain(until float64, why string, now float64) {
	if why == "" || it.holdKey != "" {
		it.holdUntil = until
	} else {
		it.holdUntil = now + QueuedNoticeHoldS
	}
	switch why {
	case "offline":
		it.holdKey = "requeued"
	case "rate_limited":
		it.holdKey = "requeued_rate_limited"
	}
}

// holdDueLocked takes the held notices of target's queue q whose time has come (p.mu held). While the queue is being
// drained, its first message is about to go, or this cell stops (lastDrain), there is nothing to say yet.
func (p *Proxy) holdDueLocked(target string, q []*queueItem, now float64) (late []heldNotice) {
	if p.draining[target] || p.lastDrain.Load() {
		return nil
	}
	_, live := p.byName[target]
	live = live && p.harnessPresent() // else nothing goes out now (queueDue)
	for i, it := range q {
		key := it.holdKey
		if it.holdUntil == 0 || it.holdUntil > now || (live && key == "" && i == 0) {
			continue
		}
		if live && key == "" {
			key = "queued_behind"
		}
		it.holdUntil = 0 // said once
		late = append(late, heldNotice{target, it, key})
	}
	return late
}

type heldNotice struct {
	target string
	it     *queueItem
	key    string // "": by this cell's state now
}

// queuedTextKeyFor is the text for a message to aid that has to wait, by what is known now.
func (p *Proxy) queuedTextKeyFor(aid string) string {
	key := queuedTextKey(p.localFault(), p.harnessPresent())
	if key == "queued" && p.mesh.RelayDeclines(aid) {
		key = "queued_declined"
	}
	return key
}

// sayHeld is _queued_notice_late: the message still waits. A notice of its own: the send has long returned.
func (p *Proxy) sayHeld(h heldNotice) {
	key := h.key
	if key == "" {
		key = p.queuedTextKeyFor(h.it.aid)
	}
	until := formatExpUTC(h.it.expMs)
	p.tellSender(h.target, h.it.mid, p.deliveryText(key, h.target, map[string]string{"until": until,
		"why": NoticeReasons["rate_limited"]}), false, false, deliveryShort(key, h.target, until, 0))
}

func (p *Proxy) drainSlotFor(mid string) *drainSlot {
	s := &drainSlot{done: make(chan struct{})}
	p.mu.Lock()
	p.drainWaits[mid] = s
	p.mu.Unlock()
	return s
}

// drainWait is _drain_wait: the answer to a drained message, at most deliveryDrainAck later. sent false, or a peer
// that doesn't confirm deliveries: not waited for. The slot goes in the same step as its answer is read: a refusal
// that comes later finds none and is queued again from the message's copy (requeueSent), never by both.
func (p *Proxy) drainWait(mid string, s *drainSlot, sent bool) string {
	p.mu.Lock()
	st, tracked := p.dstate.Get(mid)
	// its link dropped right after the send: it may still arrive over the link that replaces it, so the next one waits
	// for that late answer too (lateFinal)
	_, lost := p.swept.Get(mid)
	wait := sent && !s.answered && (tracked && st.caps || !tracked && lost)
	p.mu.Unlock()
	if wait {
		t := time.NewTimer(deliveryDrainAck)
		defer t.Stop()
		select {
		case <-s.done:
		case <-t.C:
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.drainWaits, mid)
	return s.result
}

// drainAnswerLocked is drain_answer (p.mu held): a receipt (reason "") or a refusal for message mid. True when the
// drain waits for it and queues it again: `offline` (not ready) or `rate_limited`, both before hand-over.
func (p *Proxy) drainAnswerLocked(mid, reason string, late bool) bool {
	s := p.drainWaits[mid]
	if s == nil || s.answered {
		return false
	}
	switch {
	case reason == "offline" && late:
		s.answer("requeue_late")
	case reason == "offline" || reason == "rate_limited":
		s.why = reason
		s.answer("requeue")
	default:
		s.answer("")
		return false
	}
	p.dropCopyLocked(mid)
	return true
}

// raceToDrain is _race_to_drain (#2434): a message lost in a reconnect race goes back to the drain that waits for it
// (it holds the item), never queued twice. False when none waits.
func (p *Proxy) raceToDrainOpt(mid string, resentOnce bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.drainWaits[mid]
	if s == nil || s.answered {
		return false
	}
	s.raceMs = nowMs()
	s.resentOnce = resentOnce
	if c := p.dropCopyLocked(mid); c != nil {
		s.raceMs = c.sentMs
	}
	s.answer("requeue_race")
	return true
}
