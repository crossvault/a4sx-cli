package mesh

import (
	"container/list"
	"regexp"
	"slices"
	"sync"
	"time"
)

// The limits of §26.8 (MeshConvs in cli/ipc_proxy.py).
const (
	ConvMax         = 4096 // conversations per table
	ConvReplies     = 20   // replies per conversation
	ConvOpenPerPeer = 10
	ConvPerHour     = 60 // replies per hour and cell, across conversations
	convIdle        = time.Hour
	convLife        = 24 * time.Hour
)

var convRe = regexp.MustCompile(`^[0-9A-Za-z]{16,32}$`)

// ConvPeer is the other cell of a conversation: its verified ids, never a name.
type ConvPeer struct{ MeshID, IID string }

type convKey struct {
	peer ConvPeer
	id   string
}

// conv is one conversation. opened and last are times of this proxy's own clock: when it was opened (or first seen) and
// its starter's last message. dropped: taken out of its table for good (over, or its rule is gone), not by its last reply.
type conv struct {
	key          convKey
	opened, last time.Duration
	replies      int
	dropped      bool
	el           *list.Element // nil: not in its table
}

func (c *conv) live(now time.Duration) bool {
	return c.replies < ConvReplies && now-c.last < convIdle && now-c.opened < convLife
}

// convTable holds conversations, the least recently used first.
type convTable struct {
	m map[convKey]*conv
	l list.List
}

func (t *convTable) put(c *conv) {
	if t.m == nil {
		t.m = map[convKey]*conv{}
	}
	t.m[c.key] = c
	c.el = t.l.PushBack(c)
}

func (t *convTable) take(c *conv) {
	if c.el != nil {
		t.l.Remove(c.el)
		delete(t.m, c.key)
		c.el = nil
	}
}

func (t *convTable) all() []*conv {
	out := make([]*conv, 0, len(t.m))
	for e := t.l.Front(); e != nil; e = e.Next() {
		out = append(out, e.Value.(*conv))
	}
	return out
}

// convHours counts replies per cell over the last hour.
type convHours map[ConvPeer][]time.Duration

func (h convHours) count(p ConvPeer, now time.Duration) int {
	q := h[p]
	for len(q) > 0 && now-q[0] >= time.Hour {
		q = q[1:]
	}
	if len(q) == 0 {
		delete(h, p)
	} else {
		h[p] = q
	}
	return len(q)
}

func (h convHours) remove(p ConvPeer, at time.Duration) {
	if i := slices.Index(h[p], at); i >= 0 {
		h[p] = slices.Delete(slices.Clone(h[p]), i, i+1)
	}
}

// MeshConvs is MeshConvs of cli/ipc_proxy.py (§26.8): the conversations of one cell, in memory only (a restart ends every
// one). started: those this cell started, with the replies it accepted; received: those other cells started with it, with
// the replies it sent. Every time comes from this proxy's own monotonic clock; nothing on the wire sets or extends one.
// The zero value is ready to use. Nothing that takes another lock is called while mu is held.
type MeshConvs struct {
	mu       sync.Mutex
	clock    func() time.Duration // tests only: nil is the monotonic clock
	started  convTable
	openTo   map[ConvPeer]*conv // the one conversation this cell has open with a cell
	received convTable
	accepted convHours
	answered convHours
	bare     map[ConvPeer]time.Duration // when a cell's last message came, if that had no conversation id
}

var convStart = time.Now()

func (t *MeshConvs) now() time.Duration {
	if t.openTo == nil {
		t.openTo, t.accepted, t.answered = map[ConvPeer]*conv{}, convHours{}, convHours{}
		t.bare = map[ConvPeer]time.Duration{}
	}
	if t.clock != nil {
		return t.clock()
	}
	return time.Since(convStart)
}

func (t *MeshConvs) endStarted(c *conv, dropped bool) {
	t.started.take(c)
	c.dropped = c.dropped || dropped
	if t.openTo[c.key.peer] == c {
		delete(t.openTo, c.key.peer)
	}
}

func (t *MeshConvs) endReceived(c *conv, dropped bool) {
	t.received.take(c)
	c.dropped = c.dropped || dropped
}

// Start is the id for a new message to p: the open conversation with it, else a new one named by newID. Only the
// starter's own messages extend a conversation.
func (t *MeshConvs) Start(p ConvPeer, newID func() string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	c := t.openTo[p]
	if c != nil && !c.live(now) {
		t.endStarted(c, true)
		c = nil
	}
	if c == nil {
		c = &conv{key: convKey{p, newID()}, opened: now}
		t.started.put(c)
		t.openTo[p] = c
		var mine []*conv
		for _, x := range t.started.all() {
			if x.key.peer == p {
				mine = append(mine, x)
			}
		}
		for _, x := range mine[:max(0, len(mine)-ConvOpenPerPeer)] {
			t.endStarted(x, true)
		}
	}
	c.last = now
	t.started.l.MoveToBack(c.el)
	for len(t.started.m) > ConvMax {
		t.endStarted(t.started.l.Front().Value.(*conv), true)
	}
	return c.key.id
}

func (t *MeshConvs) acceptable(p ConvPeer, id string, now time.Duration) *conv {
	c := t.started.m[convKey{p, id}]
	if c == nil {
		return nil
	}
	if !c.live(now) {
		t.endStarted(c, true)
		return nil
	}
	if t.accepted.count(p, now) >= ConvPerHour {
		return nil
	}
	return c
}

// CanAccept: may a reply from p in the conversation id come in now? Nothing is counted.
func (t *MeshConvs) CanAccept(p ConvPeer, id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.acceptable(p, id, t.now()) != nil
}

// Accept counts a reply from p in the conversation id, one this cell started with exactly that cell; the last one of its
// budget ends it. giveBack takes the count back when the reply wasn't handed over after all (its sender sends it again).
func (t *MeshConvs) Accept(p ConvPeer, id string) (giveBack func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	c := t.acceptable(p, id, now)
	if c == nil {
		return nil, false
	}
	c.replies++
	t.accepted[p] = append(t.accepted[p], now)
	t.started.l.MoveToBack(c.el)
	if c.replies >= ConvReplies {
		t.endStarted(c, false)
	}
	return sync.OnceFunc(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		c.replies--
		t.accepted.remove(p, now)
		if c.el == nil && !c.dropped && c.live(t.now()) {
			t.started.put(c)
			if t.openTo[p] == nil {
				t.openTo[p] = c
			}
			for len(t.started.m) > ConvMax {
				t.endStarted(t.started.l.Front().Value.(*conv), true)
			}
		}
	}), true
}

// Heard is told of every message this cell takes from p: did its last one come without a conversation id? Kept as long as a
// conversation can last, for at most ConvMax cells (the one heard longest ago goes first).
func (t *MeshConvs) Heard(p ConvPeer, hasID bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	delete(t.bare, p)
	if hasID {
		return
	}
	if len(t.bare) >= ConvMax {
		oldest, at := p, now
		for q, x := range t.bare {
			if x <= at {
				oldest, at = q, x
			}
		}
		delete(t.bare, oldest)
	}
	t.bare[p] = now
}

// IsBare: did the last message from p come without a conversation id?
func (t *MeshConvs) IsBare(p ConvPeer) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	at, ok := t.bare[p]
	return ok && now-at < convLife
}

// Seen notes a new message from p in its conversation id: this cell may answer inside it. An ended one with the same id
// starts afresh.
func (t *MeshConvs) Seen(p ConvPeer, id string) {
	if !convRe.MatchString(id) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	k := convKey{p, id}
	c := t.received.m[k]
	if c != nil && !c.live(now) {
		t.endReceived(c, true)
		c = nil
	}
	if c == nil {
		c = &conv{key: k, opened: now}
		t.received.put(c)
	}
	c.last = now
	t.received.l.MoveToBack(c.el)
	var mine []*conv
	for _, x := range t.received.all() {
		if x.key.peer == p && x.live(now) {
			mine = append(mine, x)
		}
	}
	for _, x := range mine[:max(0, len(mine)-ConvOpenPerPeer)] {
		t.endReceived(x, true)
	}
	for len(t.received.m) > ConvMax {
		t.evictReceived()
	}
}

// evictReceived: a full table ends the least recently used conversation of the starter that holds the most of them.
func (t *MeshConvs) evictReceived() {
	n, top := map[ConvPeer]int{}, 0
	for k := range t.received.m {
		n[k.peer]++
		top = max(top, n[k.peer])
	}
	for _, c := range t.received.all() {
		if n[c.key.peer] == top {
			t.endReceived(c, true)
			return
		}
	}
}

func (t *MeshConvs) answerable(p ConvPeer, now time.Duration) *conv {
	var best *conv
	for _, c := range t.received.all() {
		if c.key.peer != p {
			continue
		}
		if !c.live(now) {
			t.endReceived(c, true)
		} else if best == nil || c.last >= best.last {
			best = c
		}
	}
	if best == nil || t.answered.count(p, now) >= ConvPerHour {
		return nil
	}
	return best
}

// CanReply: is there a conversation p started that this cell may answer in now?
func (t *MeshConvs) CanReply(p ConvPeer) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.answerable(p, t.now()) != nil
}

// Reply counts a reply to p and says which conversation it goes in: the most recent open one p started. giveBack takes the
// count back when the reply never left.
func (t *MeshConvs) Reply(p ConvPeer) (id string, giveBack func(), ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	c := t.answerable(p, now)
	if c == nil {
		return "", nil, false
	}
	c.replies++
	t.answered[p] = append(t.answered[p], now)
	t.received.l.MoveToBack(c.el)
	if c.replies >= ConvReplies {
		t.endReceived(c, false)
	}
	return c.key.id, sync.OnceFunc(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		c.replies--
		t.answered.remove(p, now)
		if c.el == nil && !c.dropped && t.received.m[c.key] == nil && c.live(t.now()) {
			t.received.put(c)
			for len(t.received.m) > ConvMax {
				t.evictReceived()
			}
		}
	}), true
}

// Sweep ends every conversation past its time; true when one ended (the harness's peer rows may change).
func (t *MeshConvs) Sweep() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now, ended := t.now(), false
	for _, c := range t.started.all() {
		if !c.live(now) {
			t.endStarted(c, true)
			ended = true
		}
	}
	for _, c := range t.received.all() {
		if !c.live(now) {
			t.endReceived(c, true)
			ended = true
		}
	}
	for p, at := range t.bare {
		if now-at >= convLife {
			delete(t.bare, p)
		}
	}
	for _, h := range []convHours{t.accepted, t.answered} {
		for p := range h {
			h.count(p, now)
		}
	}
	return ended
}

// EndWhere ends the conversations whose reply rule is gone (§26.5), said per table. The two functions must not lock.
func (t *MeshConvs) EndWhere(startedGone, receivedGone func(ConvPeer) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.now()
	for _, c := range t.started.all() {
		if startedGone(c.key.peer) {
			t.endStarted(c, true)
		}
	}
	for _, c := range t.received.all() {
		if receivedGone(c.key.peer) {
			t.endReceived(c, true)
		}
	}
	for p := range t.bare {
		if receivedGone(p) {
			delete(t.bare, p)
		}
	}
}
