package proxy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// drainPeer is the cell «alice» at the other end of a link: it answers each message as a receiver does.
type drainPeer struct {
	p      *Proxy
	link   *Link
	answer func(mid string) (nack, detail string) // "": taken (a receipt); "silent": no answer
	mu     sync.Mutex
	got    []string // taken, in order
	seen   []string // every one that came, in order
}

func queueCell(t *testing.T) *Proxy {
	t.Helper()
	p := bareProxy(t)
	p.harnessOn.Store(true)
	p.mesh = &mesh.Mode{MeshID: "m-test", Ident: &mesh.Identity{Aid: "I" + strings.Repeat("M", 43)}}
	p.routes[p.byName["alice"]].Caps = map[string]bool{"rcpt": true, "ttl": true, DupRcptCap: true}
	return p
}

// connect gives p a live link to alice, whose answers come from answer.
func connect(t *testing.T, p *Proxy, answer func(mid string) (string, string)) *drainPeer {
	t.Helper()
	d := &drainPeer{p: p, link: newLink(p, "p-x", nil, nil), answer: answer}
	p.mu.Lock()
	p.links["p-x"] = d.link
	p.routes[p.byName["alice"]].Link = d.link
	p.mu.Unlock()
	stop, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			case b := <-d.link.q:
				var fr map[string]any
				if json.Unmarshal(b, &fr) != nil || fr["op"] != "msg" {
					continue
				}
				d.take(fr["msg_id"].(string))
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-ended })
	return d
}

func (d *drainPeer) take(mid string) {
	nack, detail := d.answer(mid)
	d.mu.Lock()
	d.seen = append(d.seen, mid)
	if nack == "" {
		d.got = append(d.got, mid)
	}
	d.mu.Unlock()
	switch nack {
	case "":
		d.p.onRcpt(d.link, map[string]any{"msg_id": mid, "status": "inbox"})
	case "silent":
	default:
		d.p.onNack(d.link, map[string]any{"msg_id": mid, "reason": nack, "detail": detail})
	}
}

func (d *drainPeer) taken() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.got)
}

func (d *drainPeer) came() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.seen)
}

func backlog(t *testing.T, p *Proxy, from, to int) (mids []string) {
	t.Helper()
	for i := from; i < to; i++ {
		mid := fmt.Sprintf("M%02d", i)
		if !p.queueOffline("alice", p.byName["alice"], "hello "+mid, mid, 0, 0, "", false, false, 0, 0) {
			t.Fatalf("%s wasn't queued", mid)
		}
		mids = append(mids, mid)
	}
	return mids
}

func queued(p *Proxy) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []string{}
	for _, it := range p.queues["alice"] {
		out = append(out, it.mid)
	}
	return out
}

// ended is every message its sender was told is not delivered: "mid status reason".
func ended(p *Proxy) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []string{}
	for _, r := range p.deliveries {
		if r.Dir == "out" && slices.Contains([]string{"refused", "dropped", "expired", "lost"}, r.Status) {
			out = append(out, fmt.Sprintf("%v %s %s", r.MsgID, r.Status, r.Reason))
		}
	}
	return out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(200 * time.Microsecond) {
		if time.Now().After(end) {
			t.Fatalf("never: %s", what)
		}
	}
}

// answered waits until alice has answered all that went out.
func (d *drainPeer) answered(t *testing.T) {
	t.Helper()
	eventually(t, "every message answered", func() bool {
		d.p.mu.Lock()
		defer d.p.mu.Unlock()
		return len(d.link.q) == 0 && d.p.outbox.Len() == 0
	})
}

// A cell that comes back takes 10 messages at once on a link and refuses more. Its backlog of 20 must not lose any.
func TestABacklogIsNotSentAsOneBurst(t *testing.T) {
	p := queueCell(t)
	room := 10
	d := connect(t, p, func(string) (string, string) {
		if room--; room < 0 {
			return "rate_limited", ""
		}
		return "", ""
	})
	mids := backlog(t, p, 0, 20)
	p.drainQueue("alice")
	d.answered(t)
	if e := ended(p); len(e) != 0 {
		t.Errorf("not delivered: %q", e)
	}
	if all := append(d.taken(), queued(p)...); !slices.Equal(all, mids) {
		t.Errorf("taken, then still queued: %q", all)
	}
	if n := len(d.came()); n > 10 {
		t.Errorf("%d messages at once", n)
	}
}

// What the receiver refuses for its rate limit (before hand-over) waits in the queue again, first.
func TestARateLimitedMessageFromTheQueueIsQueuedAgain(t *testing.T) {
	p := queueCell(t)
	d := connect(t, p, func(mid string) (string, string) {
		if mid > "M01" {
			return "rate_limited", ""
		}
		return "", ""
	})
	backlog(t, p, 0, 4)
	p.drainQueue("alice")
	d.answered(t)
	if e := ended(p); len(e) != 0 {
		t.Errorf("not delivered: %q", e)
	}
	if q := queued(p); !slices.Equal(q, []string{"M02", "M03"}) {
		t.Errorf("still queued: %q", q)
	}
	if c := d.came(); !slices.Equal(c, []string{"M00", "M01", "M02"}) {
		t.Errorf("sent: %q, want none after the refused one", c)
	}
}
