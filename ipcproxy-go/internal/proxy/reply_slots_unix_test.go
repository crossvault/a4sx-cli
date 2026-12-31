//go:build unix

package proxy

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// A message that isn't handed over uses up nothing its sender needs to send it again: the same cases as
// tests/test_ipc_proxy_reply_slots.py (a pair whose flow allows replies only).

func replyPair(t *testing.T, slots int) (*Proxy, *Link) {
	p := bareProxy(t)
	aid := p.byName["alice"]
	p.flows = NewFlowSource(p, "", []any{map[string]any{"from_aid": p.Aid, "to_aid": aid, "direction": "one-way", "replies": "allowed"}})
	p.replyCap, p.windowS, p.sup = slots, 3600, &supervisor{gid: goid()}
	p.openWindow(p.Agent, "alice")
	l := newLink(p, "p-x", nil, &RegEntry{ProxyID: "p-x", Aid: aid, Name: "alice"})
	l.bucket = NewBucket(1000, 0)
	return p, l
}

func (p *Proxy) slotsLeft() int {
	if w := p.windows[winKey{p.Agent, "alice"}]; w != nil {
		return w.left
	}
	return 0
}

// comes: the message comes in, and the reason of its refusal ("" when none went back).
func comes(p *Proxy, l *Link, id string) string {
	p.oneFrame(l, []byte(fmt.Sprintf(`{"v": 1, "op": "msg", "msg_id": %q, "body": "hi", "from": {"aid": %q, "name": "alice"},
		"to": {"aid": %q}, "hop": {"count": 1, "path": ["p-x"]}, "origin_proxy": "p-x"}`, id, p.byName["alice"], p.Aid)))
	_, why, _ := strings.Cut(nextFrame(l), `"reason": "`)
	why, _, _ = strings.Cut(why, `"`)
	return why
}

func TestNotReadyTakesNoSlotAndNothingOfTheSharedLimit(t *testing.T) {
	for _, slots := range []int{1, 3} {
		p, l := replyPair(t, slots)
		if err := os.RemoveAll(p.sessions); err != nil { // no session to take it
			t.Fatal(err)
		}
		p.inbound = NewBucket(3, 0)
		l.bucket = NewBucket(10, 0) // the link's own limit, without a refill: it ends a flood
		for i := range 40 {
			want := "offline"
			if i >= 10 {
				want = "rate_limited"
			}
			if got := comes(p, l, "M1"); got != want {
				t.Fatalf("%d slots, message %d: %q, want %q", slots, i, got, want)
			}
		}
		if p.slotsLeft() != slots {
			t.Fatalf("%d slots left, want %d", p.slotsLeft(), slots)
		}
		for i := range 3 {
			if !p.inbound.Take() {
				t.Fatalf("the shared limit was used: only %d left", i)
			}
		}
	}
}

func TestALaterFailureGivesTheSlotBack(t *testing.T) {
	for _, slots := range []int{1, 3} {
		p, l := replyPair(t, slots) // a session, but no mirror can be made here: refused after the slot was taken
		p.inbound = NewBucket(5, 0)
		p.mirrorFail["alice"] = [2]float64{1, mono() + 3600}
		for i := range 6 {
			want := "offline"
			if i == 5 {
				want = "rate_limited" // this one does cost the shared limit
			}
			if got := comes(p, l, "M1"); got != want {
				t.Fatalf("message %d: %q, want %q", i, got, want)
			}
			if p.slotsLeft() != slots {
				t.Fatalf("%d slots left, want %d", p.slotsLeft(), slots)
			}
		}
	}
}

func TestASlotGoesBackOnlyIntoTheSameOpenWindow(t *testing.T) {
	for _, slots := range []int{1, 3} {
		for name, c := range map[string]struct {
			do   func(p *Proxy, k winKey)
			want int
		}{
			"nothing": {func(*Proxy, winKey) {}, slots},
			"tidied away": {func(p *Proxy, k winKey) { // as the main loop does: one that has no slot left stays
				p.tidyWindows()
			}, slots},
			"tidied, then the rule went and came back": {func(p *Proxy, k winKey) {
				p.tidyWindows()
				was := p.flows
				p.flows = NewFlowSource(p, "", nil)
				p.CheckFlows()
				p.flows = was
			}, 0},
			"renewed": {func(p *Proxy, k winKey) {
				p.openWindow(p.Agent, "alice")
				p.useWindow("alice", p.Agent)
			}, slots - 1},
			"its time is over": {func(p *Proxy, k winKey) { p.windows[k].until = 0 }, slots - 1},
			"the rule went": {func(p *Proxy, k winKey) {
				p.flows = NewFlowSource(p, "", nil)
				p.CheckFlows()
				if p.windows[k] != nil {
					t.Fatal("the window is still there")
				}
			}, 0},
		} {
			p, _ := replyPair(t, slots)
			back, ok := p.useWindow("alice", p.Agent)
			if !ok {
				t.Fatal("no slot")
			}
			c.do(p, winKey{p.Agent, "alice"})
			back()
			back() // once only
			if p.slotsLeft() != c.want {
				t.Errorf("%s, %d slots: %d left, want %d", name, slots, p.slotsLeft(), c.want)
			}
			if open := p.windowOpen(p.Agent, "alice"); open != (c.want > 0 && name != "its time is over") {
				t.Errorf("%s, %d slots: open = %v", name, slots, open)
			}
		}
	}
}
