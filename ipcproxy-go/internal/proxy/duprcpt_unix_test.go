//go:build unix

package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// #2434, spec v0.12 §28.8 "Reconnect races", as cli/ipc_proxy.py does it: this proxy announces `duprcpt` (it answers
// a duplicate that asks for a receipt with its latest receipt, to the same peer instance only), and a message that
// went out unconfirmed on a link that closed while the pair is still linked over another live link goes again over
// that one, quietly, but only to a peer that lists `duprcpt`; otherwise "lost" as before.

func raceLog(t *testing.T, p *Proxy) string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	return string(b)
}

// raceLink is a live (non-mesh) link to `peer` whose frames land in its queue.
func raceLink(p *Proxy, peer string) *Link {
	return newLink(p, peer, nil, nil)
}

func drainFrames(l *Link) []map[string]any {
	var out []map[string]any
	for {
		select {
		case b := <-l.q:
			v, err := pyjson.Loads([]byte(strings.TrimSpace(string(b))))
			if err == nil {
				if m, ok := v.(map[string]any); ok {
					out = append(out, m)
				}
			}
		default:
			return out
		}
	}
}

// raceSetup: alice's proxy instance p-x; a message to alice went out on `gone` (now down), unconfirmed, with its
// copy kept; `cur` is the pair's other live link. caps: alice's announcement listed duprcpt.
func raceSetup(t *testing.T, dup bool, sentAgoMs int64) (*Proxy, *Link, *Link, string) {
	t.Helper()
	p := bareProxy(t)
	p.mesh = &mesh.Mode{MeshID: "m-test"}
	aidA := p.byName["alice"]
	rt := p.routes[aidA]
	rt.Caps = map[string]bool{"rcpt": true, "ttl": true}
	if dup {
		rt.Caps[DupRcptCap] = true
	}
	gone, cur := raceLink(p, "p-x"), raceLink(p, "p-x")
	gone.alive.Store(false)
	rt.Link = cur
	p.links["p-x"] = cur
	mid := "race-1"
	p.dstate.Set(mid, &dstate{to: "alice", peer: "p-x", link: gone, t: mono(), state: "sent", caps: true,
		wait: RcptWaitS})
	now := nowMs()
	// its own limit far past the race cap (3000 s from the first send), so the cap is what bounds a resend
	p.sentCopy.Set(mid, &sentCopyEnt{to: "alice", aid: aidA, body: "hello", expMs: now + 4*int64(RaceRequeueMaxS*1000), size: 5,
		firstT: now - sentAgoMs, sentMs: now - sentAgoMs})
	return p, gone, cur, mid
}

func TestAnnounceListsDupRcpt(t *testing.T) {
	p := bareProxy(t)
	l := raceLink(p, "p-x")
	p.announce(l, "announce")
	fr := drainFrames(l)
	if len(fr) != 1 {
		t.Fatalf("frames %v", fr)
	}
	v, err := pyjson.Loads([]byte(fr[0]["ann"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	caps, _ := v.(map[string]any)["caps"].([]any)
	got := []string{}
	for _, c := range caps {
		got = append(got, c.(string))
	}
	if strings.Join(got, ",") != "rcpt,ttl,duprcpt" {
		t.Fatalf("caps %v (Python: [*PROXY_CAPS, DUP_RCPT_CAP, ...])", got)
	}
}

func TestAnnouncedDupRcptIsKeptOnTheRoute(t *testing.T) {
	p := bareProxy(t)
	l := raceLink(p, "p-x")
	p.links["p-x"] = l
	p.homes["carol"] = "p-x"
	aidC := "I" + strings.Repeat("C", 43)
	ann := pyjson.Obj{{"v", V}, {"kind", "announce"}, {"aid", aidC}, {"name", "carol"}, {"slot", "s1"},
		{"launch", "L9"}, {"epoch", 1}, {"seq", 1}, {"ttl", 600}, {"issued_at", nowMs()}, {"origin_proxy", "p-x"},
		{"proxy_key", ""}, {"binding", nil}, {"kel_ref", nil},
		{"caps", []any{"rcpt", "ttl", "duprcpt", "rcpt_person", "other"}}}
	p.onAnnounce(l, map[string]any{"v": V, "op": "announce", "ann": pyjson.Canonical(ann), "sig": "",
		"hop": map[string]any{"ttl": 16, "count": 1, "path": []any{"p-x"}}}, "announce")
	p.mu.Lock()
	rt := p.routes[aidC]
	p.mu.Unlock()
	if rt == nil {
		t.Fatalf("no route: %s", raceLog(t, p))
	}
	if !rt.Caps["rcpt"] || !rt.Caps["ttl"] || !rt.Caps[DupRcptCap] || rt.Caps["other"] {
		t.Fatalf("caps %v", rt.Caps)
	}
}

// The peer lists duprcpt and the pair is still linked: queued again (first, quietly), never "lost".
func TestSweepLinkResendsToADupRcptPeerOverTheLiveLink(t *testing.T) {
	p, gone, _, mid := raceSetup(t, true, 1000)
	p.mu.Lock()
	p.swept.Set("other", sweptEnt{"alice", "p-x", mono()})
	p.mu.Unlock()
	p.sweepLink(gone, nil)
	log := raceLog(t, p)
	if strings.Contains(log, `"status": "lost"`) {
		t.Fatalf("reported lost: %s", log)
	}
	// quietly: no "queued"/"requeued" outcome or notice for the sender (sayFrom logs every notice it says)
	if strings.Contains(log, `"msg_id": "`+mid+`", "status": "queued"`) || strings.Contains(log, `"deliv-`+mid) ||
		strings.Contains(log, "requeued") && !strings.Contains(log, "requeued_link_race") {
		t.Fatalf("the resend was told: %s", log)
	}
	if !strings.Contains(log, `"ev": "requeued_link_race", "msg_id": "`+mid+`"`) {
		t.Fatalf("no requeued_link_race: %s", log)
	}
	p.mu.Lock()
	q := p.queues["alice"]
	_, inSwept := p.swept.Get(mid)
	rp, inRace := p.racePeers.Get(mid)
	_, inDstate := p.dstate.Get(mid)
	p.mu.Unlock()
	if len(q) != 1 || q[0].mid != mid || !q[0].race {
		t.Fatalf("queue %v", q)
	}
	if q[0].expMs > nowMs()-1000+int64(RaceRequeueMaxS*1000)+50 || q[0].expMs < nowMs()+int64(RaceRequeueMaxS*1000)-5000 {
		t.Fatalf("a race resend must stay within %v s of its first send: exp %d", RaceRequeueMaxS, q[0].expMs)
	}
	if inSwept || !inRace || rp != [2]string{"alice", "p-x"} || inDstate {
		t.Fatalf("swept %v race %v %v dstate %v", inSwept, inRace, rp, inDstate)
	}
}

// The closed link takes its route with it, and the announcement on the link that stays comes a moment later: what the
// peer said on the closed link still counts, for the same instance.
func TestLinkGoneResendsBeforePeerAnnouncedOnLiveLink(t *testing.T) {
	for _, c := range []struct {
		name  string
		dup   bool
		again bool
	}{
		{"duprcpt", true, true},
		{"no_duprcpt", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, gone, _, mid := raceSetup(t, c.dup, 1000)
			aidA := p.byName["alice"]
			p.routes[aidA].Link = gone
			p.linkGone(gone)
			p.mu.Lock()
			_, hasRoute := p.routes[aidA]
			_, hasName := p.byName["alice"]
			q := p.queues["alice"]
			p.mu.Unlock()
			if hasRoute || hasName {
				t.Fatalf("route not dropped: route=%v name=%v", hasRoute, hasName)
			}
			log := raceLog(t, p)
			if c.again {
				if len(q) != 1 || q[0].mid != mid || !q[0].race {
					t.Fatalf("queue %v", q)
				}
				if strings.Contains(log, `"status": "lost"`) {
					t.Fatalf("reported lost: %s", log)
				}
				if !strings.Contains(log, `"ev": "requeued_link_race", "msg_id": "`+mid+`"`) {
					t.Fatalf("no requeued_link_race: %s", log)
				}
			} else {
				if len(q) != 0 {
					t.Fatalf("resent without duprcpt: queue %v", q)
				}
				if !strings.Contains(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) {
					t.Fatalf("not lost: %s", log)
				}
			}
		})
	}
}

// Same reconnect race on the mesh link-down path (OnMeshLinkDown): dropped routes from the closed mesh link still
// count when sweepLink decides whether to requeue over the remaining live link.
func TestOnMeshLinkDownResendsBeforePeerAnnouncedOnLiveLink(t *testing.T) {
	for _, c := range []struct {
		name  string
		dup   bool
		again bool
	}{
		{"duprcpt", true, true},
		{"no_duprcpt", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, gone, _, mid := raceSetup(t, c.dup, 1000)
			aidA := p.byName["alice"]
			p.routes[aidA].Link = gone
			ml := &mesh.MeshLink{Peer: "p-x"}
			p.meshLinks[ml] = gone
			p.OnMeshLinkDown(ml)
			p.mu.Lock()
			_, hasRoute := p.routes[aidA]
			_, hasName := p.byName["alice"]
			_, hasMeshLink := p.meshLinks[ml]
			q := p.queues["alice"]
			p.mu.Unlock()
			if hasRoute || hasName || hasMeshLink {
				t.Fatalf("route/meshLink not dropped: route=%v name=%v meshLink=%v", hasRoute, hasName, hasMeshLink)
			}
			log := raceLog(t, p)
			if c.again {
				if len(q) != 1 || q[0].mid != mid || !q[0].race {
					t.Fatalf("queue %v", q)
				}
				if strings.Contains(log, `"status": "lost"`) {
					t.Fatalf("reported lost: %s", log)
				}
				if !strings.Contains(log, `"ev": "requeued_link_race", "msg_id": "`+mid+`"`) {
					t.Fatalf("no requeued_link_race: %s", log)
				}
			} else {
				if len(q) != 0 {
					t.Fatalf("resent without duprcpt: queue %v", q)
				}
				if !strings.Contains(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) {
					t.Fatalf("not lost: %s", log)
				}
			}
		})
	}
}

// A peer that doesn't list duprcpt, no other live link, or a first send too long ago: "lost" at once, as before.
func TestSweepLinkReportsLostOtherwise(t *testing.T) {
	for _, c := range []struct {
		name    string
		dup     bool
		ago     int64
		noOther bool
		origin  string
	}{
		{"no_duprcpt", false, 1000, false, ""},
		{"no_other_link", true, 1000, true, ""},
		{"sent_too_long_ago", true, int64(RaceRequeueMaxS*1000) + 1000, false, ""},
		{"route_of_another_instance", true, 1000, false, "p-other"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("A4SX_RESEND_UNCONFIRMED", "0")
			p, gone, cur, mid := raceSetup(t, c.dup, c.ago)
			if c.noOther {
				cur.alive.Store(false)
			}
			if c.origin != "" {
				p.routes[p.byName["alice"]].Origin = c.origin
			}
			p.sweepLink(gone, nil)
			log := raceLog(t, p)
			if !strings.Contains(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) {
				t.Fatalf("not lost: %s", log)
			}
			if strings.Contains(log, "requeued_link_race") || len(p.queues["alice"]) != 0 {
				t.Fatalf("resent: %s", log)
			}
			if _, ok := p.swept.Get(mid); !ok {
				t.Fatal("a lost message stays swept (a late receipt corrects it)")
			}
		})
	}
}

// A race resend that runs out of time in the queue is the honest "lost" (its first copy may have arrived), never
// "expired", and stays correctable (swept) by a later receipt.
func TestARaceResendThatExpiresIsLost(t *testing.T) {
	for _, via := range []string{"queueTick", "drainQueue"} {
		t.Run(via, func(t *testing.T) {
			p := bareProxy(t)
			p.racePeers = NewOMap[string, [2]string]()
			p.racePeers.Set("r-exp", [2]string{"alice", "p-x"})
			p.queues["alice"] = []*queueItem{{mid: "r-exp", expMs: nowMs() - 1, ttlS: 60, size: 1, race: true}}
			if via == "queueTick" {
				p.queueTick()
			} else {
				p.drainQueue("alice")
			}
			log := raceLog(t, p)
			if !strings.Contains(log, `"msg_id": "r-exp", "status": "lost", "reason": "link_down"`) ||
				strings.Contains(log, "queue_ttl") {
				t.Fatalf("%s", log)
			}
			if e, ok := p.swept.Get("r-exp"); !ok || e.to != "alice" || e.peer != "p-x" {
				t.Fatal("not swept")
			}
			if _, ok := p.racePeers.Get("r-exp"); ok {
				t.Fatal("race peer kept")
			}
		})
	}
}

// The receiver's side: a duplicate's latest receipt goes again only to the peer instance the message came from, also
// for one the agent host holds, and nothing when no receipt was said yet.
func TestReplayRcptForOnlyToTheSamePeerInstance(t *testing.T) {
	p := bareProxy(t)
	first := raceLink(p, "p-x")
	first.alive.Store(false)
	p.nativeIn.Set("n1", &rcptEnt{mid: "d-1", link: first, name: "alice", t: mono(), said: map[string]bool{"inbox": true},
		last: &[2]string{"inbox", ""}})
	p.nativeIn.Set("n2", &rcptEnt{mid: "d-2", link: first, name: "alice", t: mono(), said: map[string]bool{}})
	p.hostHold = &HostHold{p: p, held: NewOMap[string, *held]()}
	p.hostHold.held.Set("h1", &held{id: "h1", mid: "d-3", ent: &rcptEnt{mid: "d-3", link: first, name: "alice",
		t: mono(), said: map[string]bool{"held": true}, last: &[2]string{"held", "host"}}})

	other := raceLink(p, "p-y")
	p.replayRcptFor(other, "d-1")
	if fr := drainFrames(other); len(fr) != 0 {
		t.Fatalf("a receipt to another instance: %v", fr)
	}
	same := raceLink(p, "p-x")
	p.replayRcptFor(same, "d-1")
	p.replayRcptFor(same, "d-2") // no receipt said yet: nothing
	p.replayRcptFor(same, "d-3")
	fr := drainFrames(same)
	if len(fr) != 2 || fr[0]["msg_id"] != "d-1" || fr[0]["status"] != "inbox" || fr[1]["msg_id"] != "d-3" ||
		fr[1]["status"] != "held" || fr[1]["detail"] != "host" {
		t.Fatalf("frames %v", fr)
	}
}

// onMsg's duplicate branch (spec §8.2a step 6, §28.8): an id the dedup already holds, asking for a receipt, is dropped
// and answered with its latest receipt over the link it came in on; without `rcpt: true`, nothing.
func TestADuplicateMsgIsAnsweredWithItsLatestReceipt(t *testing.T) {
	p := bareProxy(t)
	aidA := p.byName["alice"]
	first := raceLink(p, "p-x")
	first.alive.Store(false)
	p.nativeIn.Set("n1", &rcptEnt{mid: "dup-1", link: first, name: "alice", t: mono(),
		said: map[string]bool{"inbox": true}, last: &[2]string{"inbox", ""}})
	if !p.dedup.Add("dup-1") {
		t.Fatal("dedup")
	}
	frame := func(rcpt bool) map[string]any {
		fr := map[string]any{"v": V, "op": "msg", "msg_id": "dup-1", "origin_proxy": "p-x",
			"hop": map[string]any{"count": 1, "path": []any{"p-x"}}, "from": map[string]any{"aid": aidA, "name": "alice"},
			"to": map[string]any{"aid": p.Aid}, "body": "again"}
		if rcpt {
			fr["rcpt"] = true
		}
		return fr
	}
	l := raceLink(p, "p-x")
	p.onMsg(l, frame(false), &msgMarks{})
	if fr := drainFrames(l); len(fr) != 0 {
		t.Fatalf("no receipt asked, none sent: %v", fr)
	}
	p.onMsg(l, frame(true), &msgMarks{})
	fr := drainFrames(l)
	if len(fr) != 1 || fr[0]["op"] != "rcpt" || fr[0]["msg_id"] != "dup-1" || fr[0]["status"] != "inbox" {
		t.Fatalf("frames %v\n%s", fr, raceLog(t, p))
	}
	if !strings.Contains(raceLog(t, p), `"ev": "drop", "reason": "duplicate", "msg_id": "dup-1"`) {
		t.Fatal("not dropped as a duplicate")
	}
}

// A receipt replay (replayOneRcpt, also the host hold's replayRcptFor) moves ent.link while sendRcpt reads it on
// another goroutine: both under p.mu (go test -race).
func TestReceiptReplayAndSendRcptDoNotRace(t *testing.T) {
	p := bareProxy(t)
	a, b := raceLink(p, "p-x"), raceLink(p, "p-x")
	ent := &rcptEnt{mid: "rr-1", link: a, name: "alice", t: mono(), said: map[string]bool{}, last: &[2]string{"inbox", ""}}
	p.nativeIn.Set("n1", ent)
	p.hostHold = &HostHold{p: p, held: NewOMap[string, *held]()}
	p.hostHold.held.Set("h1", &held{id: "h1", mid: "rr-1", ent: ent})
	stop := make(chan struct{})
	var drains, work sync.WaitGroup
	for _, l := range []*Link{a, b} {
		drains.Add(1)
		go func(l *Link) {
			defer drains.Done()
			for {
				select {
				case <-l.q:
				case <-stop:
					return
				}
			}
		}(l)
	}
	work.Add(2)
	go func() {
		defer work.Done()
		for i := 0; i < 300; i++ {
			if i%2 == 0 {
				p.replayRcptFor(b, "rr-1")
			} else {
				p.replayOneRcpt(a, ent)
			}
		}
	}()
	go func() {
		defer work.Done()
		for i := 0; i < 300; i++ {
			p.mu.Lock()
			ent.said = map[string]bool{}
			p.mu.Unlock()
			p.sendRcpt(ent, "inbox", "")
		}
	}()
	work.Wait()
	close(stop)
	drains.Wait()
}

// An evicted receipt entry is logged with its peer read under p.mu, while a replay moves ent.link (go test -race).
func TestEvictedReceiptLogAndReplayDoNotRace(t *testing.T) {
	p := bareProxy(t)
	a, b := raceLink(p, "p-x"), raceLink(p, "p-x")
	ents := make([]*rcptEnt, 0, 64)
	for i := 0; i < 64; i++ {
		ents = append(ents, &rcptEnt{mid: fmt.Sprintf("ev-%d", i), link: a, name: "alice", t: mono(),
			said: map[string]bool{}, last: &[2]string{"inbox", ""}})
	}
	stop := make(chan struct{})
	var drains, work sync.WaitGroup
	for _, l := range []*Link{a, b} {
		drains.Add(1)
		go func(l *Link) {
			defer drains.Done()
			for {
				select {
				case <-l.q:
				case <-stop:
					return
				}
			}
		}(l)
	}
	work.Add(1)
	go func() {
		defer work.Done()
		for i := 0; i < 400; i++ {
			l := a
			if i%2 == 0 {
				l = b
			}
			p.replayOneRcpt(l, ents[i%len(ents)])
		}
	}()
	for i := 0; i < RcptTrackMax+400; i++ {
		p.trackNativeIn(fmt.Sprintf("nid-%d", i), ents[i%len(ents)])
	}
	work.Wait()
	close(stop)
	drains.Wait()
	if !strings.Contains(raceLog(t, p), `"ev": "rcpt_untracked"`) {
		t.Fatal("nothing evicted")
	}
}
