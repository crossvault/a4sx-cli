//go:build unix

package proxy

import (
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

func resendSetup(t *testing.T, dup bool) (*Proxy, *Link, string) {
	t.Helper()
	p := bareProxy(t)
	p.mesh = &mesh.Mode{MeshID: "m-test", Ident: &mesh.Identity{Aid: p.Aid}, IID: p.ID}
	p.away.Store(&awayTime{off: false})
	p.harnessOn.Store(true)
	aidA := p.byName["alice"]
	rt := p.routes[aidA]
	rt.Caps = map[string]bool{"rcpt": true, "ttl": true}
	if dup {
		rt.Caps[DupRcptCap] = true
	}
	l := raceLink(p, "p-x")
	rt.Link = l
	p.links["p-x"] = l
	return p, l, aidA
}

func sendMeshMsg(p *Proxy, aid, target, body, mid string) {
	p.sendOut(target, body, mid)
	p.saveSentCopy(mid, target, aid, body, nowMs()+600_000, 0, false, 0)
}

func dropLinkWithRoutes(p *Proxy, l *Link) {
	l.alive.Store(false)
	p.mu.Lock()
	if p.links[l.Peer] == l {
		delete(p.links, l.Peer)
	}
	dropped := map[string]*Route{}
	for aid, rt := range p.routes {
		if rt.Link == l {
			delete(p.byName, rt.Name)
			delete(p.routes, aid)
			dropped[rt.Name] = rt
		}
	}
	p.mu.Unlock()
	p.sweepLink(l, dropped)
}

func restoreLink(p *Proxy, aid string, dup bool) *Link {
	l := raceLink(p, "p-x")
	caps := map[string]bool{"rcpt": true, "ttl": true}
	if dup {
		caps[DupRcptCap] = true
	}
	p.mu.Lock()
	p.links["p-x"] = l
	p.byName["alice"] = aid
	p.routes[aid] = &Route{
		Name:   "alice",
		Origin: "p-x",
		Link:   l,
		Caps:   caps,
		Slots:  map[string]Slot{"s1": {Launch: "L1"}},
	}
	p.mu.Unlock()
	return l
}

// 1. Lost in the freeze/drop window -> delivered once when receiver returns (and OFF behaves as today).
func TestResendUnconfirmedLostInDropWindowDeliveredOnceOnReturn(t *testing.T) {
	t.Run("default_on", func(t *testing.T) {
		t.Setenv("A4SX_RESEND_UNCONFIRMED", "")
		p, l1, aid := resendSetup(t, true)
		mid := "resend-drop-1"
		sendMeshMsg(p, aid, "alice", "hello across drop", mid)
		if fr := drainFrames(l1); len(fr) != 1 || fr[0]["msg_id"] != mid {
			t.Fatalf("initial send frames: %v", fr)
		}

		// Link drops before any receipt arrives (no other live link)
		dropLinkWithRoutes(p, l1)
		log := raceLog(t, p)
		if strings.Contains(log, `"status": "lost"`) {
			t.Fatalf("premature lost notice: %s", log)
		}
		p.mu.Lock()
		q := p.queues["alice"]
		_, inSwept := p.swept.Get(mid)
		p.mu.Unlock()
		if len(q) != 1 || q[0].mid != mid || !q[0].race || !q[0].resentOnce {
			t.Fatalf("expected single requeued item with race+resentOnce, got %+v", q)
		}
		if inSwept {
			t.Fatalf("should not be in swept while queued for resend")
		}

		// Receiver returns on l2; drain resends exact same msg_id once and confirms it
		l2 := restoreLink(p, aid, true)
		done := make(chan struct{})
		go func() {
			p.drainQueue("alice")
			close(done)
		}()
		// Wait for the resent frame on l2, then answer with inbox + delivered receipts
		var resent map[string]any
		for {
			fr := drainFrames(l2)
			for _, f := range fr {
				if f["op"] == "msg" {
					resent = f
				}
			}
			if resent != nil {
				break
			}
		}
		if resent["msg_id"] != mid {
			t.Fatalf("expected same msg_id %q, got %v", mid, resent["msg_id"])
		}
		p.onRcpt(l2, map[string]any{"v": V, "op": "rcpt", "msg_id": mid, "status": "inbox"})
		p.onRcpt(l2, map[string]any{"v": V, "op": "rcpt", "msg_id": mid, "status": "released"})
		<-done

		log = raceLog(t, p)
		if strings.Contains(log, `"status": "lost"`) {
			t.Fatalf("unexpected lost after confirmed resend: %s", log)
		}
		if !strings.Contains(log, `"msg_id": "`+mid+`", "status": "released"`) {
			t.Fatalf("missing released outcome: %s", log)
		}
		p.mu.Lock()
		qLen := len(p.queues["alice"])
		p.mu.Unlock()
		if qLen != 0 {
			t.Fatalf("queue not empty after delivery: %d", qLen)
		}
	})

	t.Run("explicit_off", func(t *testing.T) {
		t.Setenv("A4SX_RESEND_UNCONFIRMED", "0")
		p, l1, _ := resendSetup(t, true)
		mid := "resend-off-1"
		sendMeshMsg(p, p.byName["alice"], "alice", "hello default off", mid)
		dropLinkWithRoutes(p, l1)

		log := raceLog(t, p)
		if !strings.Contains(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) {
			t.Fatalf("expected immediate lost when switch OFF: %s", log)
		}
		p.mu.Lock()
		qLen := len(p.queues["alice"])
		p.mu.Unlock()
		if qLen != 0 {
			t.Fatalf("must not requeue when switch OFF: %d", qLen)
		}
	})
}

// 2. Receiver had it already -> NOT shown twice (duprcpt replays last receipt, inbox count == 1).
func TestResendUnconfirmedReceiverAlreadyHadItNotShownTwice(t *testing.T) {
	t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
	sender, l1, aid := resendSetup(t, true)
	receiver := bareProxy(t)
	receiver.flows = NewFlowSource(receiver, "", nil)
	mid := "resend-dup-1"
	sendMeshMsg(sender, aid, "alice", "already received", mid)
	_ = drainFrames(l1)

	// Receiver already received mid on old link (inbox count == 1), but receipt was lost in drop
	inboxCount := 0
	if !receiver.dedup.Add(mid) {
		t.Fatal("dedup first add failed")
	}
	inboxCount++
	oldRecvLink := raceLink(receiver, sender.ID)
	oldRecvLink.alive.Store(false)
	receiver.mu.Lock()
	receiver.nativeIn.Set("n1", &rcptEnt{
		mid: mid, link: oldRecvLink, name: "bob", t: mono(),
		said: map[string]bool{"inbox": true}, last: &[2]string{"inbox", ""},
	})
	receiver.mu.Unlock()

	// Link drops before receipt reaches sender
	dropLinkWithRoutes(sender, l1)
	if strings.Contains(raceLog(t, sender), `"status": "lost"`) {
		t.Fatalf("premature lost")
	}
	sender.mu.Lock()
	qLen := len(sender.queues["alice"])
	sender.mu.Unlock()
	if qLen != 1 {
		t.Fatalf("expected 1 requeued item, got %d", qLen)
	}

	// Receiver returns; sender resends mid; receiver dedups + replays receipt via duprcpt
	l2Sender := restoreLink(sender, aid, true)
	l2Recv := raceLink(receiver, sender.ID)
	done := make(chan struct{})
	go func() {
		sender.drainQueue("alice")
		close(done)
	}()
	var resent map[string]any
	for {
		for _, f := range drainFrames(l2Sender) {
			if f["op"] == "msg" {
				resent = f
			}
		}
		if resent != nil {
			break
		}
	}
	if receiver.dedup.Add(resent["msg_id"].(string)) {
		inboxCount++
	} else {
		receiver.replayRcptFor(l2Recv, resent["msg_id"].(string))
	}
	replayed := drainFrames(l2Recv)
	if len(replayed) != 1 || replayed[0]["op"] != "rcpt" || replayed[0]["status"] != "inbox" {
		t.Fatalf("expected 1 replayed inbox receipt, got %v", replayed)
	}
	sender.onRcpt(l2Sender, replayed[0])
	<-done

	if inboxCount != 1 {
		t.Fatalf("receiver inbox count = %d, want 1", inboxCount)
	}
	log := raceLog(t, sender)
	if strings.Contains(log, `"status": "lost"`) {
		t.Fatalf("unexpected lost: %s", log)
	}
	if strings.Count(log, `"msg_id": "`+mid+`", "status": "inbox"`) != 1 {
		t.Fatalf("expected exactly 1 inbox confirmation: %s", log)
	}
}

// 3. Receiver WITHOUT duprcpt -> behaves as today (no resend, "Not confirmed" immediately).
func TestResendUnconfirmedWithoutDupRcptBehavesAsToday(t *testing.T) {
	t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
	p, l1, _ := resendSetup(t, false)
	mid := "resend-nodup-1"
	sendMeshMsg(p, p.byName["alice"], "alice", "hello old peer", mid)
	dropLinkWithRoutes(p, l1)

	log := raceLog(t, p)
	if !strings.Contains(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) {
		t.Fatalf("expected immediate lost without duprcpt: %s", log)
	}
	p.mu.Lock()
	qLen := len(p.queues["alice"])
	p.mu.Unlock()
	if qLen != 0 {
		t.Fatalf("must not requeue without duprcpt: %d", qLen)
	}
}

// 4. Time limit (TTL) passed before receiver returns -> expires cleanly ("Not confirmed" ONCE).
func TestResendUnconfirmedTTLExpiredBeforeReturn(t *testing.T) {
	t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
	p, l1, aid := resendSetup(t, true)
	mid := "resend-ttl-1"
	sendMeshMsg(p, aid, "alice", "hello ttl", mid)
	dropLinkWithRoutes(p, l1)

	if strings.Contains(raceLog(t, p), `"status": "lost"`) {
		t.Fatalf("premature lost before TTL")
	}

	// Expire before receiver returns
	p.mu.Lock()
	if len(p.queues["alice"]) != 1 {
		p.mu.Unlock()
		t.Fatalf("expected 1 requeued item, got %d", len(p.queues["alice"]))
	}
	p.queues["alice"][0].expMs = nowMs() - 1000
	p.mu.Unlock()
	p.queueDue()

	log := raceLog(t, p)
	if strings.Count(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) != 1 {
		t.Fatalf("expected lost ONCE on TTL expiry: %s", log)
	}
	if strings.Contains(log, `"status": "expired"`) {
		t.Fatalf("must say lost (not confirmed), not expired: %s", log)
	}

	// Receiver returns -> nothing resent
	l2 := restoreLink(p, aid, true)
	p.drainQueue("alice")
	if fr := drainFrames(l2); len(fr) != 0 {
		t.Fatalf("must not resend after TTL expiry: %v", fr)
	}
}

// 5. Order against newer messages: resent message stays ahead of newer offline-queued messages.
func TestResendUnconfirmedOrderAgainstNewerMessages(t *testing.T) {
	t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
	p, l1, aid := resendSetup(t, true)
	sendMeshMsg(p, aid, "alice", "first before drop", "M-ord-1")
	_ = drainFrames(l1)
	dropLinkWithRoutes(p, l1)

	if !p.queueOffline("alice", aid, "second after drop", "M-ord-2", 0, 0, "", false, false, 0, 0) {
		t.Fatal("queueOffline M-ord-2 failed")
	}
	p.mu.Lock()
	gotQ := []string{p.queues["alice"][0].mid, p.queues["alice"][1].mid}
	p.mu.Unlock()
	if !slices.Equal(gotQ, []string{"M-ord-1", "M-ord-2"}) {
		t.Fatalf("queue order = %v, want [M-ord-1 M-ord-2]", gotQ)
	}

	// Drain on return: M-ord-1 must be sent ahead of M-ord-2
	l2 := restoreLink(p, aid, true)
	done := make(chan struct{})
	go func() {
		p.drainQueue("alice")
		close(done)
	}()
	var sentOrder []string
	for len(sentOrder) < 2 {
		for _, f := range drainFrames(l2) {
			if f["op"] == "msg" {
				id := f["msg_id"].(string)
				sentOrder = append(sentOrder, id)
				p.onRcpt(l2, map[string]any{"v": V, "op": "rcpt", "msg_id": id, "status": "inbox"})
			}
		}
	}
	<-done
	if !slices.Equal(sentOrder, []string{"M-ord-1", "M-ord-2"}) {
		t.Fatalf("drain send order = %v, want [M-ord-1 M-ord-2]", sentOrder)
	}

	// Also verify chronological order when M2 was already queued before sweepLink runs
	p2, l3, aid2 := resendSetup(t, true)
	sendMeshMsg(p2, aid2, "alice", "first", "M-pre-1")
	if !p2.queueOffline("alice", aid2, "second", "M-pre-2", 0, 0, "", false, false, 0, 0) {
		t.Fatal("queueOffline M-pre-2 failed")
	}
	dropLinkWithRoutes(p2, l3)
	p2.mu.Lock()
	gotPre := []string{p2.queues["alice"][0].mid, p2.queues["alice"][1].mid}
	p2.mu.Unlock()
	if !slices.Equal(gotPre, []string{"M-pre-1", "M-pre-2"}) {
		t.Fatalf("pre-queued order = %v, want [M-pre-1 M-pre-2]", gotPre)
	}
}

// 6. At-most-once resend (2nd link drop emits "Not confirmed" once) & never after ANY receipt.
func TestResendUnconfirmedAtMostOnceAndNeverAfterReceipt(t *testing.T) {
	t.Run("at_most_once", func(t *testing.T) {
		t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
		p, l1, aid := resendSetup(t, true)
		mid := "resend-once-1"
		sendMeshMsg(p, aid, "alice", "only once", mid)
		_ = drainFrames(l1)

		// 1st drop -> requeued once with resentOnce=true
		dropLinkWithRoutes(p, l1)
		p.mu.Lock()
		q := p.queues["alice"]
		p.mu.Unlock()
		if len(q) != 1 || q[0].mid != mid || !q[0].race || !q[0].resentOnce {
			t.Fatalf("expected 1 item with race=true, got %+v", q)
		}

		// Receiver returns -> drain resends mid, then 2nd link drop occurs before any receipt
		l2 := restoreLink(p, aid, true)
		done := make(chan struct{})
		go func() {
			p.drainQueue("alice")
			close(done)
		}()
		for {
			found := false
			for _, f := range drainFrames(l2) {
				if f["op"] == "msg" && f["msg_id"] == mid {
					found = true
				}
			}
			if found {
				break
			}
		}
		p.mu.Lock()
		st, okSt := p.dstate.Get(mid)
		p.mu.Unlock()
		if !okSt || !st.resentOnce {
			t.Fatalf("expected dstate with resentOnce=true during resend (%v, %+v)", okSt, st)
		}

		// 2nd drop -> must NOT requeue again, must emit lost ONCE
		dropLinkWithRoutes(p, l2)
		// Unblock drainWait (it's waiting for ack on mid)
		p.mu.Lock()
		if s := p.drainWaits[mid]; s != nil {
			s.answer("")
		}
		p.mu.Unlock()
		<-done

		p.mu.Lock()
		qLen := len(p.queues["alice"])
		p.mu.Unlock()
		if qLen != 0 {
			t.Fatalf("must not requeue on 2nd drop: %d", qLen)
		}
		log := raceLog(t, p)
		if strings.Count(log, `"msg_id": "`+mid+`", "status": "lost", "reason": "link_down"`) != 1 {
			t.Fatalf("expected lost ONCE on 2nd drop: %s", log)
		}
	})

	t.Run("never_after_receipt", func(t *testing.T) {
		t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
		for _, status := range []string{"inbox", "held"} {
			p, l1, _ := resendSetup(t, true)
			mid := "resend-rcpt-" + status
			sendMeshMsg(p, p.byName["alice"], "alice", "already confirmed", mid)
			p.onRcpt(l1, map[string]any{"v": V, "op": "rcpt", "msg_id": mid, "status": status})
			dropLinkWithRoutes(p, l1)
			p.mu.Lock()
			qLen := len(p.queues["alice"])
			p.mu.Unlock()
			if qLen != 0 {
				t.Fatalf("status=%s: must not requeue after receipt: %d", status, qLen)
			}
			if strings.Contains(raceLog(t, p), `"status": "lost"`) {
				t.Fatalf("status=%s: must not report lost after receipt", status)
			}
		}
	})
}
