package mesh

import (
	"testing"
	"time"
)

// A blocked cell is there and refuses the link. Before, a4sx called it offline, and every new message to it started the
// quick dials again until the relay stopped this cell's links to everybody.
func TestADeclinedPeerIsNotOffline(t *testing.T) {
	now, code := time.Now(), "relay_declined"
	m, _ := relayPauseMode(t, &now, func(string) *RelayError { return &RelayError{Status: 409, Code: code} })
	a := relayPausePeer(m, "a")
	m.peers[a.InstanceID] = a
	m.dialSeq(a)
	if m.RelayDeclines(a.Aid) {
		t.Fatal("one refusal is said of a cell that has just started, too")
	}
	m.dialSeq(a)
	if !m.RelayDeclines(a.Aid) {
		t.Fatal("refused twice, and not said")
	}
	if m.RelayDeclines("someone-else") || m.RelayDeclines("") {
		t.Fatal("said of another cell")
	}
	now = now.Add(relayDeclinedKeep)
	if m.RelayDeclines(a.Aid) {
		t.Fatal("said long after the last answer")
	}
	m.dialSeq(a)
	code = "relay_peer_offline"
	m.dialSeq(a)
	if m.RelayDeclines(a.Aid) {
		t.Fatal("the relay's last word was that it is offline")
	}
}

// The messages of a chatty cell: one every 10 s for ten minutes, to a cell that never takes the link.
func TestNewMessagesDontStartTheQuickDialsAgain(t *testing.T) {
	for _, code := range []string{"relay_declined", "relay_peer_offline"} {
		start := time.Now()
		now := start
		m, paths := relayPauseMode(t, &now, func(string) *RelayError { return &RelayError{Status: 409, Code: code} })
		a := relayPausePeer(m, "a")
		a.HasRelay = true
		m.peers[a.InstanceID] = a
		demand := func() { // RelayDemand without its dial: this test dials itself, in its own time
			tok := m.token
			m.token = ""
			m.RelayDemand(a.Aid)
			m.token = tok
		}
		worst, minute, last := 0, 0, 0
		for now.Sub(start) < 10*time.Minute {
			if s := int(now.Sub(start).Seconds()); s%10 == 0 {
				demand()
			}
			if !now.Before(m.backoff[a.InstanceID].until) {
				m.dialSeq(a)
			}
			now = now.Add(time.Second)
			if m := int(now.Sub(start).Minutes()); m != minute {
				if minute > 0 {
					worst = max(worst, len(*paths)-last)
				}
				minute, last = m, len(*paths)
			}
		}
		if worst == 0 || worst > 3 {
			t.Errorf("%s: %d dials in a minute after the first, want 1 to 3 (the relay allows 6 for a pair)", code, worst)
		}
		t.Logf("%s: %d dials in 10 minutes, at most %d in one minute after the first", code, len(*paths), worst)
	}
}

// Only a peer that the relay can link us with, and hasn't just refused more than once, is a message away.
func TestOnDemandReach(t *testing.T) {
	for _, code := range []string{"relay_declined", "relay_peer_offline"} {
		now := time.Now()
		m, _ := relayPauseMode(t, &now, func(string) *RelayError { return &RelayError{Status: 409, Code: code} })
		a := relayPausePeer(m, "a")
		m.peers[a.InstanceID] = a
		want := func(what string, reach bool) {
			t.Helper()
			if m.OnDemandReach(a.Aid) != reach {
				t.Fatalf("%s, %s: %v", code, what, !reach)
			}
		}
		m.relayUp = true
		want("not linked on demand", false)
		m.relayOnDemand = true
		want("listed", true)
		if m.OnDemandReach("") || m.OnDemandReach("someone-else") {
			t.Fatal("said of another cell")
		}
		m.noteRelayNo(a.InstanceID, code)
		want("refused once", true)
		m.noteRelayNo(a.InstanceID, code)
		want("refused twice", false)
		now = now.Add(relayDeclinedKeep)
		want("long after the last answer", true)
		m.relayUp = false
		want("our relay is down", false)
		ml := &MeshLink{Peer: a.InstanceID, MeshID: m.MeshID, Aid: a.Aid}
		ml.alive.Store(true)
		m.direct[a.InstanceID] = ml
		want("its link is up, its route on the way", true)
		delete(m.direct, a.InstanceID)
		m.relayUp, a.Until = true, time.Now().Add(-time.Minute)
		want("no longer listed", false)
		a.Until = time.Now().Add(time.Hour)
		b := *a
		b.InstanceID = "ins_other"
		m.peers[b.InstanceID] = &b
		want("two of them", false)
		delete(m.peers, b.InstanceID)
		m.Host.(*noticeHost).wants = false
		want("not wanted by the rules here", false)
	}
}
