package mesh

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	keptHigh = "ins_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
	keptLow  = "ins_00000000000000000000000000000000"
)

func keptDials(m *Mode, code string) *atomic.Int32 {
	n := &atomic.Int32{}
	m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
		n.Add(1)
		return nil, refusal429(code, nil)
	}
	return n
}

func keptWait(m *Mode) { // the dials that DialWanted started are over
	for i := 0; i < 200; i++ {
		time.Sleep(5 * time.Millisecond)
		m.mu.Lock()
		busy := len(m.dialing) + m.keptOpenDials
		m.mu.Unlock()
		if busy == 0 {
			return
		}
	}
}

// A Go cell of 1.0.7 with the higher id waits for the other side to open the relayed link, and refuses every message
// until then ("isn't a cell this cell can message now"). A cell that opens a link only for a message of its own never
// came: 10 of 10 messages were refused, over ten restarts.
func TestTheLowerIdOpensAndKeepsTheLink(t *testing.T) {
	now := time.Now()
	m, _ := newCapTestMode(t, &now)
	rec := relayPausePeer(m, "z")
	rec.InstanceID = keptHigh
	m.peers[rec.InstanceID] = rec
	n := keptDials(m, "relay_peer_offline")
	m.DialWanted()
	keptWait(m)
	if n.Load() != 1 {
		t.Fatalf("a cell that may wait for us was dialed %d times, want 1", n.Load())
	}

	// the link stays, however long nothing goes over it
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	ml := &MeshLink{Peer: rec.InstanceID, MeshID: m.MeshID, Aid: rec.Aid, Kind: "relay", Path: "relay",
		Conn: tls.Client(c1, &tls.Config{InsecureSkipVerify: true})}
	ml.alive.Store(true)
	ml.touchActive(now.Add(-time.Hour))
	m.mu.Lock()
	m.direct[rec.InstanceID] = ml
	m.mu.Unlock()
	m.reapIdleRelayLinks()
	if !ml.Alive() {
		t.Fatal("an idle link was closed though there is room")
	}
	m.mu.Lock()
	m.keptOpenPause = now.Add(time.Minute)
	m.mu.Unlock()
	m.reapIdleRelayLinks()
	if ml.Alive() {
		t.Fatal("an idle link stays though the account has no room")
	}
}

func TestTheHigherIdWaitsForTheOther(t *testing.T) {
	now := time.Now()
	m, _ := newCapTestMode(t, &now)
	rec := relayPausePeer(m, "a")
	rec.InstanceID = keptLow
	m.peers[rec.InstanceID] = rec
	m.relayUp = true // we can be reached
	n := keptDials(m, "relay_peer_offline")
	m.DialWanted()
	keptWait(m)
	if n.Load() != 0 {
		t.Fatalf("both sides would open the link: %d dials", n.Load())
	}
}

// Without room only messages open links, and nobody is told about a link nobody asked for.
func TestNoRoomStopsTheLinksNobodyAskedFor(t *testing.T) {
	for _, code := range RelayLinkCapCodes {
		t.Run(code, func(t *testing.T) {
			now := time.Now()
			m, ch := newCapTestMode(t, &now)
			said := &atomic.Int32{}
			ch.onLocalNotice = func(string, string, bool) { said.Add(1) }
			rec := relayPausePeer(m, "z")
			rec.InstanceID = keptHigh
			rec.Until = now.Add(24 * time.Hour)
			m.peers[rec.InstanceID] = rec
			n := keptDials(m, code)
			m.DialWanted()
			keptWait(m)
			if n.Load() != 1 || said.Load() != 0 {
				t.Fatalf("%d dials (want 1), %d notices (want none)", n.Load(), said.Load())
			}
			if m.keptOpen(rec) {
				t.Fatal("keeps opening links without room")
			}
			now = now.Add(2 * time.Hour)
			if !m.keptOpen(rec) {
				t.Fatal("it must try again later")
			}
			ch.mu.Lock()
			ch.waiting[rec.Aid] = true
			ch.mu.Unlock()
			m.RelayDemand(rec.Aid)
			keptWait(m)
			if n.Load() < 2 {
				t.Fatal("a message must open its link all the same")
			}
		})
	}
}

// The relay counts the dials of a cell: with many cells in the mesh they don't all go at once.
func TestFewLinksAtATime(t *testing.T) {
	now := time.Now()
	m, _ := newCapTestMode(t, &now)
	for i := 0; i < 12; i++ {
		rec := *relayPausePeer(m, "z")
		rec.InstanceID = keptHigh[:35] + string(rune('a'+i))
		m.peers[rec.InstanceID] = &rec
	}
	var at, most, all atomic.Int32
	m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
		if k := at.Add(1); k > most.Load() {
			most.Store(k)
		}
		time.Sleep(20 * time.Millisecond)
		at.Add(-1)
		all.Add(1)
		return nil, refusal429("relay_peer_offline", nil)
	}
	m.DialWanted()
	for i := 0; i < 400 && all.Load() < 12; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	keptWait(m)
	if all.Load() != 12 || most.Load() > keptOpenAtOnce {
		t.Fatalf("%d of 12 dialed, up to %d at once", all.Load(), most.Load())
	}
}

// Only cells the rules allow, and one that doesn't take the link isn't called again and again.
func TestKeptLinksFollowTheRulesAndTheBackoff(t *testing.T) {
	now := time.Now()
	m, ch := newCapTestMode(t, &now)
	rec := relayPausePeer(m, "z")
	rec.InstanceID = keptHigh
	m.peers[rec.InstanceID] = rec
	n := keptDials(m, "relay_declined")
	ch.wants = false
	m.DialWanted()
	keptWait(m)
	if n.Load() != 0 {
		t.Fatalf("a cell the rules don't allow was dialed %d times", n.Load())
	}
	ch.wants = true
	for i := 0; i < 30; i++ {
		m.DialWanted()
		keptWait(m)
	}
	if n.Load() != 1 {
		t.Fatalf("a cell that declines was dialed %d times at once, want 1", n.Load())
	}
}

// A link that is kept open for hours ends at the next control tick after the rule for it is gone.
func TestAKeptLinkEndsAtTheNextTickAfterItsRuleIsGone(t *testing.T) {
	now := time.Now()
	m, _ := newCapTestMode(t, &now)
	m.lists[m.MeshID].Claims["policy_mode"] = "grants"
	hex, ok := PeerHex(keptLow)
	if !ok {
		t.Fatal("the test's id isn't one")
	}
	rules := &AccessRules{Peers: map[string]int64{hex: GrantLinkBits}}
	m.policy = &PolicyEngine{Mode: "rules", OwnMeshID: m.MeshID, Rules: rules}
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	ml := &MeshLink{Peer: keptLow, MeshID: m.MeshID, Aid: "aid_kept", Kind: "relay", Path: "relay",
		Conn: tls.Client(c1, &tls.Config{InsecureSkipVerify: true})}
	ml.setClaims(&PeerClaims{Aud: m.MeshID, Sub: keptLow, Mbr: "mbr_other", Iat: now.Unix() - 60, Exp: now.Unix() + 600})
	ml.alive.Store(true)
	m.mu.Lock()
	m.direct[keptLow] = ml
	m.mu.Unlock()
	m.recheckLinks()
	if !ml.Alive() {
		t.Fatal("an allowed link was closed")
	}
	delete(rules.Peers, hex)
	m.recheckLinks()
	if ml.Alive() {
		t.Fatal("the link stays open though its rule is gone")
	}
}

// The other end closes our idle link again and again: its account has no room, and the links we keep for nothing may be
// what fills it. Measured by the review: seven cells of a free account held 15 of its 16 links, and the messages of
// the others ran out of time.
func TestNoRoomAtTheOtherEndStopsKeptLinks(t *testing.T) {
	for _, tc := range []struct {
		name        string
		idle, apart time.Duration
		times       int
		code        string
		keeps       bool
	}{
		{"closed once, as by a stop", 2 * time.Minute, 0, 1, "leaving", true},
		{"closed twice", time.Minute, time.Minute, 2, "leaving", false},
		{"two stops, some time apart", 10 * time.Minute, 10 * time.Minute, 2, "leaving", true},
		{"restarted twice while in use", 20 * time.Second, time.Minute, 2, "leaving", true},
		{"lost twice, not closed", time.Minute, time.Minute, 2, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			m, _ := newCapTestMode(t, &now)
			rec := relayPausePeer(m, "z")
			rec.InstanceID = keptHigh
			rec.Until = now.Add(24 * time.Hour)
			m.peers[rec.InstanceID] = rec
			keptDials(m, "relay_peer_offline")
			for i := 0; i < tc.times; i++ {
				ml := &MeshLink{Peer: rec.InstanceID, MeshID: m.MeshID, Aid: rec.Aid, Kind: "relay", Path: "relay", RemoteCode: tc.code}
				ml.touchActive(now)
				now = now.Add(tc.idle)
				m.linkGone(ml)
				keptWait(m)
				if i < tc.times-1 {
					now = now.Add(tc.apart - tc.idle)
				}
			}
			if m.keptOpen(rec) != tc.keeps {
				t.Fatalf("keeps links: %v, want %v", !tc.keeps, tc.keeps)
			}
			if now = now.Add(2 * time.Hour); !m.keptOpen(rec) {
				t.Fatal("it must keep links again later")
			}
		})
	}
}

// A cell that is restarted twice within minutes closes its idle link twice, too, but the registry says that it stopped. A cell
// of 1.0.7 can write to us first only over a kept link, so that mustn't count as "no room".
func TestARestartedCellIsNoLackOfRoom(t *testing.T) {
	for _, first := range []string{"the link closes first", "the record goes first"} {
		t.Run(first, func(t *testing.T) {
			now := time.Now()
			m, _ := newCapTestMode(t, &now)
			id := "ins_" + strings.Repeat("f", 32)
			rec := map[string]any{"instance_id": id, "mesh_id": m.MeshID, "aid": "I" + strings.Repeat("a", 43), "name": "peer-f",
				"seq": json.Number("1"), "pop_spki_s256": strings.Repeat("A", 43), "candidates": []any{map[string]any{"kind": "relay"}}}
			answer := map[string]any{}
			m.testRegDo = func(RequestOpts) RequestResult { return RequestResult{Status: 200, JSON: answer} }
			keptDials(m, "relay_peer_offline")
			says := func(a map[string]any) {
				t.Helper()
				answer = a
				if err := m.pollPeers(0); err != nil {
					t.Fatal(err)
				}
				keptWait(m)
			}
			for i := 0; i < 2; i++ {
				says(map[string]any{"peers": []any{rec}, "removed": []any{}, "cursor": "c1"})
				m.mu.Lock()
				peer := m.peers[id]
				m.mu.Unlock()
				if peer == nil {
					t.Fatal("the test's record wasn't taken")
				}
				ml := &MeshLink{Peer: id, MeshID: m.MeshID, Aid: peer.Aid, Kind: "relay", Path: "relay", RemoteCode: "leaving"}
				ml.touchActive(now)
				now = now.Add(time.Minute)
				gone := map[string]any{"peers": []any{}, "removed": []any{map[string]any{"instance_id": id}}, "cursor": "c2"}
				if first == "the link closes first" {
					m.linkGone(ml)
					keptWait(m)
					says(gone)
				} else {
					says(gone)
					m.linkGone(ml)
					keptWait(m)
				}
			}
			if m.now().Before(m.keptOpenPause) {
				t.Fatal("two restarts count as an account without room")
			}
		})
	}
}
