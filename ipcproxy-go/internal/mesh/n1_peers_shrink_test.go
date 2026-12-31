package mesh

import (
	"strings"
	"testing"
	"time"
)

func seedShrinkPeers(m *Mode, now time.Time, n int) []string {
	iids := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		iid := "ins_" + strings.Repeat("0", 30) + string(rune('a'+i-1)) + "1"
		aid := "I" + strings.Repeat(string(rune('A'+i-1)), 43)
		m.peers[iid] = &PeerRecord{
			MeshID:     m.MeshID,
			InstanceID: iid,
			Aid:        aid,
			Name:       "peer-" + string(rune('a'+i-1)),
			SpkiS256:   strings.Repeat("x", 43),
			Until:      now.Add(10 * time.Minute),
			HasRelay:   true,
		}
		iids = append(iids, iid)
	}
	return iids
}

func TestN1PeersShrinkHeldAfterRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	iids := seedShrinkPeers(m, now, 3)

	// Record a recent restart signal (peers poll cut / status 0).
	m.peersCutAt = now

	calls := 0
	m.testRegDo = func(RequestOpts) RequestResult {
		calls++
		return RequestResult{
			Status: 200,
			JSON:   map[string]any{"full": true, "peers": []any{}, "cursor": "c1"},
		}
	}

	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers(1) error: %v", err)
	}
	m.mu.Lock()
	for _, iid := range iids {
		if m.peers[iid] == nil {
			m.mu.Unlock()
			t.Fatalf("expected peer %s to stay held after restart shrink", iid)
		}
	}
	if m.peersHold == nil || len(m.peersHold.iids) != 3 {
		m.mu.Unlock()
		t.Fatalf("expected peersHold with 3 iids, got %+v", m.peersHold)
	}
	m.mu.Unlock()

	// Second full list (mine > hold.sent) is applied as-is: never held twice in a row.
	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers(2) error: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.peers) != 0 {
		t.Fatalf("expected second full list to drop held peers, still have %d", len(m.peers))
	}
	if m.peersHold != nil {
		t.Fatalf("expected peersHold cleared after second full list")
	}
}

func TestN1PeersShrinkNotHeldWithoutRestartSignal(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	seedShrinkPeers(m, now, 3)

	m.testRegDo = func(RequestOpts) RequestResult {
		return RequestResult{
			Status: 200,
			JSON:   map[string]any{"full": true, "peers": []any{}, "cursor": "c1"},
		}
	}

	// No restart signal (peersCutAt, peersWarmAt, mintGate all inactive).
	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers error: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.peers) != 0 {
		t.Fatalf("expected shrunk full list without restart signal to drop peers at once, got %d", len(m.peers))
	}
	if m.peersHold != nil {
		t.Fatalf("expected no peersHold without restart signal, got %+v", m.peersHold)
	}
}

func TestN1PeersShrinkRevokedDroppedImmediatelyDuringHold(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	iids := seedShrinkPeers(m, now, 3)
	m.peersCutAt = now

	m.testRegDo = func(RequestOpts) RequestResult {
		return RequestResult{
			Status: 200,
			JSON:   map[string]any{"full": true, "peers": []any{}, "cursor": "c1"},
		}
	}

	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers error: %v", err)
	}
	// Revoke iids[1] via verified own revocation list during the hold.
	m.mu.Lock()
	m.lists[m.MeshID] = &RevocationList{
		Aud: m.MeshID,
		Seq: 1,
		Exp: now.Unix() + 600,
		Entries: []RevocationEntry{
			{Kind: "instance", ID: iids[1]},
		},
	}
	m.mu.Unlock()

	m.dropRevokedHeld()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peers[iids[1]] != nil {
		t.Fatalf("expected revoked held peer %s to be dropped immediately", iids[1])
	}
	if m.peers[iids[0]] == nil || m.peers[iids[2]] == nil {
		t.Fatalf("expected non-revoked held peers to remain during hold")
	}
}
