package mesh

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type capTestHost struct {
	*noticeHost
	mu            sync.Mutex
	waiting       map[string]bool
	onLocalNotice func(key, text string, quiet bool)
}

func (c *capTestHost) HasWaitingFor(peerAid string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waiting[peerAid]
}

func (c *capTestHost) OnMeshLocalNotice(key, text string, quiet bool) {
	c.mu.Lock()
	fn := c.onLocalNotice
	c.mu.Unlock()
	if fn != nil {
		fn(key, text, quiet)
	}
}

func newCapTestMode(t *testing.T, now *time.Time) (*Mode, *capTestHost) {
	t.Helper()
	m, h, _ := authMode(t, *now)
	h.wants = true
	ch := &capTestHost{noticeHost: h, waiting: map[string]bool{}}
	m.Host = ch
	m.testNow = func() time.Time { return *now }
	m.relayOnDemand = true
	m.token = "tok"
	m.tokenMbr = "mbr_test"
	m.tokenExp = time.Now().Unix() + 600
	m.lists[m.MeshID] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	return m, ch
}

// TestRelayLinkCapBackoffDoubles30sTo10MinAndResets verifies #2318 cap backoff:
// 30 s -> 60 s -> 120 s -> 240 s -> 480 s -> 600 s (10 min max) for both relay_link_limit and
// relay_mesh_link_limit, honoring longer Retry-After, emitting a once-per-UTC-day quiet notice,
// and resetting cleanly on explicit RelayDemand or successful dial.
func TestRelayLinkCapBackoffDoubles30sTo10MinAndResets(t *testing.T) {
	for _, code := range RelayLinkCapCodes {
		t.Run(code, func(t *testing.T) {
			now := time.Unix(1797800000, 0).UTC()
			m, ch := newCapTestMode(t, &now)
			rec := relayPausePeer(m, "a")
			m.peers[rec.InstanceID] = rec
			ch.waiting[rec.Aid] = true

			var notices []string
			ch.onLocalNotice = func(key, text string, quiet bool) {
				if quiet {
					notices = append(notices, key+"|"+text)
				}
			}

			m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
				return nil, refusal429(code, nil)
			}

			wantSteps := []time.Duration{
				30 * time.Second,
				60 * time.Second,
				120 * time.Second,
				240 * time.Second,
				480 * time.Second,
				600 * time.Second,
				600 * time.Second,
			}
			for i, want := range wantSteps {
				m.dialSeq(rec)
				got := m.backoff[rec.InstanceID].until.Sub(now)
				if got != want {
					t.Fatalf("step %d: cap backoff = %v, want %v", i+1, got, want)
				}
				if gotCode := m.RelayCapCodeFor(rec.Aid); gotCode != code {
					t.Fatalf("step %d: RelayCapCodeFor = %q, want %q", i+1, gotCode, code)
				}
				if gotCode := m.RelayCapCodeForName(rec.Name); gotCode != code {
					t.Fatalf("step %d: RelayCapCodeForName = %q, want %q", i+1, gotCode, code)
				}
				now = m.backoff[rec.InstanceID].until
			}

			// Quiet local notice emitted once per code per UTC day using MeshTextRelayOnDemand.
			if len(notices) != 1 {
				t.Fatalf("expected 1 quiet notice per UTC day, got %d: %v", len(notices), notices)
			}
			if !strings.Contains(notices[0], "relay-cap:"+code+"|") || !strings.Contains(notices[0], MeshTextRelayCapWhy[code]) {
				t.Fatalf("unexpected quiet notice: %q", notices[0])
			}

			// Explicit RelayDemand clears cap backoff cleanly (rate-limited by relay_demand_every_s)
			// and triggers a dial; gate testDialWS so we observe the cleared state before the new dial
			// finishes, then let it return a 95 s Retry-After refusal and wait for completion cleanly.
			proceed := make(chan struct{})
			dialDone := make(chan struct{}, 1)
			m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
				<-proceed
				select {
				case dialDone <- struct{}{}:
				default:
				}
				return nil, refusal429(code, map[string]any{"retry_after_s": json.Number("95")})
			}
			m.RelayDemand(rec.Aid)
			m.mu.Lock()
			_, stillBackedOff := m.backoff[rec.InstanceID]
			capCount := m.relayLimited[rec.InstanceID]
			m.mu.Unlock()
			if stillBackedOff || capCount != 0 {
				close(proceed)
				t.Fatalf("RelayDemand did not reset cap backoff: stillBackedOff=%v capCount=%d", stillBackedOff, capCount)
			}

			// Retry-After longer than 30 s is honored on first refusal after reset.
			close(proceed)
			select {
			case <-dialDone:
			case <-time.After(5 * time.Second):
				t.Fatal("RelayDemand dial did not run")
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				m.mu.Lock()
				dialing := m.dialing[rec.InstanceID]
				got := m.backoff[rec.InstanceID].until.Sub(now)
				m.mu.Unlock()
				if !dialing {
					if got != 95*time.Second {
						t.Fatalf("Retry-After 95s: got %v, want 95s", got)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("timed out waiting for RelayDemand dialSeq to finish")
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}

// TestRelayLinkCapOnDemandSkipsUnneededPeers verifies that DialWanted does not eagerly dial
// relay-only peers when they are neither pinned, demanded, nor recently active.
func TestRelayLinkCapOnDemandSkipsUnneededPeers(t *testing.T) {
	now := time.Now()
	m, ch := newCapTestMode(t, &now)
	m.keptOpenPause = now.Add(time.Hour) // the account has no room (with room: TestTheLowerIdOpensAndKeepsTheLink)
	rec := relayPausePeer(m, "z")
	rec.InstanceID = "ins_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" // m.IID < rec.InstanceID
	m.peers[rec.InstanceID] = rec

	var mu sync.Mutex
	dials := 0
	dialed := make(chan struct{}, 2)
	m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		select {
		case dialed <- struct{}{}:
		default:
		}
		return nil, refusal429("relay_link_limit", nil)
	}

	// Not pinned, no waiting message, not recently active -> DialWanted must not dial.
	m.DialWanted()
	time.Sleep(40 * time.Millisecond)
	mu.Lock()
	gotIdle := dials
	mu.Unlock()
	if gotIdle != 0 {
		t.Fatalf("unneeded relay-only peer was dialed eagerly (%d dials)", gotIdle)
	}

	// Queue a message -> RelayDemand dials immediately.
	ch.mu.Lock()
	ch.waiting[rec.Aid] = true
	ch.mu.Unlock()
	m.RelayDemand(rec.Aid)
	select {
	case <-dialed:
	case <-time.After(2 * time.Second):
		t.Fatal("demanded relay-only peer was not dialed")
	}
}

// TestRelayLinkCapLongestIdleEvictionAndInFlightProtection verifies that hitting relay_link_limit
// closes the longest-idle relayed link without touching links that have in-flight messages,
// waiting messages, or pins, and retries the dial once.
func TestRelayLinkCapLongestIdleEvictionAndInFlightProtection(t *testing.T) {
	now := time.Unix(1797801000, 0)
	m, ch := newCapTestMode(t, &now)
	m.testSleep = func(time.Duration) bool { return true }

	mkLink := func(c string, idle time.Duration, outbound bool) (*PeerRecord, *MeshLink) {
		rec := relayPausePeer(m, c)
		m.peers[rec.InstanceID] = rec
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
		ml := &MeshLink{
			Peer:     rec.InstanceID,
			MeshID:   m.MeshID,
			Aid:      rec.Aid,
			Name:     rec.Name,
			Kind:     "relay",
			Path:     "relay",
			Conn:     tls.Client(c1, &tls.Config{InsecureSkipVerify: true}),
			Outbound: outbound,
			upAt:     now.Add(-idle),
		}
		ml.alive.Store(true)
		ml.touchActive(now.Add(-idle))
		m.direct[rec.InstanceID] = ml
		return rec, ml
	}

	// P: idle 300s but PINNED -> must NOT be evicted.
	recPin, mlPin := mkLink("p", 300*time.Second, true)
	m.Cfg.RelayPins = []string{recPin.Name}
	// B: idle 240s but IN-FLIGHT -> must NOT be evicted.
	_, mlInFlight := mkLink("b", 240*time.Second, true)
	// W: idle 200s but DEMANDED (waiting message) -> must NOT be evicted.
	recWait, mlWait := mkLink("w", 200*time.Second, true)
	// A: idle 120s, eligible -> MUST be evicted (longest-idle eligible).
	recA, mlA := mkLink("a", 120*time.Second, true)
	// C: idle 90s, eligible but more recent than A -> must stay alive.
	_, mlC := mkLink("c", 90*time.Second, true)
	// R: idle 30s (< 60s RelayLRUIdleS) -> must stay alive.
	_, mlRecent := mkLink("r", 30*time.Second, true)

	// Target peer D to dial.
	recD := relayPausePeer(m, "d")
	m.peers[recD.InstanceID] = recD

	ch.waiting[recWait.Aid] = true
	ch.waiting[recD.Aid] = true
	ch.inFlight = map[*MeshLink]bool{mlInFlight: true}

	attempts := 0
	m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
		attempts++
		if attempts == 1 {
			return nil, refusal429("relay_link_limit", nil)
		}
		// Second attempt after eviction: verify A was closed and return a distinct non-cap error so we stop cleanly.
		return nil, &RelayError{Code: "relay_peer_offline", Status: 404}
	}

	_, code, _ := m.relayDialCode(recD)
	if attempts != 2 || code != "relay_peer_offline" {
		t.Fatalf("expected 2 attempts (1 cap + 1 retry after eviction), got attempts=%d code=%q", attempts, code)
	}
	if mlA.Alive() {
		t.Fatalf("expected longest-idle eligible link A (%s) to be evicted", recA.InstanceID)
	}
	for name, ml := range map[string]*MeshLink{
		"pinned":   mlPin,
		"inFlight": mlInFlight,
		"waiting":  mlWait,
		"newerC":   mlC,
		"recent30": mlRecent,
	} {
		if !ml.Alive() {
			t.Errorf("link %s should NOT have been evicted", name)
		}
	}
}

type rowsHost struct {
	*noticeHost
	asked func()
}

func (h *rowsHost) OnMeshPolicyChanged() { h.asked() }

// The rows of the peers the relay reaches on demand follow the peer list: each answer asks for a pass, once its peers are in.
func TestAPeerListAsksForTheRows(t *testing.T) {
	now := time.Now()
	m, h, _ := authMode(t, now)
	id := "ins_" + strings.Repeat("d", 32)
	rec := map[string]any{"instance_id": id, "mesh_id": m.MeshID, "aid": "I" + strings.Repeat("a", 43), "name": "peer-d",
		"seq": json.Number("1"), "pop_spki_s256": strings.Repeat("A", 43), "candidates": []any{map[string]any{"kind": "relay"}}}
	if !m.recordOK(rec) {
		t.Fatal("the record isn't one")
	}
	m.testRegDo = func(RequestOpts) RequestResult {
		return RequestResult{Status: 200, JSON: map[string]any{"full": true, "peers": []any{rec}, "cursor": "c1"}}
	}
	var rows []string
	m.Host = &rowsHost{h, func() { rows = m.OnDemandPeerNames() }}
	if err := m.pollPeers(0); err != nil || len(rows) != 1 || rows[0] != "peer-d" {
		t.Fatalf("asked with %q (%v)", rows, err)
	}
}
