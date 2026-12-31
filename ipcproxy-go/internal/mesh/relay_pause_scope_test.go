package mesh

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// relayPauseMode is a mode whose own list offers the relay and whose relay dials end with what refuse says for a peer.
func relayPauseMode(t *testing.T, now *time.Time, refuse func(path string) *RelayError) (*Mode, *[]string) {
	t.Helper()
	m, _, _ := authMode(t, *now)
	m.relayOnDemand = false
	m.testNow = func() time.Time { return *now }
	m.lists[m.MeshID] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	paths := &[]string{}
	m.testDialWS = func(_, path string, _ map[string]string, _ time.Duration) (*WSConn, error) {
		m.mu.Lock()
		*paths = append(*paths, path)
		m.mu.Unlock()
		return nil, refuse(path)
	}
	return m, paths
}

func relayPausePeer(m *Mode, c string) *PeerRecord {
	iid := "ins_"
	for len(iid) < 36 {
		iid += c
	}
	return &PeerRecord{MeshID: m.MeshID, InstanceID: iid, Aid: "I" + c, Name: "peer-" + c, HasRelay: true,
		Until: time.Now().Add(time.Hour)}
}

func refusal429(code string, details map[string]any) *RelayError {
	if details == nil {
		details = map[string]any{}
	}
	return &RelayError{Code: code, Status: http.StatusTooManyRequests, Envelope: code != "http_429", Details: details}
}

// A refusal that is about one peer holds up that peer only; the relay's rate limit, and a 429 that doesn't say why,
// hold up every relayed dial.
func TestRelayPauseOnlyForTheSharedRateLimit(t *testing.T) {
	for _, tc := range []struct {
		code   string
		paused bool
	}{
		{"rate_limited", true},
		{"http_429", true},
		{"relay_peer_quota", false},
		{"relay_quota_exceeded", false},
		{"relay_link_limit", false},
	} {
		t.Run(tc.code, func(t *testing.T) {
			now := time.Now()
			m, paths := relayPauseMode(t, &now, func(string) *RelayError { return refusal429(tc.code, nil) })
			a, b := relayPausePeer(m, "a"), relayPausePeer(m, "b")
			m.dialSeq(a)
			if got := m.relayRateLimitUntil.After(now); got != tc.paused {
				t.Fatalf("all relayed dials paused = %v, want %v", got, tc.paused)
			}
			m.dialSeq(b)
			want := 2
			if tc.paused {
				want = 1
			}
			if len(*paths) != want {
				t.Fatalf("%d dials reached the relay, want %d: %v", len(*paths), want, *paths)
			}
		})
	}
}

// The refused peer has its own back-off: 15, 30, then 60 s, and DialWanted (every tick) leaves it alone meanwhile.
func TestRelayRefusedPeerHasItsOwnBackoff(t *testing.T) {
	now := time.Now()
	m, paths := relayPauseMode(t, &now, func(string) *RelayError { return refusal429("relay_peer_quota", nil) })
	a := relayPausePeer(m, "a")
	m.peers[a.InstanceID] = a
	m.tokenIat, m.tokenExp = now.Unix()-10, now.Unix()+600
	if why := m.OwnOK(); why != "" {
		t.Fatalf("this mode wouldn't dial at all: %s", why)
	}
	for i, want := range []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second, 60 * time.Second} {
		m.dialSeq(a)
		if got := m.backoff[a.InstanceID].until.Sub(now); got != want {
			t.Fatalf("back-off after refusal %d = %v, want %v", i+1, got, want)
		}
	}
	before := len(*paths)
	for i := 0; i < 20; i++ {
		m.DialWanted()
		m.mu.Lock()
		busy := m.dialing[a.InstanceID]
		m.mu.Unlock()
		if busy {
			t.Fatal("DialWanted dialled a peer inside its back-off")
		}
	}
	if len(*paths) != before {
		t.Fatalf("%d dials inside the back-off", len(*paths)-before)
	}
	// the back-off is what held it: without it the same call dials
	m.mu.Lock()
	delete(m.backoff, a.InstanceID)
	m.mu.Unlock()
	m.DialWanted()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		m.mu.Lock()
		n, busy := len(*paths), m.dialing[a.InstanceID]
		m.mu.Unlock()
		if n == before+1 && !busy {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("no dial without a back-off: %d, want %d", n, before+1)
		}
	}
}

// A refusal's own Retry-After counts for its peer, up to 300 s, and for nobody else.
func TestRelayRefusedPeerKeepsItsRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		say  string
		want time.Duration
	}{{"3", 15 * time.Second}, {"90", 90 * time.Second}, {"99999", 300 * time.Second}} {
		now := time.Now()
		m, _ := relayPauseMode(t, &now, func(string) *RelayError {
			return refusal429("relay_peer_quota", map[string]any{"retry_after_s": json.Number(tc.say)})
		})
		a := relayPausePeer(m, "a")
		m.dialSeq(a)
		if got := m.backoff[a.InstanceID].until.Sub(now); got != tc.want {
			t.Errorf("Retry-After %s: back-off %v, want %v", tc.say, got, tc.want)
		}
		if m.relayRateLimitUntil.After(now) {
			t.Errorf("Retry-After %s of one peer paused all", tc.say)
		}
	}
}

// Dials already under way when the pause begins are refused too. They belong to that pause: it stays 15 s, and the next
// one is 30 s, not 60. A longer Retry-After among them still counts, up to 300 s.
func TestRelayPauseCountsOncePerPause(t *testing.T) {
	now := time.Now()
	const n = 11
	say := map[string]any{}
	all := make(chan struct{})
	var m *Mode
	arrived := 0
	m, _ = relayPauseMode(t, &now, func(string) *RelayError {
		m.mu.Lock()
		arrived++
		if arrived == n {
			close(all)
		}
		m.mu.Unlock()
		<-all
		return refusal429("rate_limited", say)
	})
	burst := func() {
		t.Helper()
		done := make(chan struct{})
		for i := 0; i < n; i++ {
			go func() { m.relayDial(relayPausePeer(m, string(rune('a'+i)))); done <- struct{}{} }()
		}
		for i := 0; i < n; i++ {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("a dial didn't come back")
			}
		}
	}
	for i, want := range []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second, 60 * time.Second} {
		arrived, all = 0, make(chan struct{})
		burst()
		if got := m.relayRateLimitUntil.Sub(now); got != want {
			t.Fatalf("pause %d with %d dials under way = %v, want %v", i+1, n, got, want)
		}
		now = m.relayRateLimitUntil
	}
	say = map[string]any{"retry_after_s": json.Number("99999")}
	arrived, all = 0, make(chan struct{})
	burst()
	if got := m.relayRateLimitUntil.Sub(now); got != 300*time.Second {
		t.Fatalf("pause with a huge Retry-After = %v, want 300s", got)
	}
}

// A dial under way that is refused with a shorter Retry-After doesn't end the pause sooner.
func TestRelayPauseNeverGetsShorter(t *testing.T) {
	now := time.Now()
	m, _ := relayPauseMode(t, &now, func(string) *RelayError { return refusal429("rate_limited", nil) })
	for _, say := range []string{"90", "10"} {
		m.pauseRelayDials(refusal429("rate_limited", map[string]any{"retry_after_s": json.Number(say)}))
		if got := m.relayRateLimitUntil.Sub(now); got != 90*time.Second {
			t.Fatalf("pause after Retry-After %s = %v, want 90s", say, got)
		}
	}
}
