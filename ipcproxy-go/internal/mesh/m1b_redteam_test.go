package mesh

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func initTestCapMaps(m *Mode) {
	if m.backoff == nil {
		m.backoff = map[string]backoffEnt{}
	}
	if m.relayLimited == nil {
		m.relayLimited = map[string]int{}
	}
	if m.relayLimitedCode == nil {
		m.relayLimitedCode = map[string]string{}
	}
	if m.dialing == nil {
		m.dialing = map[string]bool{}
	}
}

func TestM1BRelayDemandDoesNotStarveUnderSteadyTrickle(t *testing.T) {
	now := time.Unix(1797900000, 0).UTC()
	m, ch := newCapTestMode(t, &now)
	initTestCapMaps(m)
	rec := relayPausePeer(m, "trickle")
	m.peers[rec.InstanceID] = rec
	ch.waiting[rec.Aid] = true
	m.testDialWS = func(string, string, map[string]string, time.Duration) (*WSConn, error) {
		return nil, refusal429("relay_link_limit", nil)
	}

	// t=0: put peer into backoff and cap-limited state, then demand once -> clears backoff.
	m.mu.Lock()
	m.backoff[rec.InstanceID] = backoffEnt{n: 2, until: now.Add(60 * time.Second)}
	m.relayLimited[rec.InstanceID] = 2
	m.relayLimitedCode[rec.InstanceID] = "relay_link_limit"
	m.dialing[rec.InstanceID] = true
	m.mu.Unlock()

	m.RelayDemand(rec.Aid)
	m.mu.Lock()
	_, b0 := m.backoff[rec.InstanceID]
	c0 := m.relayLimited[rec.InstanceID]
	code0 := m.relayLimitedCode[rec.InstanceID]
	m.mu.Unlock()
	if b0 || c0 != 0 || code0 != "" {
		t.Fatalf("t=0 RelayDemand should clear backoff, relayLimited, and relayLimitedCode: b=%v c=%d code=%q", b0, c0, code0)
	}

	// Re-arm backoff at t=1s.
	now = now.Add(1 * time.Second)
	m.mu.Lock()
	m.backoff[rec.InstanceID] = backoffEnt{n: 2, until: now.Add(60 * time.Second)}
	m.relayLimited[rec.InstanceID] = 2
	m.relayLimitedCode[rec.InstanceID] = "relay_link_limit"
	m.mu.Unlock()

	// t=3s (< 5s since t=0): throttled, must NOT clear backoff AND must NOT push relayDemandAt forward.
	now = now.Add(2 * time.Second)
	m.RelayDemand(rec.Aid)
	m.mu.Lock()
	_, b3 := m.backoff[rec.InstanceID]
	m.mu.Unlock()
	if !b3 {
		t.Fatalf("t=3s RelayDemand should be throttled within relay_demand_every_s")
	}

	// t=6s (>= 5s since t=0, only 3s since throttled t=3s): MUST clear backoff!
	now = now.Add(3 * time.Second)
	m.RelayDemand(rec.Aid)
	m.mu.Lock()
	_, b6 := m.backoff[rec.InstanceID]
	m.mu.Unlock()
	if b6 {
		t.Fatalf("t=6s RelayDemand was starved by throttled t=3s call bumping relayDemandAt")
	}
}

func TestM1BRelayDemandDuringRateLimitDoesNotSuppressAfterExpiry(t *testing.T) {
	now := time.Unix(1797901000, 0).UTC()
	m, _ := newCapTestMode(t, &now)
	initTestCapMaps(m)
	rec := relayPausePeer(m, "rl")
	m.peers[rec.InstanceID] = rec
	m.mu.Lock()
	m.dialing[rec.InstanceID] = true
	m.backoff[rec.InstanceID] = backoffEnt{n: 1, until: now.Add(60 * time.Second)}
	m.relayRateLimitUntil = now.Add(2 * time.Second)
	m.mu.Unlock()

	// t=0: globally rate-limited -> must NOT clear backoff and must NOT burn relayDemandAt.
	m.RelayDemand(rec.Aid)
	m.mu.Lock()
	_, b0 := m.backoff[rec.InstanceID]
	m.mu.Unlock()
	if !b0 {
		t.Fatalf("RelayDemand should not clear backoff during global relayRateLimitUntil")
	}

	// t=3s: rate limit expired -> RelayDemand MUST clear backoff immediately.
	now = now.Add(3 * time.Second)
	m.RelayDemand(rec.Aid)
	m.mu.Lock()
	_, b3 := m.backoff[rec.InstanceID]
	m.mu.Unlock()
	if b3 {
		t.Fatalf("RelayDemand at t=3s was suppressed because rate-limited call at t=0 burned relayDemandAt")
	}
}

func TestM1BReadRefusalBodyChunkedHeaderBounded(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Hostile server sends > RespMax+64KiB of chunk-size header with no newline.
	total := RespMax + 64*1024
	writtenCh := make(chan int, 1)
	go func() {
		chunk := bytes.Repeat([]byte("a"), 8192)
		written := 0
		for written < total {
			n, err := c2.Write(chunk)
			written += n
			if err != nil {
				break
			}
		}
		_ = c2.Close()
		writtenCh <- written
	}()

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	body := readRefusalBody(c1, map[string]string{"transfer-encoding": "chunked"}, nil)
	_ = c1.Close()
	written := <-writtenCh
	if len(body) > RespMax {
		t.Fatalf("chunked refusal body exceeded RespMax: %d", len(body))
	}
	if written >= total {
		t.Fatalf("readRefusalBody consumed unbounded chunk header (%d bytes >= %d)", written, total)
	}
}

func TestM1BPeerRecordsByNameSkipsExpiredAndPrefersSameMesh(t *testing.T) {
	now := time.Unix(1797902000, 0).UTC()
	m, _ := newCapTestMode(t, &now)
	m.peers["ins_expired"] = &PeerRecord{
		InstanceID: "ins_expired",
		MeshID:     m.MeshID,
		Aid:        "aid_old",
		Name:       "worker",
		Role:       "stale",
		Until:      now.Add(-10 * time.Second),
	}
	m.peers["ins_foreign"] = &PeerRecord{
		InstanceID: "ins_foreign",
		MeshID:     "msh_other",
		Aid:        "aid_foreign",
		Name:       "worker",
		Role:       "foreign",
		Until:      now.Add(60 * time.Second),
	}
	m.peers["ins_live"] = &PeerRecord{
		InstanceID: "ins_live",
		MeshID:     m.MeshID,
		Aid:        "aid_live",
		Name:       "worker",
		Role:       "real",
		Until:      now.Add(30 * time.Second),
	}

	for i := 0; i < 40; i++ {
		got := m.PeerRecordsByName()
		rec, ok := got["worker"]
		if !ok {
			t.Fatalf("iter %d: worker missing from PeerRecordsByName", i)
		}
		if rec.InstanceID != "ins_live" {
			t.Fatalf("iter %d: PeerRecordsByName picked %q (role=%q) instead of live same-mesh ins_live", i, rec.InstanceID, rec.Role)
		}
	}
}
