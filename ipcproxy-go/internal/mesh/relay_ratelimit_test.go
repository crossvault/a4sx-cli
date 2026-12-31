package mesh

import (
	"bufio"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelayRateLimitCooldownPausesOutboundDials(t *testing.T) {
	now := time.Unix(1797265400, 0)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	m.lists[m.MeshID] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	var dials atomic.Int32
	m.testDialWS = func(origin, path string, hdrs map[string]string, timeout time.Duration) (*WSConn, error) {
		dials.Add(1)
		return nil, &RelayError{
			Code:       "rate_limited",
			Status:     http.StatusTooManyRequests,
			RetryAfter: 25 * time.Second,
		}
	}

	rec1 := &PeerRecord{MeshID: m.MeshID, InstanceID: "ins_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", HasRelay: true}
	rec2 := &PeerRecord{MeshID: m.MeshID, InstanceID: "ins_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", HasRelay: true}

	if got := m.relayDial(rec1); got != nil {
		t.Fatalf("expected nil on rate_limited")
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dials.Load())
	}
	if !m.relayRateLimitUntil.Equal(now.Add(25 * time.Second)) {
		t.Fatalf("expected RetryAfter 25s cooldown, got %v", m.relayRateLimitUntil.Sub(now))
	}

	// Second peer must be skipped without hitting the relay during cooldown.
	if got := m.relayDial(rec2); got != nil {
		t.Fatalf("expected nil during cooldown")
	}
	if dials.Load() != 1 {
		t.Fatalf("expected cooldown to prevent second dial, got %d dials", dials.Load())
	}

	// After cooldown elapses, outbound relay dials resume.
	now = now.Add(26 * time.Second)
	_ = m.relayDial(rec2)
	if dials.Load() != 2 {
		t.Fatalf("expected dial after cooldown, got %d", dials.Load())
	}
}

func TestRelayRateLimitHonorsDetailsRetryAfterS(t *testing.T) {
	now := time.Unix(1797265400, 0)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	m.lists[m.MeshID] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	m.testDialWS = func(origin, path string, hdrs map[string]string, timeout time.Duration) (*WSConn, error) {
		return nil, &RelayError{
			Code:    "rate_limited",
			Status:  http.StatusTooManyRequests,
			Details: map[string]any{"retry_after_s": json.Number("42")},
		}
	}
	rec := &PeerRecord{MeshID: m.MeshID, InstanceID: "ins_cccccccccccccccccccccccccccccccc", HasRelay: true}
	_ = m.relayDial(rec)
	if !m.relayRateLimitUntil.Equal(now.Add(42 * time.Second)) {
		t.Fatalf("expected details.retry_after_s 42s cooldown, got %v", m.relayRateLimitUntil.Sub(now))
	}
}

func TestPollPeersPreservesBackoffForUnchangedPeers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	peerID := "ins_dddddddddddddddddddddddddddddddd"
	peerRec := map[string]any{
		"mesh_id":       m.MeshID,
		"instance_id":   peerID,
		"aid":           "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"name":          "peer-d",
		"pop_spki_s256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"seq":           json.Number("10"),
		"expires_at":    now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
		"candidates":    []any{map[string]any{"kind": "relay"}},
	}
	if !m.recordOK(peerRec) {
		t.Fatalf("test fixture peerRec rejected by recordOK")
	}
	m.peers[peerID] = &PeerRecord{
		MeshID:     m.MeshID,
		InstanceID: peerID,
		Aid:        "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Name:       "peer-d",
		HasRelay:   true,
		Seq:        10,
		HasSeq:     true,
		Until:      now.Add(10 * time.Minute),
	}
	until := now.Add(30 * time.Second)
	m.backoff[peerID] = backoffEnt{n: 3, until: until}
	m.testRegDo = func(RequestOpts) RequestResult {
		return RequestResult{
			Status: 200,
			JSON: map[string]any{
				"full":   true,
				"peers":  []any{peerRec},
				"cursor": "c1",
			},
		}
	}

	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers unchanged: %v", err)
	}
	if b, ok := m.backoff[peerID]; !ok || !b.until.Equal(until) {
		t.Fatalf("unchanged peer record (full list) wiped backoff: ok=%v got=%+v", ok, b)
	}

	// While relay rate-limit cooldown is active, even a newer seq must not wipe backoff.
	peerRec["seq"] = json.Number("11")
	m.relayRateLimitUntil = now.Add(20 * time.Second)
	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers during cooldown: %v", err)
	}
	if b, ok := m.backoff[peerID]; !ok || !b.until.Equal(until) {
		t.Fatalf("peer poll during relay cooldown wiped backoff: ok=%v got=%+v", ok, b)
	}

	// Even after cooldown expires, a seq bump alone (peer still has relay marker) must NOT clear backoff.
	now = now.Add(25 * time.Second)
	peerRec["seq"] = json.Number("12")
	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers seq bump after cooldown: %v", err)
	}
	if b, ok := m.backoff[peerID]; !ok || !b.until.Equal(until) {
		t.Fatalf("unrelated seq bump wiped backoff: ok=%v got=%+v", ok, b)
	}

	// A real presence change from offline to online (HasRelay false -> true) after cooldown clears backoff.
	m.peers[peerID].HasRelay = false
	peerRec["seq"] = json.Number("13")
	if err := m.pollPeers(0); err != nil {
		t.Fatalf("pollPeers offline->online after cooldown: %v", err)
	}
	if _, ok := m.backoff[peerID]; ok {
		t.Fatalf("expected backoff to clear on real offline->online transition after cooldown")
	}
}

// TestReproOfflinePeerBackoffAnd429 reproduces the offline-peer relay burst scenario:
//  1. Consecutive relay_peer_offline refusals must not fire 5 dials within 30s.
//  2. Backoff must reach backoff_max_s (60s) instead of plateauing at 32s.
func TestReproOfflinePeerBackoffAnd429(t *testing.T) {
	now := time.Unix(1797752014, 0)
	m, _, _ := authMode(t, now)
	m.relayOnDemand = false
	m.testNow = func() time.Time { return now }
	m.lists[m.MeshID] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	rec := &PeerRecord{
		MeshID:     m.MeshID,
		InstanceID: "ins_00000000000000000000000000000001",
		Aid:        "Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Name:       "offline-peer-1",
		HasRelay:   true,
		Until:      now.Add(10 * time.Minute),
	}

	dials := 0
	m.testDialWS = func(origin, path string, headers map[string]string, timeout time.Duration) (*WSConn, error) {
		dials++
		if dials >= 6 {
			return nil, &RelayError{Code: "rate_limited", Status: http.StatusTooManyRequests, Details: map[string]any{}}
		}
		return nil, &RelayError{Code: "relay_peer_offline", Status: http.StatusNotFound, Details: map[string]any{}}
	}

	var waits []time.Duration
	for i := 0; i < 7; i++ {
		before := m.now()
		m.dialSeq(rec)
		m.mu.Lock()
		b := m.backoff[rec.InstanceID]
		m.mu.Unlock()
		waits = append(waits, b.until.Sub(before).Round(time.Second))
	}

	t.Logf("observed backoff progression across 7 offline dials: %v (backoff_max_s=%v)", waits, m.dur("backoff_max_s"))
	if waits[6] < m.dur("backoff_max_s") {
		t.Errorf("7th consecutive failure capped at %v, never reaches backoff_max_s (%v)", waits[6], m.dur("backoff_max_s"))
	}
	sumFirst4 := waits[0] + waits[1] + waits[2] + waits[3]
	if sumFirst4 < 30*time.Second {
		t.Errorf("5 offline dials fire within %v (waits=%v), tripping relay dial rate limit", sumFirst4, waits[:5])
	}
}

func TestPolicyUpdatePreservesOfflineBackoff(t *testing.T) {
	m, _ := stubMode(t, Config{})
	peerHex := strings.Repeat("a", 32)
	peerID := "ins_" + peerHex
	until := time.Now().Add(45 * time.Second)
	m.mu.Lock()
	m.backoff[peerID] = backoffEnt{n: 4, until: until}
	m.mu.Unlock()

	m.lists[testMesh] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims: map[string]any{
			"policy_mode": "grants",
			"rules": map[string]any{
				"v":          json.Number("1"),
				"sub":        m.IID,
				"policy_rev": json.Number("2"),
				"attended":   true,
				"peers":      map[string]any{peerHex: json.Number("3")},
			},
		},
	}
	m.applyRules()

	m.mu.Lock()
	b, ok := m.backoff[peerID]
	m.mu.Unlock()
	if !ok || b.n != 4 || !b.until.Equal(until) {
		t.Fatalf("policy update wiped offline-peer backoff: ok=%v got=%+v want={n:4 until:%v}", ok, b, until)
	}
}

func TestRelayDialSuccessDoesNotWipeActiveRateLimit(t *testing.T) {
	now := time.Unix(1797752100, 0)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	m.JWKS = &JWKSCache{Reg: m.Reg, MaxAge: 300 * time.Second, doc: map[string]any{"keys": []any{}}, at: time.Now()}
	m.lists[m.MeshID] = &RevocationList{
		Exp:        time.Now().Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	recB := &PeerRecord{
		MeshID:     m.MeshID,
		InstanceID: "ins_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		HasRelay:   true,
	}

	newClosedWS := func() *WSConn {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return &WSConn{
			conn:   c1,
			raw:    c1,
			br:     bufio.NewReader(c1),
			reader: NewWSReader(RelayRecvMax),
			done:   make(chan struct{}),
		}
	}

	activeUntil := now.Add(30 * time.Second)
	m.testDialWS = func(origin, path string, hdrs map[string]string, timeout time.Duration) (*WSConn, error) {
		// Simulate a concurrent dial to peer A hitting HTTP 429 while peer B's dial is in flight.
		m.mu.Lock()
		m.relayRateLimitUntil = activeUntil
		m.relayRateLimitN = 2
		m.mu.Unlock()
		return newClosedWS(), nil
	}

	_ = m.relayDial(recB)

	m.mu.Lock()
	gotUntil := m.relayRateLimitUntil
	gotN := m.relayRateLimitN
	m.mu.Unlock()
	if !gotUntil.Equal(activeUntil) || gotN != 2 {
		t.Fatalf("successful relayDial to another peer wiped active cooldown: until=%v (want %v) n=%d (want 2)", gotUntil, activeUntil, gotN)
	}

	// Once the cooldown has naturally elapsed, a subsequent successful WS upgrade resets relayRateLimitN.
	now = activeUntil.Add(time.Second)
	m.testDialWS = func(origin, path string, hdrs map[string]string, timeout time.Duration) (*WSConn, error) {
		return newClosedWS(), nil
	}
	_ = m.relayDial(recB)

	m.mu.Lock()
	gotN = m.relayRateLimitN
	m.mu.Unlock()
	if gotN != 0 {
		t.Fatalf("expected relayRateLimitN to reset after cooldown elapsed, got %d", gotN)
	}
}

func TestRelayLoopHonorsRetryAfterOn429And5xx(t *testing.T) {
	cases := []struct {
		name string
		err  *RelayError
		want time.Duration
	}{
		{
			name: "429_details_retry_after_s",
			err: &RelayError{
				Code:    "rate_limited",
				Status:  http.StatusTooManyRequests,
				Details: map[string]any{"retry_after_s": json.Number("42")},
			},
			want: 42 * time.Second,
		},
		{
			name: "429_clamped_to_300s",
			err: &RelayError{
				Code:    "rate_limited",
				Status:  http.StatusTooManyRequests,
				Details: map[string]any{"retry_after_s": json.Number("99999")},
			},
			want: 300 * time.Second,
		},
		{
			name: "503_retry_after_header",
			err: &RelayError{
				Code:       "limit_check_unavailable",
				Status:     http.StatusServiceUnavailable,
				RetryAfter: 25 * time.Second,
				Envelope:   true,
			},
			want: 25 * time.Second,
		},
		{
			name: "502_retry_after",
			err: &RelayError{
				Code:       "http_502",
				Status:     http.StatusBadGateway,
				RetryAfter: 18 * time.Second,
			},
			want: 18 * time.Second,
		},
		{
			name: "504_details_retry_after_s",
			err: &RelayError{
				Code:    "http_504",
				Status:  http.StatusGatewayTimeout,
				Details: map[string]any{"retry_after_s": json.Number("22")},
			},
			want: 22 * time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			m, _, _ := authMode(t, now)
			m.testNow = func() time.Time { return now }
			m.Cfg.Timing = map[string]float64{"backoff_start_s": 0.05, "backoff_max_s": 1.0}
			m.tokenIat = now.Unix() - 10
			m.tokenExp = now.Unix() + 600
			m.lists[m.MeshID] = &RevocationList{
				Exp:        now.Unix() + 600,
				MeshStatus: "active",
				Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
			}
			m.testDialWS = func(origin, path string, hdrs map[string]string, timeout time.Duration) (*WSConn, error) {
				return nil, tc.err
			}
			var slept []time.Duration
			m.testSleep = func(d time.Duration) bool {
				slept = append(slept, d)
				return false // stop loop after first sleep
			}

			m.relayLoop()
			if len(slept) != 1 || slept[0] != tc.want {
				t.Fatalf("slept=%v, want [%v]", slept, tc.want)
			}
		})
	}
}

func TestDialWS429PopulatesDetailsRetryAfterWithoutBreakingContract(t *testing.T) {
	body := `{"error":{"code":"rate_limited","message":"slow down"}}`
	origin, _, _ := fakeWS(t, func(string) []byte {
		return []byte("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 17\r\nContent-Length: " +
			json.Number("55").String() + "\r\n\r\n" + body)
	})
	_, err := DialWS(origin, "/r", nil, 5*time.Second)
	var re *RelayError
	if err == nil {
		t.Fatal("expected error")
	}
	if re2, ok := err.(*RelayError); !ok {
		t.Fatalf("expected *RelayError, got %T: %v", err, err)
	} else {
		re = re2
	}
	if re.Status != 429 || re.Code != "rate_limited" || re.RetryAfter != 17*time.Second || re.Details["retry_after_s"] != int64(17) {
		t.Fatalf("unexpected RelayError: %#v", re)
	}
}

func TestDialWS429HeaderOnlyHonoredByRelayListenAndRelayDial(t *testing.T) {
	body := `{"error":{"code":"rate_limited","message":"slow down"}}`
	origin, _, _ := fakeWS(t, func(string) []byte {
		return []byte("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 120\r\nContent-Length: " +
			json.Number("55").String() + "\r\n\r\n" + body)
	})
	now := time.Now().UTC().Truncate(time.Second)
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	m.lists[m.MeshID] = &RevocationList{
		Exp:        now.Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}

	// Real DialWS refusal (header Retry-After: 120 only, no details.retry_after_s in JSON).
	_, err := DialWS(origin, "/r", nil, 5*time.Second)
	re, ok := err.(*RelayError)
	if !ok {
		t.Fatalf("expected *RelayError, got %T: %v", err, err)
	}
	if re.RetryAfter != 120*time.Second {
		t.Fatalf("expected RetryAfter == 120s on 429, got %v", re.RetryAfter)
	}
	if got := m.relayListenRetryAfter(re); got != 120*time.Second {
		t.Fatalf("relayListenRetryAfter(real DialWS 429) = %v, want 120s", got)
	}

	// Feed a second real DialWS 429 (fakeWS accepts one connection) into relayDial as well.
	origin2, _, _ := fakeWS(t, func(string) []byte {
		return []byte("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 120\r\nContent-Length: " +
			json.Number("55").String() + "\r\n\r\n" + body)
	})
	m.testDialWS = func(_ string, path string, hdrs map[string]string, timeout time.Duration) (*WSConn, error) {
		return DialWS(origin2, path, hdrs, timeout)
	}
	rec := &PeerRecord{MeshID: m.MeshID, InstanceID: "ins_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", HasRelay: true}
	if got := m.relayDial(rec); got != nil {
		t.Fatalf("expected nil on 429")
	}
	if !m.relayRateLimitUntil.Equal(now.Add(120 * time.Second)) {
		t.Fatalf("relayDial cooldown = %v, want 120s", m.relayRateLimitUntil.Sub(now))
	}
}

func TestRetryAfterSecondsRulingAAndCTable(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	huge := "1" + strings.Repeat("0", 400)
	negZero := math.Copysign(0, -1)

	cases := []struct {
		name   string
		val    any
		want   float64
		wantOK bool
	}{
		// Huge positive values -> 300 s
		{"digits_gt6_str", "9999999", 300, true},
		{"huge_400d_str", huge, 300, true},
		{"digits_gt6_json", json.Number("9999999"), 300, true},
		{"huge_400d_json", json.Number(huge), 300, true},
		{"sci_1e309_str", "1e309", 300, true},
		{"sci_1e500_str", "1e500", 300, true},
		{"sci_1e309_json", json.Number("1e309"), 300, true},
		{"sci_1e500_json", json.Number("1e500"), 300, true},
		{"inf_title", "Inf", 300, true},
		{"inf_lower", "inf", 300, true},
		{"infinity", "Infinity", 300, true},
		{"pos_inf_float", math.Inf(1), 300, true},
		{"int64_huge", int64(9999999), 300, true},
		{"int_huge", int(9999999), 300, true},
		{"int32_huge", int32(9999999), 300, true},
		// Zero and JSON -0 / -0.0 -> 1 s (ruling C)
		{"int_zero", int(0), 1, true},
		{"float_zero", float64(0), 1, true},
		{"float_neg_zero", negZero, 1, true},
		{"json_zero", json.Number("0"), 1, true},
		{"json_neg_zero", json.Number("-0"), 1, true},
		{"json_neg_zero_dot", json.Number("-0.0"), 1, true},
		{"str_zero", "0", 1, true},
		// Valid GMT HTTP-date
		{"gmt_date", "Thu, 01 Jan 2026 00:00:30 GMT", 30, true},
		// Garbage / non-numbers / leading '+' / negatives / non-GMT numeric tz -> false
		{"abc", "abc", 0, false},
		{"empty", "", 0, false},
		{"nan_str", "NaN", 0, false},
		{"nan_float", math.NaN(), 0, false},
		{"plus_5", "+5", 0, false},
		{"plus_inf", "+Inf", 0, false},
		{"neg_1_str", "-1", 0, false},
		{"neg_huge_str", "-9999999", 0, false},
		{"neg_huge_json", json.Number("-" + huge), 0, false},
		{"neg_int64", int64(-1), 0, false},
		{"neg_int", int(-5), 0, false},
		{"neg_int32", int32(-2), 0, false},
		{"neg_inf_float", math.Inf(-1), 0, false},
		{"neg_inf_str", "-Inf", 0, false},
		{"tz_plus0000", "Thu, 01 Jan 2026 00:00:30 +0000", 0, false},
		{"tz_minus0500", "Thu, 01 Jan 2026 00:00:30 -0500", 0, false},
		{"broken_date", "not a date at all", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := RetryAfterSeconds(tc.val, now)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("RetryAfterSeconds(%T %v) = (%v, %v), want (%v, %v)", tc.val, tc.val, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
