package mesh

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// TestRelayRefusal429HonorsLongerRetryAfterHeader ensures that on HTTP 429, a longer
// Retry-After header is never shadowed by a shorter error.details.retry_after_s (matching
// Python's MeshMode._relay_retry_after).
func TestRelayRefusal429HonorsLongerRetryAfterHeader(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	body := []byte(`{"error":{"code":"rate_limited","details":{"retry_after_s":10}}}`)
	hdrs := map[string]string{
		"content-type":   "application/json",
		"content-length": strconv.Itoa(len(body)),
		"retry-after":    "45",
	}
	re := relayRefusal(c1, http.StatusTooManyRequests, hdrs, body)
	if re.RetryAfter != 45*time.Second {
		t.Fatalf("RetryAfter = %v, want 45s", re.RetryAfter)
	}
	var m Mode
	if got := m.relayListenRetryAfter(re); got != 45*time.Second {
		t.Fatalf("relayListenRetryAfter = %v, want 45s", got)
	}
}

// TestRelayLoop404SleepsRelayMissingS ensures relayLoop backs off for relay_missing_s (300 s
// default) when the registry returns HTTP 404 on op=listen, matching cli/ipc_proxy.py.
func TestRelayLoop404SleepsRelayMissingS(t *testing.T) {
	now := time.Now()
	m, _, _ := authMode(t, now)
	m.testNow = func() time.Time { return now }
	m.lists[m.MeshID] = &RevocationList{
		Exp:        now.Unix() + 600,
		MeshStatus: "active",
		Claims:     map[string]any{"relay": map[string]any{"v": json.Number("1")}},
	}
	m.tokenIat, m.tokenExp = now.Unix()-10, now.Unix()+600
	m.testDialWS = func(_, _ string, _ map[string]string, _ time.Duration) (*WSConn, error) {
		return nil, &RelayError{Code: "not_found", Status: http.StatusNotFound}
	}
	var slept []time.Duration
	m.testSleep = func(d time.Duration) bool {
		slept = append(slept, d)
		return false
	}
	m.relayLoop()
	if len(slept) != 1 || slept[0] != 300*time.Second {
		t.Fatalf("slept = %v, want [300s]", slept)
	}
}
