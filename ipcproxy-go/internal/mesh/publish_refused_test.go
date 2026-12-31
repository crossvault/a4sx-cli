package mesh

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// _drop_refused for Go (the 400 bad_endpoint the Windows e2e attach of 2026-12-19 got): a refused candidate,
// named by details.index, is left out and the rest published at once; the body carries seq (now in ms or more)
// and ttl_s as Python's does.

type pubReg struct {
	mu     sync.Mutex
	bodies []map[string]any
	refuse func(body map[string]any) (int, bool) // index to refuse, or false
}

func (p *pubReg) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "PUT" || !strings.HasSuffix(r.URL.Path, "/peers/self") {
		w.WriteHeader(404)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	p.mu.Lock()
	p.bodies = append(p.bodies, body)
	p.mu.Unlock()
	if i, ok := p.refuse(body); ok {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":{"code":"bad_endpoint","message":"refused","details":{"index":` +
			strings.TrimSpace(string(mustJSON(i))) + `}}}`))
		return
	}
	_, _ = w.Write([]byte(`{"ok":true,"accepts":[]}`))
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func candIndex(body map[string]any, match func(c map[string]any) bool) (int, bool) {
	cs, _ := body["candidates"].([]any)
	for i, x := range cs {
		if c, ok := x.(map[string]any); ok && match(c) {
			return i, true
		}
	}
	return 0, false
}

func pubMode(t *testing.T, reg *pubReg) (*Mode, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(reg.handler))
	m, _, _ := authMode(t, time.Time{})
	m.testNow = nil
	c, err := NewRegistryClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	m.Reg = c
	return m, srv.Close
}

func TestPublishDropsARefusedRelayMarker(t *testing.T) {
	reg := &pubReg{refuse: func(b map[string]any) (int, bool) {
		return candIndex(b, func(c map[string]any) bool { return c["kind"] == "relay" })
	}}
	m, done := pubMode(t, reg)
	defer done()
	m.relayUp = true
	t0 := time.Now().UnixMilli()
	if err := m.publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(reg.bodies) != 2 {
		t.Fatalf("%d PUTs, want the refused one and the republish", len(reg.bodies))
	}
	if _, has := candIndex(reg.bodies[1], func(c map[string]any) bool { return c["kind"] == "relay" }); has {
		t.Fatal("the refused relay marker was published again at once")
	}
	if !m.published || m.publishErr != "" {
		t.Fatalf("published %v err %q", m.published, m.publishErr)
	}
	// the body as Python's: seq at least now in ms (a restart never goes below its earlier record), ttl_s
	seq, _ := reg.bodies[0]["seq"].(float64)
	if int64(seq) < t0 || reg.bodies[1]["seq"].(float64) <= seq {
		t.Fatalf("seq %v then %v (now %d)", seq, reg.bodies[1]["seq"], t0)
	}
	if reg.bodies[0]["ttl_s"] != float64(600) {
		t.Fatalf("ttl_s %v", reg.bodies[0]["ttl_s"])
	}
	// within the minute the marker stays out (the next heartbeat publishes without it)
	_ = m.publish()
	if _, has := candIndex(reg.bodies[len(reg.bodies)-1], func(c map[string]any) bool { return c["kind"] == "relay" }); has {
		t.Fatal("the relay marker came back within the minute")
	}
}

func TestPublishDropsARefusedDirectAddressAndSaysSo(t *testing.T) {
	reg := &pubReg{refuse: func(b map[string]any) (int, bool) {
		return candIndex(b, func(c map[string]any) bool { return c["kind"] == "tls" && c["addr"] == "127.0.0.1" })
	}}
	m, done := pubMode(t, reg)
	defer done()
	buf := &strings.Builder{}
	m.sayTo = &syncWriter{w: buf}
	m.Cfg.AllowLoopback = true
	m.listenAddr, m.listenPort = "127.0.0.1", 41001
	if err := m.publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(reg.bodies) != 2 {
		t.Fatalf("%d PUTs", len(reg.bodies))
	}
	if _, has := candIndex(reg.bodies[1], func(c map[string]any) bool { return c["addr"] == "127.0.0.1" }); has {
		t.Fatal("the refused address was published again")
	}
	// the registry's own code and message, as Python's _drop_refused says them
	if !strings.Contains(buf.String(), "the registry refused 127.0.0.1 (an address of this host; bad_endpoint: refused).") {
		t.Fatalf("not said: %q", buf.String())
	}
}

// A refusal that names no candidate stands: no republish, the error stays for the peer view.
func TestPublishRefusalWithoutAnIndexStands(t *testing.T) {
	reg := &pubReg{refuse: func(map[string]any) (int, bool) { return -1, true }}
	m, done := pubMode(t, reg)
	defer done()
	m.relayUp = true
	if err := m.publish(); err == nil {
		t.Fatal("a standing refusal published")
	}
	if len(reg.bodies) != 1 || m.publishErr != "bad_endpoint" {
		t.Fatalf("%d PUTs, err %q", len(reg.bodies), m.publishErr)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  *strings.Builder
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}
