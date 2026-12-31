package mesh

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A refused publish is tried again (publish_if_due and _publish_failed for Go): once its wait is over, with the state
// of that moment, and never after the cell stopped.

type againReg struct {
	answers []string // the refusals still to come: the body of a 429 or, for "401"/"down", that; then accepted
	at      []time.Time
	relay   []bool
	// presence of each record
	presence []string
}

func (r *againReg) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	b, _ := io.ReadAll(q.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	_, relay := candIndex(body, func(c map[string]any) bool { return c["kind"] == "relay" })
	r.at, r.relay = append(r.at, time.Now()), append(r.relay, relay)
	pr, _ := body["presence"].(string)
	r.presence = append(r.presence, pr)
	w.Header().Set("Content-Type", "application/json")
	if len(r.answers) == 0 {
		_, _ = w.Write([]byte(`{"ok":true,"accepts":[]}`))
		return
	}
	a := r.answers[0]
	r.answers = r.answers[1:]
	if a == "down" {
		w.WriteHeader(502)
		return
	}
	w.WriteHeader(429)
	_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"wait","details":{` + a + `}}}`))
}

func againMode(t *testing.T, timing map[string]float64, answers ...string) (*Mode, *againReg) {
	t.Helper()
	reg := &againReg{answers: answers}
	srv := httptest.NewServer(reg)
	t.Cleanup(srv.Close)
	m, _, _ := authMode(t, time.Time{})
	m.testNow = nil
	c, err := NewRegistryClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	m.Reg = c
	m.Cfg.Timing = map[string]float64{"publish_s": 60, "poll_floor_s": 0.1, "publish_gap_s": 0.1}
	for k, v := range timing {
		m.Cfg.Timing[k] = v
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	t.Cleanup(m.cancel)
	return m, reg
}

// ticks runs the control tick for d.
func ticks(m *Mode, d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		m.controlTick()
	}
}

func TestTheFirstPublishRefusedOnceIsTriedAgain(t *testing.T) {
	m, reg := againMode(t, nil, `"retry_after_s":1`)
	if m.publish() == nil || m.published {
		t.Fatal("not refused")
	}
	ticks(m, 800*time.Millisecond)
	if len(reg.at) != 1 {
		t.Fatalf("%d PUTs before the registry's wait was over", len(reg.at))
	}
	ticks(m, 700*time.Millisecond)
	if len(reg.at) != 2 || !m.published || m.publishErr != "" {
		t.Fatalf("%d PUTs, published %v, error %q", len(reg.at), m.published, m.publishErr)
	}
	if d := reg.at[1].Sub(reg.at[0]); d < time.Second {
		t.Fatalf("again after %v", d)
	}
}

// Refused several times, without a wait from the registry (and with one that is shorter): each wait twice the last.
func TestAPublishRefusedSeveralTimesBacksOff(t *testing.T) {
	m, reg := againMode(t, nil, "", "down", "")
	_ = m.publish()
	ticks(m, 1200*time.Millisecond)
	if len(reg.at) != 4 || !m.published || !m.pubNext.IsZero() || m.pubBackoff != 0 {
		t.Fatalf("%d PUTs, published %v", len(reg.at), m.published)
	}
	for i, want := range []time.Duration{100, 200, 400} {
		if d := reg.at[i+1].Sub(reg.at[i]); d < want*time.Millisecond || d > (want+150)*time.Millisecond {
			t.Errorf("wait %d: %v, want about %d ms", i+1, d, want)
		}
	}
}

// Never longer than publish_s, whatever the registry asks for; a refusal after a good one doesn't wait publish_s.
func TestARefusedPublishWaitsAtMostPublishS(t *testing.T) {
	m, reg := againMode(t, map[string]float64{"publish_s": 0.5}, `"retry_after_s":60`)
	_ = m.publish()
	ticks(m, 700*time.Millisecond)
	if len(reg.at) < 2 || reg.at[1].Sub(reg.at[0]) < 500*time.Millisecond {
		t.Fatalf("%d PUTs", len(reg.at))
	}
	m, reg = againMode(t, nil)
	_ = m.publish()
	reg.answers = []string{""}
	_ = m.publish()
	ticks(m, 300*time.Millisecond)
	if len(reg.at) != 3 {
		t.Fatalf("%d PUTs, want the refused one again", len(reg.at))
	}
}

// What changes while a refused one waits goes out with it, once, and not before the wait is over.
func TestTheRepeatedPublishHasTheStateOfThatMoment(t *testing.T) {
	m, reg := againMode(t, nil, `"retry_after_s":1`)
	_ = m.publish()
	m.mu.Lock()
	m.relayUp = true
	m.mu.Unlock()
	m.publishSoon()
	ticks(m, 1500*time.Millisecond)
	if len(reg.at) != 2 || reg.relay[0] || !reg.relay[1] || reg.at[1].Sub(reg.at[0]) < time.Second {
		t.Fatalf("%d PUTs, relay %v", len(reg.at), reg.relay)
	}
}

func TestNoPublishAfterTheCellStopped(t *testing.T) {
	m, reg := againMode(t, nil, "")
	_ = m.publish()
	done := make(chan struct{})
	go func() { m.controlLoop(); close(done) }()
	m.token = "" // no withdrawal: it would count as a request here
	m.Stop()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the control loop runs on")
	}
	m.token = "tok_1"
	if m.publish() == nil {
		t.Fatal("published after the stop")
	}
	ticks(m, 300*time.Millisecond)
	if len(reg.at) != 1 {
		t.Fatalf("%d PUTs", len(reg.at))
	}
}

// The chat closes and opens: each change goes out once publish_gap_s is over, not before; back again before that, or
// nothing new: no publish. A change whose publish was refused goes out all the same.
func TestAChangedPresenceIsPublished(t *testing.T) {
	m, reg := againMode(t, map[string]float64{"publish_gap_s": 0.3})
	h := &stubHost{wants: true}
	m.Host = h
	want := func(n int, last string) {
		t.Helper()
		if len(reg.presence) != n || reg.presence[n-1] != last {
			t.Fatalf("published %q, want %d, the last %q", reg.presence, n, last)
		}
	}
	_ = m.publish()
	want(1, "online")
	h.away.Store(true)
	ticks(m, 200*time.Millisecond)
	want(1, "online")
	ticks(m, 250*time.Millisecond)
	want(2, "away")
	h.away.Store(false)
	ticks(m, 100*time.Millisecond)
	h.away.Store(true)
	ticks(m, 500*time.Millisecond)
	want(2, "away")
	reg.answers = []string{""}
	h.away.Store(false)
	ticks(m, 400*time.Millisecond)
	want(4, "online")
	ticks(m, 500*time.Millisecond)
	want(4, "online")
	if reg.at[1].Sub(reg.at[0]) < 300*time.Millisecond {
		t.Fatal("within the registry's gap")
	}
}

// The state changes back and forth while a refused publish waits: what is true at its end goes out.
func TestTheRepeatedPublishHasThePresenceOfThatMoment(t *testing.T) {
	m, reg := againMode(t, nil, `"retry_after_s":1`)
	h := &stubHost{wants: true}
	m.Host = h
	_ = m.publish()
	h.away.Store(true)
	ticks(m, 400*time.Millisecond)
	h.away.Store(false)
	ticks(m, 300*time.Millisecond)
	h.away.Store(true)
	ticks(m, 700*time.Millisecond)
	if len(reg.presence) != 2 || reg.presence[1] != "away" {
		t.Fatalf("published %q", reg.presence)
	}
}
