package mesh

// Links up first, P1: the relay listen starts before the first
// publish, which waits for its `ready` at most relay_first_s, so the first record carries the `relay` marker. Python
// twin: tests/test_ipc_proxy_relay_listen_first.py.

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// relayFirstRig is a liveMode whose relay listen is a pipe the test's fake relay answers (`ready` after readyAfter,
// or a refused upgrade with fail), and whose registry records every peer-record PUT.
type relayFirstRig struct {
	m    *Mode
	h    *stubHost
	mu   sync.Mutex
	puts [][]map[string]any // the candidates of every PUT, in order
	at   []time.Time        // when each PUT reached the registry
	done []time.Time        // when each PUT's answer went back
	// set before publishFirst: a PUT's round trip, and the fake relay closing the listen this long after the upgrade
	// (0: never), never saying `ready` (noReady), or refusing reconnects after the first dial (failReconnect)
	putDelay      time.Duration
	closeAfter    time.Duration
	noReady       bool
	failReconnect bool
	dials         int
	putStarted    chan struct{}
}

func (r *relayFirstRig) waitPutStarted(t *testing.T, want int, d time.Duration) {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for r.n() < want {
		select {
		case <-r.putStarted:
		case <-timer.C:
			t.Fatalf("timed out waiting for PUT #%d to start (have %d)", want, r.n())
		}
	}
}

func (r *relayFirstRig) putAt(i int) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.at[i]
}

func (r *relayFirstRig) put(i int) []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i >= len(r.puts) {
		return nil
	}
	return r.puts[i]
}

func (r *relayFirstRig) n() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.puts)
}

func hasRelayMarker(cands []map[string]any) bool {
	for _, c := range cands {
		if c["kind"] == "relay" {
			return true
		}
	}
	return false
}

func newRelayFirstRig(t *testing.T, claim bool, readyAfter time.Duration, fail bool, gap float64,
	extra ...float64) *relayFirstRig {
	t.Helper()
	lp := newLivePair(t)
	timing := map[string]float64{"publish_gap_s": gap, "backoff_start_s": 30}
	if len(extra) > 0 {
		timing["relay_first_s"] = extra[0]
	}
	m, h := liveMode(t, lp, Config{Timing: timing})
	if claim {
		lst := *lp.list
		lst.Claims = map[string]any{"relay": map[string]any{"v": json.Number("1")}}
		m.lists[testMesh] = &lst
	}
	r := &relayFirstRig{m: m, h: h, putStarted: make(chan struct{}, 16)}
	m.testRegDo = func(o RequestOpts) RequestResult {
		if o.Method == "PUT" {
			body, _ := o.Body.(map[string]any)
			cands, _ := body["candidates"].([]map[string]any)
			r.mu.Lock()
			r.puts = append(r.puts, cands)
			r.at = append(r.at, time.Now())
			d := r.putDelay
			r.mu.Unlock()
			select {
			case r.putStarted <- struct{}{}:
			default:
			}
			time.Sleep(d)
			r.mu.Lock()
			r.done = append(r.done, time.Now())
			r.mu.Unlock()
			return RequestResult{Status: 200, JSON: map[string]any{}}
		}
		return RequestResult{Status: 404}
	}
	m.testDialWS = func(_, _ string, _ map[string]string, _ time.Duration) (*WSConn, error) {
		r.mu.Lock()
		r.dials++
		dialN := r.dials
		closeAfter, noReady, failReconnect := r.closeAfter, r.noReady, r.failReconnect
		r.mu.Unlock()
		if fail || (failReconnect && dialN > 1) {
			return nil, &RelayError{Code: "unreachable"}
		}
		cli, srv := net.Pipe()
		t.Cleanup(func() { _ = srv.Close(); _ = cli.Close() })
		go func() { _, _ = io.Copy(io.Discard, srv) }()
		if !noReady {
			go func() {
				time.Sleep(readyAfter)
				p := []byte(`{"t":"ready","v":1,"frame_max":65536,"idle_s":600}`)
				_, _ = srv.Write(append([]byte{0x81, byte(len(p))}, p...))
			}()
		}
		if closeAfter > 0 {
			go func() {
				time.Sleep(closeAfter)
				_ = srv.Close()
			}()
		}
		return &WSConn{conn: cli, raw: cli, br: bufio.NewReaderSize(cli, 64*1024), reader: NewWSReader(RelayRecvMax),
			done: make(chan struct{})}, nil
	}
	return r
}

func waitRelayFirst(t *testing.T, d time.Duration, f func() bool) bool {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f()
}

func TestRelayFirstTheFirstRecordCarriesTheMarker(t *testing.T) {
	r := newRelayFirstRig(t, true, 40*time.Millisecond, false, 0.15)
	t0 := time.Now()
	r.m.publishFirst()
	took := time.Since(t0)
	if r.n() != 1 || !hasRelayMarker(r.put(0)) {
		t.Fatalf("first PUT %v (of %d)", r.put(0), r.n())
	}
	ev := r.h.evs("relay_listen_first")
	if len(ev) != 1 || ev[0]["up"] != true || took >= 3*time.Second {
		t.Fatalf("events %v, took %v", ev, took)
	}
	// the `ready` came before the first publish: that publish carried it, no second PUT for it
	time.Sleep(250 * time.Millisecond)
	if r.n() != 1 {
		t.Fatalf("%d PUTs", r.n())
	}
	t.Logf("relay up: wait %v", took)
}

func TestRelayFirstNotUpInTimePublishesAfterTheBoundAndTheMarkerFollows(t *testing.T) {
	r := newRelayFirstRig(t, true, 400*time.Millisecond, false, 0.1, 0.25)
	t0 := time.Now()
	r.m.publishFirst()
	took := time.Since(t0)
	if took < 200*time.Millisecond || took > 600*time.Millisecond {
		t.Fatalf("waited %v", took)
	}
	if r.n() != 1 || hasRelayMarker(r.put(0)) {
		t.Fatalf("first PUT %v", r.put(0))
	}
	if ev := r.h.evs("relay_listen_first"); len(ev) != 1 || ev[0]["up"] != false {
		t.Fatalf("events %v", ev)
	}
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 2 && hasRelayMarker(r.put(r.n()-1)) }) {
		t.Fatalf("no PUT with the marker: %v", r.puts)
	}
	t.Logf("relay slow: wait %v", took)
}

// The `ready` after the first publish waits out the registry's gap (#2190: one record per instance every 10 s),
// never a PUT the registry would refuse with a 429.
func TestRelayFirstTheLateMarkerWaitsForThePublishGap(t *testing.T) {
	r := newRelayFirstRig(t, true, 280*time.Millisecond, false, 0.4, 0.2)
	r.m.publishFirst()
	first := time.Now()
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 2 }) {
		t.Fatal("no second PUT")
	}
	if gap := time.Since(first); gap < 300*time.Millisecond {
		t.Fatalf("second PUT %v after the first", gap)
	}
	if !hasRelayMarker(r.put(1)) {
		t.Fatalf("second PUT %v", r.put(1))
	}
}

func TestRelayFirstARelayThatIsDownEndsTheWaitAtOnce(t *testing.T) {
	r := newRelayFirstRig(t, true, 0, true, 0.3)
	t0 := time.Now()
	r.m.publishFirst()
	took := time.Since(t0)
	if took > time.Second || r.n() != 1 || hasRelayMarker(r.put(0)) {
		t.Fatalf("took %v, PUTs %v", took, r.puts)
	}
	t.Logf("relay down: wait %v", took)
}

func TestRelayFirstNoClaimNoWait(t *testing.T) {
	r := newRelayFirstRig(t, false, 0, false, 0.3)
	t0 := time.Now()
	r.m.publishFirst()
	took := time.Since(t0)
	if took > 500*time.Millisecond || r.n() != 1 || len(r.h.evs("relay_listen_first")) != 0 {
		t.Fatalf("took %v, PUTs %d, events %v", took, r.n(), r.h.evs("relay_listen_first"))
	}
	t.Logf("no relay: wait %v", took)
}

// M1 (#3240 review): the `ready` comes while the first PUT is still in flight (publishedAt not set yet): the marker's
// publish still waits out the gap from that PUT's START, never a PUT ~200 ms after it (a 429, then up to publish_s
// without the marker).
func TestRelayFirstReadyDuringAnInFlightFirstPutWaitsTheGap(t *testing.T) {
	r := newRelayFirstRig(t, true, 280*time.Millisecond, false, 0.4, 0.2)
	r.putDelay = 200 * time.Millisecond
	r.m.publishFirst() // waits 0.2 s, then the PUT (0.2 .. 0.4 s); `ready` at 0.28 s
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 2 }) {
		t.Fatal("no second PUT")
	}
	if gap := r.putAt(1).Sub(r.putAt(0)); gap < 350*time.Millisecond {
		t.Fatalf("second PUT %v after the first started", gap)
	}
	if hasRelayMarker(r.put(0)) || !hasRelayMarker(r.put(1)) {
		t.Fatalf("PUTs %v", r.puts)
	}
}

// L1: the listen dropping soon after a publish withdraws the marker after the gap too (not a 429 that leaves a stale
// marker for publish_s).
func TestRelayDownWithdrawsTheMarkerAfterTheGap(t *testing.T) {
	r := newRelayFirstRig(t, true, 30*time.Millisecond, false, 0.35)
	r.closeAfter = 100 * time.Millisecond
	r.failReconnect = true
	r.m.publishFirst()
	if r.n() != 1 || !hasRelayMarker(r.put(0)) {
		t.Fatalf("first PUT %v", r.puts)
	}
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 2 }) {
		t.Fatal("the marker was never withdrawn")
	}
	if gap := r.putAt(1).Sub(r.putAt(0)); gap < 300*time.Millisecond || hasRelayMarker(r.put(1)) {
		t.Fatalf("withdrawal %v after the first PUT: %v", gap, r.put(1))
	}
}

// L1: ready/down flaps inside the gap make ONE publish at its end, with the state then (not a burst, nor a
// chain of publishes one gap apart).
func TestRelayFlapsInsideTheGapCoalesceIntoOnePublish(t *testing.T) {
	r := newRelayFirstRig(t, false, 0, false, 0.25)
	r.m.publishFirst() // no claim: published at once, no listen
	ready := map[string]any{"t": "ready", "v": json.Number("1")}
	for i := 0; i < 3; i++ {
		r.m.relayText(nil, ready)
		r.m.mu.Lock()
		r.m.relayUp = false
		r.m.mu.Unlock()
		r.m.publishSoon() // relayLoop's down path
	}
	r.m.relayText(nil, ready)
	time.Sleep(850 * time.Millisecond) // past several gaps: nothing queued behind the one publish either
	if r.n() != 2 || !hasRelayMarker(r.put(1)) {
		t.Fatalf("%d PUTs: %v", r.n(), r.puts)
	}
	if gap := r.putAt(1).Sub(r.putAt(0)); gap < 200*time.Millisecond {
		t.Fatalf("second PUT %v after the first", gap)
	}
}

// L2: a listen closed before `ready` (a stale replaced listen, 4004 relay_off) ends the wait at once.
func TestRelayFirstAListenClosedBeforeReadyEndsTheWait(t *testing.T) {
	r := newRelayFirstRig(t, true, 0, false, 0.3)
	r.noReady = true
	r.closeAfter = 50 * time.Millisecond
	t0 := time.Now()
	r.m.publishFirst()
	took := time.Since(t0)
	if took > time.Second || r.n() != 1 || hasRelayMarker(r.put(0)) {
		t.Fatalf("took %v, PUTs %v", took, r.puts)
	}
	if ev := r.h.evs("relay_listen_first"); len(ev) != 1 || ev[0]["up"] != false {
		t.Fatalf("events %v", ev)
	}
}

// N2: relay_first_s 0 means no wait (as in Python), not dur's "unset: 3 s".
func TestRelayFirstZeroMeansNoWait(t *testing.T) {
	// Production default when relay_first_s is unset remains 3s.
	if d := newRelayFirstRig(t, false, 0, false, 0.3).m.dur("relay_first_s"); d != 3*time.Second {
		t.Fatalf("default relay_first_s = %v, want 3s", d)
	}
	r := newRelayFirstRig(t, true, 2*time.Second, false, 0.3, 0)
	t0 := time.Now()
	r.m.publishFirst()
	if took := time.Since(t0); took > 300*time.Millisecond || r.n() != 1 || hasRelayMarker(r.put(0)) {
		t.Fatalf("took %v, PUTs %v", took, r.puts)
	}
}

// N4 (#3240 re-review): the registry counts its gap from a PUT's ARRIVAL, which a slow first PUT (a fresh TLS
// connection) can make late: a `ready` while it is in flight publishes a gap after that PUT CAME BACK.
func TestRelayReadyDuringASlowFirstPutWaitsTheGapFromItsAnswer(t *testing.T) {
	r := newRelayFirstRig(t, false, 0, false, 0.4)
	r.putDelay = 250 * time.Millisecond
	pubDone := make(chan struct{})
	go func() {
		defer close(pubDone)
		r.m.publishFirst() // no claim: the PUT goes out at once and takes 250 ms
	}()
	defer func() { <-pubDone }()
	r.waitPutStarted(t, 1, 3*time.Second)
	r.m.relayText(nil, map[string]any{"t": "ready", "v": json.Number("1")})
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 2 }) {
		t.Fatal("no second PUT")
	}
	r.mu.Lock()
	gap := r.at[1].Sub(r.done[0])
	r.mu.Unlock()
	if gap < 350*time.Millisecond || !hasRelayMarker(r.put(1)) {
		t.Fatalf("second PUT %v after the first came back: %v", gap, r.puts)
	}
}

// The last publish long ago: a marker change goes out at once, not a whole gap later.
func TestRelayMarkerChangeLongAfterAPublishGoesOutAtOnce(t *testing.T) {
	r := newRelayFirstRig(t, false, 0, false, 0.15)
	r.m.publishFirst()
	time.Sleep(220 * time.Millisecond)
	t0 := time.Now()
	r.m.relayText(nil, map[string]any{"t": "ready", "v": json.Number("1")})
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 2 }) {
		t.Fatal("no second PUT")
	}
	if d := r.putAt(1).Sub(t0); d > 300*time.Millisecond || !hasRelayMarker(r.put(1)) {
		t.Fatalf("second PUT %v after the change: %v", d, r.puts)
	}
}

// N4: the last publish long ago but another PUT on its way (a slow periodic one): the marker's publish waits for
// that PUT's answer and the gap after it, never a PUT overlapping it.
func TestRelayMarkerChangeWaitsForAPutInFlight(t *testing.T) {
	r := newRelayFirstRig(t, false, 0, false, 0.35)
	r.m.publishFirst()
	time.Sleep(420 * time.Millisecond)
	r.mu.Lock()
	r.putDelay = 250 * time.Millisecond
	r.mu.Unlock()
	pubDone := make(chan struct{})
	go func() {
		defer close(pubDone)
		_ = r.m.publish() // controlTick's periodic publish, slow
	}()
	defer func() { <-pubDone }()
	r.waitPutStarted(t, 2, 3*time.Second)
	r.m.relayText(nil, map[string]any{"t": "ready", "v": json.Number("1")})
	if !waitRelayFirst(t, 3*time.Second, func() bool { return r.n() >= 3 }) {
		t.Fatalf("%d PUTs", r.n())
	}
	r.mu.Lock()
	gap := r.at[2].Sub(r.done[1])
	r.mu.Unlock()
	if gap < 300*time.Millisecond {
		t.Fatalf("third PUT %v after the second came back", gap)
	}
}
