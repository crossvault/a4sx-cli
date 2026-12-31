package proxy

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func mustInt64(t *testing.T, v any) int64 {
	t.Helper()
	n, ok := pyjson.Int(v)
	if !ok {
		t.Fatalf("expected JSON integer, got %T (%v)", v, v)
	}
	return n
}

// TestTrafficMetricsSlidingWindowDeterministic verifies monotonic counters and exact 60s
// sliding-window rollover/expiry with an injected deterministic clock.
func TestTrafficMetricsSlidingWindowDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	var m trafficMetrics
	m.nowFn = func() time.Time { return now }

	check := func(wantCounters, wantRates map[string]int64) {
		t.Helper()
		cObj, rObj := m.snapshot()
		for k, want := range wantCounters {
			got, ok := cObj.Get(k)
			if !ok || got.(int64) != want {
				t.Fatalf("counter %s = %v, want %d (at %v)", k, got, want, now)
			}
		}
		for k, want := range wantRates {
			got, ok := rObj.Get(k)
			if !ok || got.(int64) != want {
				t.Fatalf("rate %s = %v, want %d (at %v)", k, got, want, now)
			}
		}
	}

	// Zero state: all counters and rates start at 0.
	check(
		map[string]int64{"msgs_in": 0, "msgs_out": 0, "frames_in": 0, "frames_out": 0, "dropped": 0, "refused": 0},
		map[string]int64{"frames_in_per_min": 0, "frames_out_per_min": 0, "msgs_in_per_min": 0, "msgs_out_per_min": 0},
	)

	// t = 0: record events; unrelated events are ignored.
	m.recordEvent("link_rx")
	m.recordEvent("link_rx")
	m.recordEvent("link_tx")
	m.recordEvent("delivered")
	m.recordEvent("sent")
	m.recordEvent("drop")
	m.recordEvent("drop")
	m.recordEvent("refused")
	m.recordEvent("unrelated_event")
	check(
		map[string]int64{"msgs_in": 1, "msgs_out": 1, "frames_in": 2, "frames_out": 1, "dropped": 2, "refused": 1},
		map[string]int64{"frames_in_per_min": 2, "frames_out_per_min": 1, "msgs_in_per_min": 1, "msgs_out_per_min": 1},
	)

	// t = +30s: record more events; both t=0 and t=+30s are inside the 60s window.
	now = now.Add(30 * time.Second)
	m.recordEvent("link_rx")
	m.recordEvent("link_tx")
	m.recordEvent("link_tx")
	m.recordEvent("sent")
	check(
		map[string]int64{"msgs_in": 1, "msgs_out": 2, "frames_in": 3, "frames_out": 3, "dropped": 2},
		map[string]int64{"frames_in_per_min": 3, "frames_out_per_min": 3, "msgs_in_per_min": 1, "msgs_out_per_min": 2},
	)

	// t = +59s: t=0 is still within the 60-second window [0..59].
	now = now.Add(29 * time.Second)
	check(
		map[string]int64{"msgs_in": 1, "msgs_out": 2, "frames_in": 3, "frames_out": 3, "dropped": 2},
		map[string]int64{"frames_in_per_min": 3, "frames_out_per_min": 3, "msgs_in_per_min": 1, "msgs_out_per_min": 2},
	)

	// t = +60s: t=0 expires, t=+30s remains; monotonic counters never decrease.
	now = now.Add(1 * time.Second)
	check(
		map[string]int64{"msgs_in": 1, "msgs_out": 2, "frames_in": 3, "frames_out": 3, "dropped": 2},
		map[string]int64{"frames_in_per_min": 1, "frames_out_per_min": 2, "msgs_in_per_min": 0, "msgs_out_per_min": 1},
	)

	// t = +90s: t=+30s expires too -> rates return to 0, counters remain monotonic.
	now = now.Add(30 * time.Second)
	check(
		map[string]int64{"msgs_in": 1, "msgs_out": 2, "frames_in": 3, "frames_out": 3, "dropped": 2},
		map[string]int64{"frames_in_per_min": 0, "frames_out_per_min": 0, "msgs_in_per_min": 0, "msgs_out_per_min": 0},
	)

	// Ring wraparound (>120s later): old bucket is overwritten cleanly rather than added to.
	now = now.Add(60 * time.Second) // t = +150s, same slot as +30s
	m.recordEvent("link_rx")
	check(
		map[string]int64{"msgs_in": 1, "msgs_out": 2, "frames_in": 4, "frames_out": 3, "dropped": 2},
		map[string]int64{"frames_in_per_min": 1, "frames_out_per_min": 0, "msgs_in_per_min": 0, "msgs_out_per_min": 0},
	)
}

// TestAttachStatusTrayDataAndBackwardsCompat verifies W4 tray status data on claude-attach:
// impl, version, inbox, links (int preserved), link_list (body-free array), counters, and rates,
// accessible to a tray caller (valid bearer token, NO X-A4sx-Host) while refusing 401/403 callers.
func TestAttachStatusTrayDataAndBackwardsCompat(t *testing.T) {
	f := newAttachFixture(t)
	now := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)
	f.p.metrics.nowFn = func() time.Time { return now }

	// State file carries impl="go" and version=Version.
	stFile := attachReadJSON(f.ep.statePath)
	if stFile["impl"] != "go" || stFile["version"] != Version {
		t.Fatalf("state file impl/version: %v", stFile)
	}

	// Unauthenticated (401) and browser Origin (403) callers cannot read status data.
	if code, m := f.req(t, "GET", "/v1/status", nil, ""); code != 401 || m["counters"] != nil {
		t.Fatalf("unauth status: %d %v", code, m)
	}
	if code, m := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"Origin": "https://evil.test"}), ""); code != 403 || m["counters"] != nil {
		t.Fatalf("origin status: %d %v", code, m)
	}

	// Add three links of different kinds/states (local up, mesh LAN up, mesh relay down) with fake SPKI bytes.
	f.p.routes = map[string]*Route{}
	lLocal := newLink(f.p, "p-local-bob", nil, &RegEntry{Aid: "Ibob", Name: "bob"})
	lLocal.lastRx.Store(now.Add(-5 * time.Second).Unix())

	mlLan := &mesh.MeshLink{
		Peer:     "ins_MeshLanPeer01",
		Name:     "alice",
		Kind:     "tls",
		Path:     "lan",
		PeerSPKI: []byte("SECRET_SPKI_BYTES_DO_NOT_LEAK"),
	}
	lLan := &Link{p: f.p, Peer: mlLan.Peer, Mesh: true, MeshLink: mlLan, Kind: "tls", Entry: &RegEntry{Aid: "Ialice", Name: "alice"}}
	lLan.alive.Store(true)
	lLan.lastRx.Store(now.Add(-2 * time.Second).Unix())

	mlRelay := &mesh.MeshLink{
		Peer: "ins_MeshRelay02",
		Name: "zoe",
		Kind: "relay",
		Path: "relay",
	}
	lRelay := &Link{p: f.p, Peer: mlRelay.Peer, Mesh: true, MeshLink: mlRelay, Kind: "relay", Entry: &RegEntry{Aid: "Izoe", Name: "zoe"}}
	lRelay.alive.Store(false) // down

	f.p.mu.Lock()
	f.p.links[lLocal.Peer] = lLocal
	f.p.links[lLan.Peer] = lLan
	f.p.links[lRelay.Peer] = lRelay
	f.p.mu.Unlock()

	// Drive real traffic events.
	f.p.Event("link_rx", "peer", lLan.Peer, "op", "msg", "msg_id", "m1")
	f.p.Event("delivered", "msg_id", "m1", "from_name", "alice", "mode", "prompting")
	f.p.Event("link_tx", "peer", lLan.Peer, "op", "msg", "msg_id", "m2")
	f.p.Event("sent", "msg_id", "m2", "to", "alice", "via", lLan.Peer, "rcpt", true)
	f.p.Event("drop", "reason", "rate_limited", "peer", lLocal.Peer)

	// Plain GET /v1/status (unbound tray call): gets impl, version, inbox, links int, counters, rates,
	// and MUST omit link_list (QUESTION #3442-L: link_list is opt-in via ?detail=links).
	code, m := f.req(t, "GET", "/v1/status", f.auth(nil), "")
	if code != 200 {
		t.Fatalf("tray status code = %d, body = %v", code, m)
	}
	if m["impl"] != "go" || m["version"] != Version {
		t.Fatalf("impl/version = %v / %v", m["impl"], m["version"])
	}
	if m["bound"] != false || m["watching"] != false {
		t.Fatalf("tray bound/watching = %v / %v", m["bound"], m["watching"])
	}
	if _, ok := m["inbox"].(bool); !ok {
		t.Fatalf("inbox not bool: %T (%v)", m["inbox"], m["inbox"])
	}
	// Backwards-compatible `links` integer count counts ONLY alive links (2 of 3).
	if got := mustInt64(t, m["links"]); got != 2 {
		t.Fatalf("links int count = %d, want 2", got)
	}
	if _, leaked := m["link_list"]; leaked {
		t.Fatalf("plain unbound /v1/status must omit link_list, got %v", m["link_list"])
	}

	// Plain GET /v1/status (bound call): MUST ALSO omit link_list unless ?detail=links is requested.
	code, plainBound := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if code != 200 || plainBound["bound"] != true {
		t.Fatalf("plain bound status: %d %v", code, plainBound)
	}
	if _, leaked := plainBound["link_list"]; leaked {
		t.Fatalf("plain bound /v1/status must omit link_list, got %v", plainBound["link_list"])
	}

	// Counters & rates match recorded events.
	counters, ok := m["counters"].(map[string]any)
	if !ok {
		t.Fatalf("counters missing: %v", m)
	}
	if mustInt64(t, counters["msgs_in"]) != 1 || mustInt64(t, counters["msgs_out"]) != 1 ||
		mustInt64(t, counters["frames_in"]) != 1 || mustInt64(t, counters["frames_out"]) != 1 ||
		mustInt64(t, counters["dropped"]) != 1 {
		t.Fatalf("counters = %v", counters)
	}
	rates, ok := m["rates"].(map[string]any)
	if !ok {
		t.Fatalf("rates missing: %v", m)
	}
	if mustInt64(t, rates["msgs_in_per_min"]) != 1 || mustInt64(t, rates["msgs_out_per_min"]) != 1 ||
		mustInt64(t, rates["frames_in_per_min"]) != 1 || mustInt64(t, rates["frames_out_per_min"]) != 1 {
		t.Fatalf("rates = %v", rates)
	}

	// Opt-in GET /v1/status?detail=links works for BOTH unbound tray and bound callers,
	// returning `link_list` sorted by name (alice, bob, zoe) and never leaking token or SPKI bytes.
	wantLinks := []struct {
		name, peer, state, transport, via string
		hasLastSeen                       bool
	}{
		{"alice", "ins_MeshLanPeer01", "up", "tls", "lan", true},
		{"bob", "p-local-bob", "up", "local", "local", true},
		{"zoe", "ins_MeshRelay02", "down", "relay", "relay", false},
	}
	for _, tc := range []struct {
		label string
		hdr   map[string]string
		bound bool
	}{
		{"unbound_tray", f.auth(nil), false},
		{"bound_caller", f.auth(map[string]string{"X-A4sx-Host": f.host}), true},
	} {
		code, dm := f.req(t, "GET", "/v1/status?detail=links", tc.hdr, "")
		if code != 200 || dm["bound"] != tc.bound {
			t.Fatalf("%s detail=links status: %d %v", tc.label, code, dm)
		}
		if got := mustInt64(t, dm["links"]); got != 2 {
			t.Fatalf("%s links int count = %d, want 2", tc.label, got)
		}
		ll, ok := dm["link_list"].([]any)
		if !ok || len(ll) != 3 {
			t.Fatalf("%s link_list = %v", tc.label, dm["link_list"])
		}
		for i, w := range wantLinks {
			row, ok := ll[i].(map[string]any)
			if !ok {
				t.Fatalf("%s link_list[%d] not object: %v", tc.label, i, ll[i])
			}
			if row["name"] != w.name || row["peer"] != w.peer || row["state"] != w.state ||
				row["transport"] != w.transport || row["via"] != w.via {
				t.Fatalf("%s link_list[%d] = %v, want %+v", tc.label, i, row, w)
			}
			if w.hasLastSeen {
				if ls, ok := row["last_seen"].(string); !ok || ls == "" {
					t.Fatalf("%s link_list[%d] last_seen = %v", tc.label, i, row["last_seen"])
				}
			} else if row["last_seen"] != nil {
				t.Fatalf("%s link_list[%d] expected nil last_seen, got %v", tc.label, i, row["last_seen"])
			}
		}
		raw, _ := json.Marshal(dm)
		if strings.Contains(string(raw), f.ep.token) || strings.Contains(string(raw), "SECRET_SPKI") {
			t.Fatalf("%s /v1/status?detail=links leaked secret material: %s", tc.label, raw)
		}
	}
}

// TestAgyAttachStatusTrayDataAndGating verifies W4 tray fields on agy-attach:
// tray callers (valid bearer, no X-A4sx-Host) see impl, version, inbox (push_ready && active binding),
// counters, rates, links, link_list — while messages & notices remain strictly bound-only and
// message bodies never appear in /v1/status.
func TestAgyAttachStatusTrayDataAndGating(t *testing.T) {
	f := newAgyFixture(t, false) // unbound initially

	// Unbound with pushReady=true: inbox MUST still be false (no bound session).
	f.ep.setPushReady(true)
	code, st := f.req(t, "GET", "/v1/status", f.auth(nil), "")
	if code != 200 || st["impl"] != "go" || st["version"] != Version || st["inbox"] != false {
		t.Fatalf("unbound agy status: %d %v", code, st)
	}
	if _, leaked := st["link_list"]; leaked {
		t.Fatalf("unbound agy /v1/status must omit link_list, got %v", st["link_list"])
	}

	// Bind session and deliver one pushed message + one local notice.
	bindTo(t, f.dir, agyTestConvID, agyTestIID, 2)
	body := "TOP_SECRET_MESSAGE_BODY_42"
	text := harness.RelayFirst + "bob (mesh)]\n" + body + "\n" + harness.RelayLast + "m1]"
	if !f.p.Deliver("bob (in Team)", "", "direct", text, "01TRAY01.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("push deliver failed")
	}
	if !f.p.Deliver(ProxyNoticeLabel, "", "prompting", "[a4sx notice] test notice", "n-tray-1", deliverOpts{notice: true}) {
		t.Fatal("notice deliver failed")
	}

	// Tray call (Bearer token, NO X-A4sx-Host): inbox=true, counters incremented, ZERO leak of messages/notices/body!
	code, traySt := f.req(t, "GET", "/v1/status", f.auth(nil), "")
	if code != 200 || traySt["bound"] != false || traySt["inbox"] != true || traySt["push_ready"] != true ||
		traySt["impl"] != "go" || traySt["version"] != Version {
		t.Fatalf("tray agy status: %d %v", code, traySt)
	}
	if _, leaked := traySt["messages"]; leaked {
		t.Fatalf("tray agy status leaked messages: %v", traySt)
	}
	if _, leaked := traySt["notices"]; leaked {
		t.Fatalf("tray agy status leaked notices: %v", traySt)
	}
	if _, leaked := traySt["link_list"]; leaked {
		t.Fatalf("unbound tray agy status leaked link_list: %v", traySt)
	}
	c := traySt["counters"].(map[string]any)
	if mustInt64(t, c["msgs_in"]) != 2 { // 1 peer message + 1 notice delivered
		t.Fatalf("agy counters msgs_in = %v, want 2", c["msgs_in"])
	}
	raw, _ := json.Marshal(traySt)
	if strings.Contains(string(raw), body) || strings.Contains(string(raw), f.ep.token) {
		t.Fatalf("tray agy status leaked body or token: %s", raw)
	}

	// Pull-only fallback (pushReady=false): inbox MUST flip back to false.
	f.ep.setPushReady(false)
	code, pullSt := f.req(t, "GET", "/v1/status", f.auth(nil), "")
	if code != 200 || pullSt["inbox"] != false || pullSt["push_ready"] != false {
		t.Fatalf("pull-only agy status: %d %v", code, pullSt)
	}

	// Bound caller WITH X-A4sx-Host still gets messages + notices + W4 tray fields.
	f.ep.setPushReady(true)
	code, boundSt := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if code != 200 || boundSt["bound"] != true || boundSt["inbox"] != true {
		t.Fatalf("bound agy status: %d %v", code, boundSt)
	}
	if msgs, ok := boundSt["messages"].([]any); !ok || len(msgs) != 1 {
		t.Fatalf("bound agy status messages = %v", boundSt["messages"])
	}
	if notices, ok := boundSt["notices"].([]any); !ok || len(notices) != 1 {
		t.Fatalf("bound agy status notices = %v", boundSt["notices"])
	}
	if _, leaked := boundSt["link_list"]; leaked {
		t.Fatalf("plain bound agy /v1/status must omit link_list, got %v", boundSt["link_list"])
	}
	// Opt-in ?detail=links returns link_list for both unbound tray and bound agy callers.
	code, trayDetail := f.req(t, "GET", "/v1/status?detail=links", f.auth(nil), "")
	if code != 200 || trayDetail["bound"] != false {
		t.Fatalf("tray agy detail=links status: %d %v", code, trayDetail)
	}
	if ll, ok := trayDetail["link_list"].([]any); !ok || len(ll) != 0 {
		t.Fatalf("tray agy detail=links expected empty link_list [], got %T %v", trayDetail["link_list"], trayDetail["link_list"])
	}
	if _, leaked := trayDetail["messages"]; leaked {
		t.Fatalf("tray agy detail=links leaked messages: %v", trayDetail)
	}
	code, boundDetail := f.req(t, "GET", "/v1/status?detail=links", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if code != 200 || boundDetail["bound"] != true {
		t.Fatalf("bound agy detail=links status: %d %v", code, boundDetail)
	}
	if ll, ok := boundDetail["link_list"].([]any); !ok || len(ll) != 0 {
		t.Fatalf("bound agy detail=links expected empty link_list [], got %T %v", boundDetail["link_list"], boundDetail["link_list"])
	}
	rawBound, _ := json.Marshal(boundSt)
	if strings.Contains(string(rawBound), body) {
		t.Fatalf("bound agy status leaked message body: %s", rawBound)
	}
}

// TestStatusMetricsConcurrentRace hammers counters, rates, link updates, and HTTP /v1/status
// polling concurrently to verify race-freedom under `go test -race`.
func TestStatusMetricsConcurrentRace(t *testing.T) {
	f := newAttachFixture(t)
	l := newLink(f.p, "p-race-peer", nil, &RegEntry{Aid: "Ipeer", Name: "peer"})
	f.p.mu.Lock()
	f.p.links[l.Peer] = l
	f.p.mu.Unlock()

	var wg sync.WaitGroup
	var stop atomic.Bool
	const writers = 4
	const perWriter = 50

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				l.touchRx()
				f.p.metrics.recordEvent("link_rx")
				f.p.metrics.recordEvent("link_tx")
				f.p.metrics.recordEvent("delivered")
				f.p.metrics.recordEvent("sent")
				f.p.metrics.recordEvent("drop")
				f.p.metrics.recordEvent("refused")
			}
		}()
	}

	// Concurrent link state flipper & HTTP /v1/status readers.
	wg.Add(2)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			l.alive.Store(!l.alive.Load())
			time.Sleep(time.Millisecond)
		}
		l.alive.Store(true)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			code, m := f.req(t, "GET", "/v1/status", f.auth(nil), "")
			if code != 200 {
				t.Errorf("concurrent status code = %d", code)
				return
			}
			c, _ := m["counters"].(map[string]any)
			if c == nil {
				t.Errorf("missing concurrent counters: %v", m)
				return
			}
			if n, ok := pyjson.Int(c["frames_in"]); !ok || n < 0 {
				t.Errorf("bad concurrent frames_in: %v", c["frames_in"])
				return
			}
		}
		stop.Store(true)
	}()

	wg.Wait()

	code, m := f.req(t, "GET", "/v1/status", f.auth(nil), "")
	if code != 200 {
		t.Fatalf("final status code = %d", code)
	}
	want := int64(writers * perWriter)
	c := m["counters"].(map[string]any)
	for _, k := range []string{"msgs_in", "msgs_out", "frames_in", "frames_out", "dropped", "refused"} {
		if got := mustInt64(t, c[k]); got != want {
			t.Fatalf("final counter %s = %d, want %d", k, got, want)
		}
	}
	r := m["rates"].(map[string]any)
	for _, k := range []string{"msgs_in_per_min", "msgs_out_per_min", "frames_in_per_min", "frames_out_per_min"} {
		if got := mustInt64(t, r[k]); got != want {
			t.Fatalf("final rate %s = %d, want %d", k, got, want)
		}
	}
}

// TestLinkNameLockedDeterministic verifies linkNameLocked picks the lexicographically smallest
// matching route or cell name rather than relying on random Go map iteration order (N4).
func TestLinkNameLockedDeterministic(t *testing.T) {
	p := &Proxy{
		links:  map[string]*Link{},
		routes: map[string]*Route{},
		cells:  map[string]*cellMem{},
	}
	l := &Link{p: p, Peer: "p-shared-local"}
	l.alive.Store(true)
	p.links[l.Peer] = l

	// Multiple routes pointing to the same local link: must always pick "alpha".
	for _, name := range []string{"zoe", "charlie", "alpha", "bravo"} {
		p.routes[name] = &Route{Name: name, Origin: l.Peer, Link: l}
	}
	for i := 0; i < 50; i++ {
		live, list := p.linkStatusSnapshot()
		if live != 1 || len(list) != 1 {
			t.Fatalf("iter %d: live=%d list=%v", i, live, list)
		}
		got, _ := list[0].(pyjson.Obj).Get("name")
		if got != "alpha" {
			t.Fatalf("iter %d: route name = %v, want alpha", i, got)
		}
	}

	// Fallback to p.cells when no route/Entry/MeshLink name matches: must always pick "cell-a".
	p.routes = map[string]*Route{}
	for _, name := range []string{"cell-z", "cell-m", "cell-a", "cell-b"} {
		p.cells[name] = &cellMem{iid: l.Peer}
	}
	for i := 0; i < 50; i++ {
		_, list := p.linkStatusSnapshot()
		got, _ := list[0].(pyjson.Obj).Get("name")
		if got != "cell-a" {
			t.Fatalf("iter %d: cell name = %v, want cell-a", i, got)
		}
	}
}
