package status

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func int64Ptr(v int64) *int64 { return &v }

func setupW6TestCell(t *testing.T, tok, cell, iid string, srv *httptest.Server) string {
	t.Helper()
	dir := t.TempDir()
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", iid+".json"), map[string]any{
		"v": 1, "pid": os.Getpid(), "port": serverPort(t, srv), "token": tok,
		"cell": cell, "instance_id": iid, "started_at": "2026-12-26T18:00:00Z",
	})
	return dir
}

// TestW6OneMessageOneFlightToRealRecipient verifies that with 2+ up links where the recipient
// is NOT the first link in the list, sending 1 message produces exactly 1 flight to that exact peer
// (never guessed to the first link).
func TestW6OneMessageOneFlightToRealRecipient(t *testing.T) {
	const tok = "tok_w6_flight"
	var mu sync.Mutex
	var betaMsgsOut, betaMsgsIn, betaFramesOut, betaFramesIn int64
	var alphaFramesOut, alphaFramesIn int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		bOut, bIn, bFOut, bFIn := betaMsgsOut, betaMsgsIn, betaFramesOut, betaFramesIn
		aFOut, aFIn := alphaFramesOut, alphaFramesIn
		mu.Unlock()
		payload := map[string]any{
			"cell":        "cell-sender",
			"instance_id": "ins_sender",
			"impl":        "go",
			"version":     "1.0.8",
			"links":       3,
			"link_list": []map[string]any{
				// alpha is FIRST in link_list — must NOT receive any guessed flight!
				{
					"name": "alpha", "peer": "ins_alpha", "state": "up", "transport": "tls", "via": "direct",
					"msgs_in": int64Ptr(0), "msgs_out": int64Ptr(0), "frames_in": int64Ptr(aFIn), "frames_out": int64Ptr(aFOut),
				},
				// beta is SECOND — the real recipient.
				{
					"name": "beta", "peer": "ins_beta", "state": "up", "transport": "tls", "via": "direct",
					"msgs_in": int64Ptr(bIn), "msgs_out": int64Ptr(bOut), "frames_in": int64Ptr(bFIn), "frames_out": int64Ptr(bFOut),
				},
				// gamma is THIRD.
				{
					"name": "gamma", "peer": "ins_gamma", "state": "up", "transport": "relay", "via": "relay",
					"msgs_in": int64Ptr(0), "msgs_out": int64Ptr(0), "frames_in": int64Ptr(0), "frames_out": int64Ptr(0),
				},
			},
			"counters": map[string]int64{
				"msgs_in": bIn, "msgs_out": bOut,
				"frames_in": aFIn + bFIn, "frames_out": aFOut + bFOut,
			},
			"rates": map[string]int64{
				"frames_in_per_min": 0, "frames_out_per_min": 0, "msgs_in_per_min": 0, "msgs_out_per_min": 0,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	dir := setupW6TestCell(t, tok, "cell-sender", "ins_sender", srv)
	feed := NewFeedPaused(dir, srv.Client())

	// Poll 1: baseline seed — no flights yet.
	feed.PollOnce()
	if got := countFlights(feed.View().Recent); got != 0 {
		t.Fatalf("baseline poll expected 0 flights, got %d (%+v)", got, feed.View().Recent)
	}

	// Send exactly 1 message to beta (and add a keepalive frame on alpha at the same time!).
	mu.Lock()
	betaMsgsOut = 1
	betaFramesOut = 1
	alphaFramesOut = 1
	alphaFramesIn = 1
	mu.Unlock()

	feed.PollOnce()
	recent := feed.View().Recent
	var flights []Event
	for _, ev := range recent {
		if IsFlightEvent(ev) {
			flights = append(flights, ev)
		}
	}
	if len(flights) != 1 {
		t.Fatalf("expected exactly 1 flight for 1 message to beta, got %d: %+v", len(flights), recent)
	}
	if flights[0].Kind != "sent" || flights[0].Peer != "beta" || flights[0].Cell != "cell-sender" {
		t.Fatalf("expected sent flight cell-sender -> beta, got %+v", flights[0])
	}

	// Deliver 1 reply from beta -> exactly 1 more flight (delivered from beta).
	mu.Lock()
	betaMsgsIn = 1
	betaFramesIn = 1
	mu.Unlock()

	feed.PollOnce()
	recent2 := feed.View().Recent
	var flights2 []Event
	for _, ev := range recent2 {
		if IsFlightEvent(ev) {
			flights2 = append(flights2, ev)
		}
	}
	if len(flights2) != 2 {
		t.Fatalf("expected 2 total flights after 1 reply from beta, got %d: %+v", len(flights2), recent2)
	}
	if flights2[1].Kind != "delivered" || flights2[1].Peer != "beta" {
		t.Fatalf("expected delivered flight from beta, got %+v", flights2[1])
	}
}

// TestW6HourOfQuietKeepalivesZeroFlights simulates 3600s of ping/pong keepalives at ping_s = 25
// (144 pings + 144 pongs) and verifies ZERO flying message events are produced.
func TestW6HourOfQuietKeepalivesZeroFlights(t *testing.T) {
	const tok = "tok_w6_quiet"
	var mu sync.Mutex
	var pings, pongs int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		tx, rx := pings, pongs
		mu.Unlock()
		payload := map[string]any{
			"cell":        "cell-quiet",
			"instance_id": "ins_quiet",
			"impl":        "go",
			"version":     "1.0.8",
			"links":       2,
			"link_list": []map[string]any{
				{
					"name": "peer-a", "peer": "ins_a", "state": "up", "transport": "tls", "via": "direct",
					"msgs_in": int64Ptr(0), "msgs_out": int64Ptr(0), "frames_in": int64Ptr(rx), "frames_out": int64Ptr(tx),
				},
				{
					"name": "peer-b", "peer": "ins_b", "state": "up", "transport": "relay", "via": "relay",
					"msgs_in": int64Ptr(0), "msgs_out": int64Ptr(0), "frames_in": int64Ptr(rx), "frames_out": int64Ptr(tx),
				},
			},
			"counters": map[string]int64{
				"msgs_in": 0, "msgs_out": 0, "frames_in": rx * 2, "frames_out": tx * 2,
			},
			"rates": map[string]int64{
				"frames_in_per_min": 4, "frames_out_per_min": 4, "msgs_in_per_min": 0, "msgs_out_per_min": 0,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	dir := setupW6TestCell(t, tok, "cell-quiet", "ins_quiet", srv)
	feed := NewFeedPaused(dir, srv.Client())
	feed.PollOnce() // baseline

	// 3600s / 25s = 144 keepalive ping/pong cycles.
	for i := 1; i <= 144; i++ {
		mu.Lock()
		pings = int64(i)
		pongs = int64(i)
		mu.Unlock()
		feed.PollOnce()
	}

	feed.mu.Lock()
	allRecent := append([]Event(nil), feed.recent...)
	feed.mu.Unlock()

	if len(allRecent) == 0 {
		t.Fatalf("expected frame events to be recorded for quiet link glow")
	}
	if got := countFlights(allRecent); got != 0 {
		t.Fatalf("3600s of ping/pong keepalives must produce 0 flights, got %d", got)
	}
}

// TestW6LegacyStatusNoGuessedTarget verifies that when an older proxy omits per-link traffic
// counters in /v1/status, Feed never guesses the first up link and leaves Peer empty so the UI
// draws only a pulse at the cell.
func TestW6LegacyStatusNoGuessedTarget(t *testing.T) {
	const tok = "tok_w6_legacy"
	var mu sync.Mutex
	var msgsIn, msgsOut, framesIn, framesOut int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		mi, mo, fi, fo := msgsIn, msgsOut, framesIn, framesOut
		mu.Unlock()
		// Legacy W4 shape: link_list has NO msgs_in/msgs_out/frames_in/frames_out.
		payload := map[string]any{
			"cell":        "cell-legacy",
			"instance_id": "ins_legacy",
			"impl":        "go",
			"version":     "1.0.7",
			"links":       2,
			"link_list": []map[string]any{
				{"name": "alpha", "peer": "ins_alpha", "state": "up", "transport": "tls", "via": "direct", "last_seen": time.Now().UTC().Format(time.RFC3339)},
				{"name": "beta", "peer": "ins_beta", "state": "up", "transport": "tls", "via": "direct", "last_seen": time.Now().UTC().Format(time.RFC3339)},
			},
			"counters": map[string]int64{
				"msgs_in": mi, "msgs_out": mo, "frames_in": fi, "frames_out": fo,
			},
			"rates": map[string]int64{
				"frames_in_per_min": 0, "frames_out_per_min": 0, "msgs_in_per_min": 0, "msgs_out_per_min": 0,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	dir := setupW6TestCell(t, tok, "cell-legacy", "ins_legacy", srv)
	feed := NewFeedPaused(dir, srv.Client())
	feed.PollOnce() // baseline

	mu.Lock()
	msgsIn, msgsOut, framesIn, framesOut = 1, 1, 1, 1
	mu.Unlock()
	feed.PollOnce()

	recent := feed.View().Recent
	if len(recent) != 4 {
		t.Fatalf("expected 4 cell-only events (in, out, delivered, sent), got %d: %+v", len(recent), recent)
	}
	for _, ev := range recent {
		if ev.Peer != "" {
			t.Fatalf("legacy /v1/status must NOT guess a peer target, got event %+v", ev)
		}
		if IsFlightEvent(ev) {
			t.Fatalf("legacy /v1/status event without known target must NOT fly: %+v", ev)
		}
	}
}

// TestW6AnnounceTo15CellsZeroFlightsAndExcludedFromLiveAndBars verifies that one round of
// "announce" (ANNOUNCE_EVERY_S = 120) to 15 connected cells via proxy.log produces:
// - 0 flights
// - 0 entries in the default LIVE list (FilterLiveEvents with showSignals=false)
// - 15 entries when "Show connection signals" is enabled
// - 0 in MsgRateIn/MsgRateOut/RateIn/RateOut and the 60-minute message bars
// - 15 counted in SignalsHour and SignalsMin (for Diagnose).
func TestW6AnnounceTo15CellsZeroFlightsAndExcludedFromLiveAndBars(t *testing.T) {
	dir := t.TempDir()
	now := float64(time.Now().Unix())
	entries := make([]map[string]any, 0, 15)
	for i := 1; i <= 15; i++ {
		entries = append(entries, map[string]any{
			"t":    now - 1,
			"ev":   "link_tx",
			"peer": fmt.Sprintf("peer-%02d", i),
			"op":   "announce",
		})
	}
	writeProxyLog(t, dir, "cell-ann", entries)

	feed := NewFeedPaused(dir, nil)
	feed.PollOnce()
	live := feed.View()

	if got := countFlights(live.Recent); got != 0 {
		t.Fatalf("announce round to 15 cells must produce 0 flights, got %d", got)
	}
	if defLive := FilterLiveEvents(live.Recent, false); len(defLive) != 0 {
		t.Fatalf("default LIVE list must hide announce signals, got %d: %+v", len(defLive), defLive)
	}
	if sigLive := FilterLiveEvents(live.Recent, true); len(sigLive) != 15 {
		t.Fatalf("expected 15 announce signals when showSignals=true, got %d", len(sigLive))
	}
	if live.RateIn != 0 || live.RateOut != 0 || live.MsgRateIn != 0 || live.MsgRateOut != 0 {
		t.Fatalf("announce signals must not count in IN/OUT rates: %+v", live)
	}
	for i, b := range live.Series {
		if b[0] != 0 || b[1] != 0 {
			t.Fatalf("announce signals must not appear in message bars (bucket %d = %+v)", i, b)
		}
	}
	if live.SignalsHour != 15 || live.SignalsMin != 15 {
		t.Fatalf("expected SignalsHour=15 SignalsMin=15 for Diagnose, got hour=%d min=%d", live.SignalsHour, live.SignalsMin)
	}
}

// TestW6FilterLiveEventsHidesKeepaliveTicks verifies that FilterLiveEvents with showSignals=false
// excludes Op:"" keepalive frame ticks (Kind "in"/"out") while keeping delivered/sent and Op:"msg"
// rows, and that showSignals=true includes them.
func TestW6FilterLiveEventsHidesKeepaliveTicks(t *testing.T) {
	events := []Event{
		{T: 1, Cell: "cell-a", Kind: "in", Op: "", Peer: "peer-1"},
		{T: 2, Cell: "cell-a", Kind: "out", Op: "", Peer: "peer-1"},
		{T: 3, Cell: "cell-a", Kind: "in", Op: "ping", Peer: "peer-1"},
		{T: 4, Cell: "cell-a", Kind: "in", Op: "msg", Peer: "peer-1"},
		{T: 5, Cell: "cell-a", Kind: "out", Op: "msg", Peer: "peer-1"},
		{T: 6, Cell: "cell-a", Kind: "delivered", Peer: "peer-1"},
		{T: 7, Cell: "cell-a", Kind: "sent", Peer: "peer-1"},
	}

	def := FilterLiveEvents(events, false)
	if len(def) != 4 {
		t.Fatalf("expected 4 visible events with showSignals=false (msg in/out, delivered, sent), got %d: %+v", len(def), def)
	}
	wantT := []float64{4, 5, 6, 7}
	for i, wt := range wantT {
		if def[i].T != wt {
			t.Fatalf("def[%d]: expected T=%.0f, got %+v", i, wt, def[i])
		}
	}

	all := FilterLiveEvents(events, true)
	if len(all) != len(events) {
		t.Fatalf("expected all %d events with showSignals=true, got %d: %+v", len(events), len(all), all)
	}
}

func countFlights(events []Event) int {
	n := 0
	for _, e := range events {
		if IsFlightEvent(e) {
			n++
		}
	}
	return n
}
