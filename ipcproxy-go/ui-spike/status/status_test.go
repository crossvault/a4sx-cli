package status

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func serverPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse server port %q: %v", u.Port(), err)
	}
	return p
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writeProxyLog(t *testing.T, a4sxDir, cell string, lines []map[string]any) {
	t.Helper()
	p := filepath.Join(a4sxDir, "agents", cell, "state", "proxy.log")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatalf("mkdir proxy.log: %v", err)
	}
	var sb strings.Builder
	for _, line := range lines {
		b, err := json.Marshal(line)
		if err != nil {
			t.Fatalf("marshal log line: %v", err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write proxy.log: %v", err)
	}
}

func TestDecodeProxyStatusW4(t *testing.T) {
	raw := []byte(`{
		"cell": "cell-alpha",
		"mesh_id": "msh_123",
		"mesh_name": "dev-mesh",
		"instance_id": "ins_alpha",
		"impl": "go",
		"version": "0.12.23",
		"client_version": "0.860.0",
		"inbox": true,
		"mesh": "up",
		"watchers": 1,
		"bound": true,
		"watching": true,
		"links": 2,
		"link_list": [
			{"name": "peer-lan", "peer": "ins_p1", "state": "up", "transport": "tls", "via": "lan", "last_seen": "2026-12-19T12:00:00Z"},
			{"name": "peer-rel", "peer": "ins_p2", "state": "up", "transport": "relay", "via": "relay", "last_seen": null},
			{"name": "peer-off", "peer": "ins_p3", "state": "down", "transport": "tls", "via": "direct", "last_seen": null}
		],
		"counters": {"msgs_in": 11, "msgs_out": 9, "frames_in": 120, "frames_out": 85, "dropped": 1},
		"rates": {"frames_in_per_min": 14, "frames_out_per_min": 6, "msgs_in_per_min": 3, "msgs_out_per_min": 2}
	}`)

	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus: %v", err)
	}
	if !ps.Reachable || !ps.HasW4Metrics() || !ps.HasW4Links() {
		t.Fatalf("expected reachable W4 status, got %+v", ps)
	}
	if ps.Impl != "go" || ps.Version != "0.12.23" || !ps.Inbox {
		t.Fatalf("unexpected impl/version/inbox: %+v", ps)
	}
	if ps.LinkCount != 2 || len(ps.Links) != 3 || ps.RelayLinkCount() != 1 {
		t.Fatalf("unexpected links: count=%d len=%d relay=%d", ps.LinkCount, len(ps.Links), ps.RelayLinkCount())
	}
	if ps.Counters == nil || ps.Counters.FramesIn != 120 || ps.Counters.MsgsIn != 11 || ps.Counters.Dropped != 1 {
		t.Fatalf("unexpected counters: %+v", ps.Counters)
	}
	if ps.Rates == nil || ps.Rates.FramesInPerMin != 14 || ps.Rates.FramesOutPerMin != 6 {
		t.Fatalf("unexpected rates: %+v", ps.Rates)
	}
	if ps.AgyAttach {
		t.Fatalf("expected AgyAttach=false for Claude cell")
	}
}

func TestDecodeProxyStatusLegacy(t *testing.T) {
	raw := []byte(`{
		"cell": "cell-old",
		"instance_id": "ins_old",
		"links": 3,
		"watchers": 1,
		"bound": true,
		"inbox": false,
		"mesh": "up",
		"impl": "python",
		"version": "0.10.0"
	}`)

	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus legacy: %v", err)
	}
	if !ps.Reachable || ps.LinkCount != 3 {
		t.Fatalf("unexpected legacy status: %+v", ps)
	}
	if ps.HasW4Metrics() || ps.HasW4Links() {
		t.Fatalf("legacy status must not claim W4 metrics or link_list: %+v", ps)
	}
	if ps.Counters != nil || ps.Rates != nil || len(ps.Links) != 0 {
		t.Fatalf("legacy status should have nil W4 fields: %+v", ps)
	}
}

func TestPythonIPCProxyStatusCompat(t *testing.T) {
	// Exact payload shape returned by Python cli/ipc_proxy.py GET /v1/status:
	// omits Go-only fields (impl, version, counters, rates, link_list, agy_attach,
	// push_ready, conversation_id, harness, rate_limits) and includes Python-specific
	// identity/watch fields plus nullable strings.
	t.Run("decode_populated_python_payload", func(t *testing.T) {
		raw := []byte(`{
			"cell": "cell-py",
			"mesh_id": "msh_py01",
			"mesh_name": "PyMesh",
			"instance_id": "ins_py01",
			"links": 2,
			"watchers": 1,
			"bound": true,
			"watching": true,
			"inbox": true,
			"day0_ws": false,
			"mesh": "up",
			"mesh_why": null,
			"no_out_rules": false,
			"python": "/usr/bin/python3",
			"proxy_sha": "0123456789abcdef",
			"client_version": "0.860.0",
			"watch_origin": "plugin"
		}`)

		ps, err := DecodeProxyStatus(raw)
		if err != nil {
			t.Fatalf("DecodeProxyStatus(python): %v", err)
		}
		if !ps.Reachable || ps.Error != "" {
			t.Fatalf("expected reachable error-free status, got %+v", ps)
		}
		if ps.Cell != "cell-py" || ps.InstanceID != "ins_py01" || ps.MeshID != "msh_py01" || ps.MeshName != "PyMesh" {
			t.Fatalf("unexpected identity fields: %+v", ps)
		}
		if ps.LinkCount != 2 || ps.Watchers != 1 || !ps.Bound || !ps.Watching || !ps.Inbox || ps.Mesh != "up" || ps.ClientVersion != "0.860.0" {
			t.Fatalf("unexpected live Python fields: %+v", ps)
		}
		if ps.Impl != "" || ps.Version != "" || ps.Counters != nil || ps.Rates != nil || ps.Links != nil || ps.HasLinks || ps.RateLimits != nil {
			t.Fatalf("expected omitted Go-only fields to stay zero/nil, got %+v", ps)
		}
		if ps.HasW4Metrics() || ps.HasW4Links() || ps.RelayLinkCount() != 0 {
			t.Fatalf("Python payload must not report W4 metrics/links/relay: %+v", ps)
		}
	})

	t.Run("decode_nullable_stopped_python_payload", func(t *testing.T) {
		raw := []byte(`{
			"cell": "cell-py-stopped",
			"mesh_id": null,
			"mesh_name": null,
			"instance_id": "ins_py02",
			"links": 0,
			"watchers": 0,
			"bound": false,
			"watching": false,
			"inbox": false,
			"day0_ws": false,
			"mesh": "stopped",
			"mesh_why": "openssl cannot sign",
			"no_out_rules": true,
			"python": "C:\\Python312\\python.exe",
			"proxy_sha": "fedcba9876543210",
			"client_version": null,
			"watch_origin": null
		}`)

		ps, err := DecodeProxyStatus(raw)
		if err != nil {
			t.Fatalf("DecodeProxyStatus(python stopped): %v", err)
		}
		if !ps.Reachable || ps.Mesh != "stopped" || ps.MeshWhy != "openssl cannot sign" || !ps.NoOutRules {
			t.Fatalf("unexpected stopped Python status: %+v", ps)
		}
		if ps.MeshID != "" || ps.MeshName != "" || ps.ClientVersion != "" || ps.LinkCount != 0 {
			t.Fatalf("expected null strings and zero links decoded cleanly, got %+v", ps)
		}
		if ps.HasW4Metrics() || ps.HasW4Links() || ps.RelayLinkCount() != 0 {
			t.Fatalf("stopped Python payload must not claim W4 fields: %+v", ps)
		}
	})

	t.Run("poll_feed_and_snapshot_with_python_proxy", func(t *testing.T) {
		const tok = "tok_py_compat_secret"
		pySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+tok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"cell": "cell-py-live",
				"mesh_id": "msh_pylive",
				"mesh_name": "PyTeam",
				"instance_id": "ins_pylive",
				"links": 2,
				"watchers": 1,
				"bound": true,
				"watching": false,
				"inbox": true,
				"day0_ws": false,
				"mesh": "up",
				"mesh_why": null,
				"no_out_rules": false,
				"python": "/usr/bin/python3",
				"proxy_sha": "aabbccdd",
				"client_version": "0.860.0",
				"watch_origin": null
			}`))
		}))
		defer pySrv.Close()

		dir := t.TempDir()
		claudeDir := filepath.Join(dir, "claude-sessions")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatalf("mkdir claudeDir: %v", err)
		}
		// Python ipc_proxy.py write_state() shape (no impl, version, harness, agy_attach).
		writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_pylive.json"), map[string]any{
			"v":              1,
			"pid":            os.Getpid(),
			"port":           serverPort(t, pySrv),
			"token":          tok,
			"cell":           "cell-py-live",
			"mesh_id":        "msh_pylive",
			"instance_id":    "ins_pylive",
			"started_at":     "2026-12-20T01:00:00Z",
			"day0_ws":        false,
			"python":         "/usr/bin/python3",
			"proxy_sha":      "aabbccdd",
			"client_version": "0.860.0",
		})
		writeJSONFile(t, filepath.Join(dir, "attach", "bindings.json"), map[string]any{
			"v": 1,
			"sessions": map[string]any{
				"sess-py": map[string]any{"instance_id": "ins_pylive"},
			},
		})

		// 1. PollProxyStatusesWithClient decodes Python /v1/status cleanly.
		statuses := PollProxyStatusesWithClient(dir, pySrv.Client())
		ps, ok := statuses["cell-py-live"]
		if !ok || !ps.Reachable || ps.Error != "" {
			t.Fatalf("expected reachable Python proxy status, got ok=%v ps=%+v", ok, ps)
		}
		if ps.LinkCount != 2 || ps.Watchers != 1 || !ps.Bound || !ps.Inbox || ps.Mesh != "up" || ps.MeshName != "PyTeam" || ps.ClientVersion != "0.860.0" {
			t.Fatalf("unexpected polled Python status: %+v", ps)
		}
		if ps.Version != "" || ps.Impl != "" || ps.Counters != nil || ps.Rates != nil || ps.HasW4Metrics() || ps.HasW4Links() {
			t.Fatalf("expected omitted Go-only fields to stay empty/nil, got %+v", ps)
		}

		// 2. Feed handles Python proxy gracefully even with no proxy.log yet.
		feed := NewFeedPaused(dir, pySrv.Client())
		feed.PollOnce()
		liveNoLog := feed.View()
		if liveNoLog.Source != "none" || liveNoLog.RateIn != 0 || liveNoLog.RateOut != 0 || len(liveNoLog.Links) != 0 || len(liveNoLog.Series) != 60 {
			t.Fatalf("unexpected Feed.View() without proxy.log: %+v", liveNoLog)
		}
		if !liveNoLog.Proxies["cell-py-live"].Reachable || liveNoLog.Proxies["cell-py-live"].LinkCount != 2 {
			t.Fatalf("expected live Python proxy retained in Feed.View(): %+v", liveNoLog.Proxies["cell-py-live"])
		}
		if b, err := json.Marshal(liveNoLog); err != nil || strings.Contains(string(b), tok) {
			t.Fatalf("marshal Live failed or leaked token: err=%v", err)
		}

		// 3. When proxy.log is present, Feed seamlessly falls back to proxy.log for metrics & links.
		now := float64(time.Now().Unix())
		writeProxyLog(t, dir, "cell-py-live", []map[string]any{
			{"t": now - 6, "ev": "mesh_link_up", "peer": "peer-py", "transport": "direct"},
			{"t": now - 2, "ev": "link_rx", "peer": "peer-py", "op": "msg"},
		})
		feed.PollOnce()
		liveWithLog := feed.View()
		if liveWithLog.Source != "proxy.log" || liveWithLog.RateIn != 1 || len(liveWithLog.Links) != 1 || liveWithLog.Links[0].Peer != "peer-py" {
			t.Fatalf("expected proxy.log fallback for Python proxy, got source=%q rateIn=%d links=%+v", liveWithLog.Source, liveWithLog.RateIn, liveWithLog.Links)
		}

		// 4. Snapshot (TakeInDir) overlays what Python /v1/status provides with zero errors/panics.
		orig := snapshotJSONFn
		t.Cleanup(func() { snapshotJSONFn = orig })
		snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
			if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
				return map[string]any{"cells": []any{map[string]any{"name": "cell-py-live", "instance_id": "ins_pylive"}}}, nil
			}
			return map[string]any{}, nil
		}
		snap := TakeInDir(Amdx{}, dir, claudeDir, pySrv.Client())
		if len(snap.Errors) != 0 {
			t.Fatalf("expected zero snapshot errors, got %+v", snap.Errors)
		}
		if snap.StatusSource != "hybrid" {
			t.Fatalf("expected StatusSource=hybrid for reachable non-W4 Python proxy, got %q", snap.StatusSource)
		}
		fl := snap.Flows["cell-py-live"]
		if fl.State != "running" || fl.Links != 2 || fl.Mesh != "up" || !fl.Inbox || fl.Version != "" || fl.Impl != "" {
			t.Fatalf("unexpected Flow from Python proxy: %+v", fl)
		}
		if len(snap.Sessions) != 1 || snap.Sessions[0].Cell != "cell-py-live" || snap.Sessions[0].Mesh != "PyTeam" || snap.Sessions[0].Inbox != "pipe" {
			t.Fatalf("unexpected enriched Session from Python proxy: %+v", snap.Sessions)
		}
		if b, err := json.Marshal(snap); err != nil || strings.Contains(string(b), tok) {
			t.Fatalf("marshal Snapshot failed or leaked token: err=%v", err)
		}
	})
}

func TestDecodeProxyStatusArrayLinksAndAgyAttach(t *testing.T) {
	raw := []byte(`{
		"cell": "agy-cell",
		"instance_id": "ins_agy",
		"impl": "go",
		"version": "0.12.23",
		"inbox": true,
		"agy_attach": true,
		"push_ready": true,
		"conversation_id": "conv-1234",
		"links": [
			{"name": "peer-a", "peer": "ins_a", "state": "up", "transport": "tls", "via": "direct"}
		]
	}`)

	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus agy: %v", err)
	}
	if !ps.AgyAttach || ps.Harness != "agy-attach" || !ps.PushReady || ps.ConversationID != "conv-1234" {
		t.Fatalf("expected agy-attach detection, got %+v", ps)
	}
	if !ps.HasW4Links() || ps.LinkCount != 1 || len(ps.Links) != 1 {
		t.Fatalf("expected array links support, got count=%d links=%+v", ps.LinkCount, ps.Links)
	}

	rawHarnessOnly := []byte(`{"cell":"agy2","harness":"agy-attach","links":0}`)
	ps2, err := DecodeProxyStatus(rawHarnessOnly)
	if err != nil {
		t.Fatalf("DecodeProxyStatus harness-only: %v", err)
	}
	if !ps2.AgyAttach || ps2.Harness != "agy-attach" {
		t.Fatalf("expected harness='agy-attach' to set AgyAttach=true, got %+v", ps2)
	}
}

func TestPollProxyStatusesAuthAndNoSecretLeak(t *testing.T) {
	const secretToken = "tok_super_secret_do_not_expose_999"
	var mu sync.Mutex
	var sawAuth string
	var sawOrigin bool
	var sawMethod string
	var sawRequestURI string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, has := r.Header["Origin"]; has {
			mu.Lock()
			sawOrigin = true
			mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}
		auth := r.Header.Get("Authorization")
		mu.Lock()
		sawMethod = r.Method
		sawRequestURI = r.URL.RequestURI()
		sawAuth = auth
		mu.Unlock()
		if auth != "Bearer "+secretToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"cell": "cell-sec",
			"instance_id": "ins_sec",
			"impl": "go",
			"version": "0.12.23",
			"inbox": true,
			"links": 1,
			"link_list": [{"name":"peer-1","peer":"ins_1","state":"up","transport":"tls","via":"direct"}],
			"counters": {"msgs_in":1,"msgs_out":2,"frames_in":3,"frames_out":4,"dropped":0},
			"rates": {"frames_in_per_min":3,"frames_out_per_min":4,"msgs_in_per_min":1,"msgs_out_per_min":2}
		}`))
	}))
	defer srv.Close()

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer badSrv.Close()

	dir := t.TempDir()
	livePID := os.Getpid()
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_sec.json"), map[string]any{
		"v": 1, "pid": livePID, "port": serverPort(t, srv), "token": secretToken,
		"cell": "cell-sec", "instance_id": "ins_sec", "started_at": "2026-12-19T11:00:00Z",
	})
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_bad.json"), map[string]any{
		"v": 1, "pid": livePID, "port": serverPort(t, badSrv), "token": "wrong_tok",
		"cell": "cell-bad", "instance_id": "ins_bad",
	})

	statuses := PollProxyStatusesWithClient(dir, srv.Client())
	mu.Lock()
	gotOrigin, gotAuth, gotMethod, gotRequestURI := sawOrigin, sawAuth, sawMethod, sawRequestURI
	mu.Unlock()
	if gotOrigin {
		t.Fatalf("proxy request must never include an Origin header")
	}
	if gotAuth != "Bearer "+secretToken {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotMethod != http.MethodGet || gotRequestURI != "/v1/status?detail=links" {
		t.Fatalf("unexpected proxy status request: %s %q (want GET /v1/status?detail=links)", gotMethod, gotRequestURI)
	}
	ps := statuses["cell-sec"]
	if !ps.Reachable || ps.Impl != "go" || !ps.HasW4Metrics() {
		t.Fatalf("expected reachable cell-sec, got %+v", ps)
	}
	bad := statuses["cell-bad"]
	if bad.Reachable || bad.Error != "http 401" {
		t.Fatalf("expected 401 unreachable cell-bad, got %+v", bad)
	}
	b, err := json.Marshal(statuses)
	if err != nil {
		t.Fatalf("marshal statuses: %v", err)
	}
	if strings.Contains(string(b), secretToken) || strings.Contains(string(b), "wrong_tok") {
		t.Fatalf("bearer token leaked into serialized ProxyStatus JSON!")
	}
}

func TestFeedUsesW4StatusWithoutProxyLog(t *testing.T) {
	const tok = "tok_w4_feed"
	var framesIn, msgsIn atomic.Int64
	framesIn.Store(100)
	msgsIn.Store(25)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fi := framesIn.Load()
		mi := msgsIn.Load()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{
			"cell": "cell-w4",
			"instance_id": "ins_w4",
			"impl": "go",
			"version": "0.12.23",
			"inbox": true,
			"links": 2,
			"link_list": [
				{"name": "peer-direct", "peer": "ins_d", "state": "up", "transport": "tls", "via": "direct", "last_seen": "%s"},
				{"name": "peer-relay", "peer": "ins_r", "state": "up", "transport": "relay", "via": "relay", "last_seen": null},
				{"name": "peer-down", "peer": "ins_x", "state": "down", "transport": "tls", "via": "lan", "last_seen": null}
			],
			"counters": {"msgs_in": %d, "msgs_out": 10, "frames_in": %d, "frames_out": 50, "dropped": 2},
			"rates": {"frames_in_per_min": 12, "frames_out_per_min": 7, "msgs_in_per_min": 4, "msgs_out_per_min": 2}
		}`, time.Now().UTC().Format(time.RFC3339), mi, fi)
	}))
	defer srv.Close()

	dir := t.TempDir()
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_w4.json"), map[string]any{
		"v": 1, "pid": os.Getpid(), "port": serverPort(t, srv), "token": tok,
		"cell": "cell-w4", "instance_id": "ins_w4", "started_at": "2026-12-19T10:00:00Z",
	})
	// Plant a conflicting proxy.log to prove W4 /v1/status completely bypasses proxy.log for this cell.
	now := float64(time.Now().Unix())
	writeProxyLog(t, dir, "cell-w4", []map[string]any{
		{"t": now - 5, "ev": "link_rx", "peer": "from-log-peer"},
		{"t": now - 4, "ev": "mesh_link_up", "peer": "from-log-peer", "transport": "direct"},
	})

	feed := NewFeedPaused(dir, srv.Client())
	feed.PollOnce()
	live := feed.View()

	if live.Source != "v1/status" {
		t.Fatalf("expected live.Source=v1/status, got %q", live.Source)
	}
	if live.RateIn != 12 || live.RateOut != 7 {
		t.Fatalf("expected rates 12/7 from /v1/status, got %d/%d", live.RateIn, live.RateOut)
	}
	ch := live.CellHour["cell-w4"]
	if ch["in"] != 100 || ch["out"] != 50 || ch["delivered"] != 25 || ch["dropped"] != 2 || ch["source"] != "v1/status" {
		t.Fatalf("unexpected CellHour from W4 /v1/status: %+v", ch)
	}
	if len(live.Links) != 2 {
		t.Fatalf("expected 2 up links from W4 link_list, got %+v", live.Links)
	}
	for _, lk := range live.Links {
		if lk.Peer == "from-log-peer" || lk.Peer == "peer-down" {
			t.Fatalf("unexpected link leaked into W4 view: %+v", lk)
		}
	}

	// Second poll with counter delta should mark cell hot and append real message delta to current minute series.
	framesIn.Store(105)
	msgsIn.Store(30)
	feed.PollOnce()
	live2 := feed.View()
	if live2.PerCell["cell-w4"]["hot"] != 1 {
		t.Fatalf("expected cell-w4 hot=1 after counter increment, got %+v", live2.PerCell["cell-w4"])
	}
	lastBucket := live2.Series[len(live2.Series)-1]
	if lastBucket[0] < 5 {
		t.Fatalf("expected current minute series bucket to include +5 message delta, got %+v", lastBucket)
	}
}

func TestFeedFallbackWhenStatusDownOrLegacy(t *testing.T) {
	now := float64(time.Now().Unix())

	t.Run("status_down_falls_back_to_proxy_log", func(t *testing.T) {
		deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadPort := serverPort(t, deadSrv)
		deadSrv.Close() // port is down

		dir := t.TempDir()
		writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_down.json"), map[string]any{
			"v": 1, "pid": os.Getpid(), "port": deadPort, "token": "tok_down",
			"cell": "cell-down", "instance_id": "ins_down",
		})
		writeProxyLog(t, dir, "cell-down", []map[string]any{
			{"t": now - 10, "ev": "mesh_link_up", "peer": "peer-log", "transport": "relay"},
			{"t": now - 3, "ev": "link_rx", "peer": "peer-log", "op": "msg"},
			{"t": now - 2, "ev": "link_tx", "peer": "peer-log", "op": "msg"},
		})

		feed := NewFeedPaused(dir, newLoopbackClient(500*time.Millisecond))
		feed.PollOnce()
		live := feed.View()

		if live.Source != "proxy.log" {
			t.Fatalf("expected fallback Source=proxy.log, got %q", live.Source)
		}
		if live.RateIn != 1 || live.RateOut != 1 {
			t.Fatalf("expected log fallback rates 1/1, got %d/%d", live.RateIn, live.RateOut)
		}
		if len(live.Links) != 1 || live.Links[0].Peer != "peer-log" || live.Links[0].Transport != "relay" {
			t.Fatalf("expected link from proxy.log, got %+v", live.Links)
		}
		if live.Proxies["cell-down"].Reachable {
			t.Fatalf("expected cell-down proxy marked unreachable")
		}
	})

	t.Run("legacy_status_without_w4_fields_falls_back_to_proxy_log", func(t *testing.T) {
		const tok = "tok_legacy"
		legacySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+tok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"cell": "cell-legacy",
				"instance_id": "ins_legacy",
				"impl": "go",
				"version": "0.11.0",
				"inbox": true,
				"agy_attach": true,
				"links": 1
			}`))
		}))
		defer legacySrv.Close()

		dir := t.TempDir()
		writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_legacy.json"), map[string]any{
			"v": 1, "pid": os.Getpid(), "port": serverPort(t, legacySrv), "token": tok,
			"cell": "cell-legacy", "instance_id": "ins_legacy",
		})
		writeProxyLog(t, dir, "cell-legacy", []map[string]any{
			{"t": now - 8, "ev": "mesh_link_up", "peer": "peer-old", "transport": "direct"},
			{"t": now - 2, "ev": "link_rx", "peer": "peer-old", "op": "msg"},
		})

		feed := NewFeedPaused(dir, legacySrv.Client())
		feed.PollOnce()
		live := feed.View()

		if live.Source != "proxy.log" {
			t.Fatalf("expected legacy status without W4 counters/links to report proxy.log, got %q", live.Source)
		}
		if live.RateIn != 1 || len(live.Links) != 1 || live.Links[0].Peer != "peer-old" {
			t.Fatalf("expected proxy.log fallback for metrics/links, got rateIn=%d links=%+v", live.RateIn, live.Links)
		}
		ps := live.Proxies["cell-legacy"]
		if !ps.Reachable || ps.Impl != "go" || !ps.Inbox || !ps.AgyAttach || ps.Harness != "agy-attach" {
			t.Fatalf("expected legacy /v1/status metadata preserved, got %+v", ps)
		}
	})

	t.Run("hybrid_w4_plus_fallback_cell", func(t *testing.T) {
		const tok = "tok_hyb"
		w4Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+tok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"cell": "cell-w4",
				"instance_id": "ins_w4",
				"impl": "go",
				"version": "0.12.23",
				"links": 1,
				"link_list": [{"name":"peer-w4","peer":"ins_p","state":"up","transport":"tls","via":"direct"}],
				"counters": {"msgs_in":1,"msgs_out":1,"frames_in":10,"frames_out":5,"dropped":0},
				"rates": {"frames_in_per_min":4,"frames_out_per_min":2,"msgs_in_per_min":1,"msgs_out_per_min":1}
			}`))
		}))
		defer w4Srv.Close()

		dir := t.TempDir()
		writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_w4.json"), map[string]any{
			"v": 1, "pid": os.Getpid(), "port": serverPort(t, w4Srv), "token": tok,
			"cell": "cell-w4", "instance_id": "ins_w4",
		})
		writeProxyLog(t, dir, "cell-logonly", []map[string]any{
			{"t": now - 6, "ev": "mesh_link_up", "peer": "peer-logonly", "transport": "direct"},
			{"t": now - 3, "ev": "link_rx", "peer": "peer-logonly", "op": "msg"},
		})

		feed := NewFeedPaused(dir, w4Srv.Client())
		feed.PollOnce()
		live := feed.View()

		if live.Source != "hybrid" {
			t.Fatalf("expected Source=hybrid, got %q", live.Source)
		}
		if live.RateIn != 5 || live.RateOut != 2 {
			t.Fatalf("expected combined RateIn=5 (4+1), RateOut=2, got %d/%d", live.RateIn, live.RateOut)
		}
		if len(live.Links) != 2 {
			t.Fatalf("expected 2 links (1 W4 + 1 log), got %+v", live.Links)
		}
	})
}

func TestAgyAttachHarnessDetectionAllSources(t *testing.T) {
	const tok = "tok_agy_srv"
	agySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"cell": "agy-live",
			"instance_id": "ins_agy_live",
			"mesh_name": "TeamMesh",
			"impl": "go",
			"version": "0.12.23",
			"inbox": true,
			"agy_attach": true,
			"push_ready": true,
			"mesh": "up",
			"links": 1,
			"link_list": [{"name":"peer1","peer":"ins_p1","state":"up","transport":"tls","via":"direct"}],
			"counters": {"msgs_in":2,"msgs_out":1,"frames_in":5,"frames_out":3,"dropped":0},
			"rates": {"frames_in_per_min":2,"frames_out_per_min":1,"msgs_in_per_min":1,"msgs_out_per_min":1}
		}`))
	}))
	defer agySrv.Close()

	dir := t.TempDir()
	claudeDir := filepath.Join(dir, "claude-sessions")
	_ = os.MkdirAll(claudeDir, 0o700)

	// Source 1: live /v1/status with agy_attach: true (state file does NOT set agy_attach).
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_agy_live.json"), map[string]any{
		"v": 1, "pid": os.Getpid(), "port": serverPort(t, agySrv), "token": tok,
		"cell": "agy-live", "instance_id": "ins_agy_live",
	})
	// Source 2: state file with agy_attach: true (proxy unreachable), binding references only instance_id.
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_agy_state.json"), map[string]any{
		"v": 1, "pid": os.Getpid(), "port": 1, "token": "unused",
		"cell": "agy-from-state", "instance_id": "ins_agy_state", "agy_attach": true,
	})
	// Source 3: bindings.json with harness: "agy-attach" directly, plus a normal Claude Code binding.
	writeJSONFile(t, filepath.Join(dir, "attach", "bindings.json"), map[string]any{
		"v": 1,
		"sessions": map[string]any{
			"conv-live":   map[string]any{"instance_id": "ins_agy_live"},
			"conv-state":  map[string]any{"instance_id": "ins_agy_state", "mesh_name": "TeamMesh"},
			"conv-bind":   map[string]any{"cell": "agy-from-bind", "harness": "agy-attach", "mesh_name": "TeamMesh"},
			"sess-claude": map[string]any{"cell": "claude-cell", "cc_entrypoint": "claude-vscode", "mesh_name": "TeamMesh"},
		},
	})

	snap := TakeInDir(Amdx{}, dir, claudeDir, agySrv.Client())

	if snap.StatusSource != "v1/status" {
		t.Fatalf("expected StatusSource=v1/status, got %q", snap.StatusSource)
	}
	if fl := snap.Flows["agy-live"]; !fl.AgyAttach || fl.Harness != "agy-attach" || fl.Links != 1 || fl.Impl != "go" {
		t.Fatalf("expected agy-live flow enriched from /v1/status, got %+v", fl)
	}
	if ps := snap.Proxies["agy-from-state"]; !ps.AgyAttach || ps.Harness != "agy-attach" {
		t.Fatalf("expected agy-from-state harness detected from state file, got %+v", ps)
	}

	bySID := map[string]Session{}
	for _, s := range snap.Sessions {
		bySID[s.SessionID] = s
	}
	if s := bySID["conv-live"]; s.Cell != "agy-live" || s.Harness != "agy-attach" || s.Entrypoint != "agy-attach" || s.Inbox != "push" {
		t.Fatalf("conv-live session mismatch: %+v", s)
	}
	if s := bySID["conv-state"]; s.Cell != "agy-from-state" || s.Harness != "agy-attach" || s.Entrypoint != "agy-attach" {
		t.Fatalf("conv-state session mismatch: %+v", s)
	}
	if s := bySID["conv-bind"]; s.Cell != "agy-from-bind" || s.Harness != "agy-attach" || s.Entrypoint != "agy-attach" {
		t.Fatalf("conv-bind session mismatch: %+v", s)
	}
	if s := bySID["sess-claude"]; s.Cell != "claude-cell" || IsAgyHarness(s.Harness) || s.Entrypoint != "claude-vscode" {
		t.Fatalf("sess-claude should remain Claude Code, got %+v", s)
	}
}

func TestFindCLIResolution(t *testing.T) {
	dir := t.TempDir()
	makePrivateTestDir(t, dir)
	explicitBin := filepath.Join(dir, "explicit-"+nativeExeName())
	envBin := filepath.Join(dir, "env-"+nativeExeName())
	installDir := filepath.Join(dir, "installed")
	installedBin := filepath.Join(installDir, nativeExeName())
	unverifiedDir := filepath.Join(dir, "unverified-sibling")
	unverifiedSib := filepath.Join(unverifiedDir, nativeExeName())
	amdxPy := filepath.Join(dir, "amdx.py")

	for _, p := range []string{explicitBin, envBin, installedBin, unverifiedSib, amdxPy} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	makePrivateTestDir(t, installDir)
	writeJSONFile(t, filepath.Join(installDir, "install-manifest.json"), map[string]any{
		"v":           1,
		"install_dir": installDir,
		"exe_path":    installedBin,
		"files":       []string{installedBin},
	})
	writeJSONFile(t, filepath.Join(dir, "claude-code-plugin", "a4sx-mesh", ".mcp.json"), map[string]any{
		"mcpServers": map[string]any{
			"a4sx_mesh": map[string]any{
				"command": "python3",
				"args":    []string{amdxPy, "mcp"},
			},
		},
	})

	// 1. Explicit --a4sx-bin beats env, installed manifest, and amdx.
	t.Setenv("A4SX_CLI_BIN", envBin)
	got := findCLIInDir(explicitBin, dir, installDir)
	if !got.IsNative() || got.Source() != "a4sx" || got.Path() != explicitBin {
		t.Fatalf("expected explicit native bin, got %+v", got)
	}

	// 2. A4SX_CLI_BIN beats installed manifest and amdx.
	got = findCLIInDir("", dir, installDir)
	if !got.IsNative() || got.Source() != "a4sx" || got.Path() != envBin {
		t.Fatalf("expected env native bin, got %+v", got)
	}

	// 3. Manifest-verified installed a4sx(.exe) beats amdx when env unset.
	t.Setenv("A4SX_CLI_BIN", "")
	got = findCLIInDir("", dir, installDir)
	if !got.IsNative() || got.Source() != "a4sx" || got.Path() != installedBin {
		t.Fatalf("expected manifest-verified installed bin, got %+v", got)
	}

	// 4. Arbitrary unverified sibling directory (no install-manifest.json) is NEVER picked; falls back to amdx.py.
	got = findCLIInDir("", dir, unverifiedDir)
	if got.IsNative() || got.Source() != "amdx" || got.Path() != amdxPy {
		t.Fatalf("expected amdx.py fallback when no manifest exists, got %+v", got)
	}

	// 5. Fallback to Python amdx.py when explicit bin does not exist and no install dir exists.
	got = findCLIInDir(filepath.Join(dir, "does-not-exist"), dir, filepath.Join(dir, "no-install"))
	if got.IsNative() || got.Source() != "amdx" || got.Path() != amdxPy {
		t.Fatalf("expected amdx.py fallback, got %+v", got)
	}

	// 6. None when neither native binary nor plugin exists.
	got = findCLIInDir("", filepath.Join(dir, "empty-state"), filepath.Join(dir, "no-install"))
	if got.OK() || got.Source() != "none" {
		t.Fatalf("expected source=none, got %+v", got)
	}
}

func TestFindCLISecurityRejectsRelativeAndNonExeOnWindows(t *testing.T) {
	dir := t.TempDir()
	makePrivateTestDir(t, dir)
	exePath := filepath.Join(dir, "a4sx.exe")
	upperExePath := filepath.Join(dir, "A4SX.EXE")
	cmdPath := filepath.Join(dir, "a4sx.cmd")
	batPath := filepath.Join(dir, "a4sx.bat")
	ps1Path := filepath.Join(dir, "a4sx.ps1")
	barePath := filepath.Join(dir, "a4sx")

	for _, p := range []string{exePath, upperExePath, cmdPath, batPath, ps1Path, barePath} {
		if err := os.WriteFile(p, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Relative paths must always be rejected on every OS (even if the file exists in CWD).
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	for _, rel := range []string{"a4sx.exe", "." + string(filepath.Separator) + "a4sx.exe", "a4sx", "." + string(filepath.Separator) + "a4sx"} {
		if _, ok := validateNativeCLIBin(rel, "windows"); ok {
			t.Errorf("validateNativeCLIBin(%q, windows) should reject relative path", rel)
		}
		if _, ok := validateNativeCLIBin(rel, "linux"); ok {
			t.Errorf("validateNativeCLIBin(%q, linux) should reject relative path", rel)
		}
		if got := NewNativeCLI(rel); got.IsNative() {
			t.Errorf("NewNativeCLI(%q) should reject relative path, got %+v", rel, got)
		}
	}

	// On Windows, only .exe (case-insensitive) is permitted (BatBadBut prevention).
	for _, bad := range []string{cmdPath, batPath, ps1Path, barePath} {
		if _, ok := validateNativeCLIBin(bad, "windows"); ok {
			t.Errorf("validateNativeCLIBin(%q, windows) must reject non-.exe", bad)
		}
	}
	for _, good := range []string{exePath, upperExePath} {
		if clean, ok := validateNativeCLIBin(good, "windows"); !ok || clean != good {
			t.Errorf("validateNativeCLIBin(%q, windows) = (%q, %v), want (%q, true)", good, clean, ok, good)
		}
	}
	// On Unix, extensionless absolute binaries are allowed.
	if clean, ok := validateNativeCLIBin(barePath, "linux"); !ok || clean != barePath {
		t.Errorf("validateNativeCLIBin(%q, linux) = (%q, %v), want (%q, true)", barePath, clean, ok, barePath)
	}

	// End-to-end findCLIInDir refuses relative A4SX_CLI_BIN and relative explicitBin.
	t.Setenv("A4SX_CLI_BIN", "a4sx.exe")
	got := findCLIInDir("a4sx.exe", filepath.Join(dir, "empty-state"), filepath.Join(dir, "empty-install"))
	if got.IsNative() || got.Source() != "none" {
		t.Fatalf("findCLIInDir must reject relative explicitBin and A4SX_CLI_BIN, got %+v", got)
	}
}

func TestFindCLISecurityHardening(t *testing.T) {
	base := t.TempDir()
	makePrivateTestDir(t, base)
	emptyState := filepath.Join(base, "empty-state")
	emptyInstall := filepath.Join(base, "empty-install")

	privDir := filepath.Join(base, "priv")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, privDir)
	validBin := filepath.Join(privDir, nativeExeName())
	if err := os.WriteFile(validBin, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Non-regular file (directory pretending to be binary) MUST be refused.
	dirAsBin := filepath.Join(privDir, "dir-"+nativeExeName())
	if err := os.MkdirAll(dirAsBin, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A4SX_CLI_BIN", dirAsBin)
	if got := findCLIInDir(dirAsBin, emptyState, emptyInstall); got.IsNative() || got.OK() {
		t.Fatalf("directory candidate must be refused, got %+v", got)
	}
	if got := NewNativeCLI(dirAsBin); got.IsNative() {
		t.Fatalf("NewNativeCLI(dir) must be refused, got %+v", got)
	}

	// 2. Control/NUL characters MUST be refused.
	for _, bad := range []string{validBin + "\x00", validBin + "\n", "\t" + validBin} {
		if _, ok := validateExeSecurity(bad, "linux"); ok {
			t.Errorf("validateExeSecurity(%q) must refuse control runes", bad)
		}
	}

	// 3. Symlink or Windows reparse-point binary MUST be refused for --a4sx-bin, A4SX_CLI_BIN, and sibling lookup.
	t.Run("refuses_symlink_or_reparse_binary", func(t *testing.T) {
		linkBin := filepath.Join(privDir, "link-"+nativeExeName())
		if err := os.Symlink(validBin, linkBin); err == nil {
			t.Setenv("A4SX_CLI_BIN", linkBin)
			if got := findCLIInDir(linkBin, emptyState, emptyInstall); got.IsNative() || got.OK() {
				t.Fatalf("symlink binary must be refused by findCLIInDir, got %+v", got)
			}
			if _, ok := verifySiblingExe(linkBin, "linux"); ok {
				t.Fatalf("symlink binary must be refused by verifySiblingExe")
			}
			return
		}
		// Windows without SeCreateSymbolicLinkPrivilege: exercise reparse/symlink hook directly.
		stub := filepath.Join(privDir, "reparse-"+nativeExeName())
		if err := os.WriteFile(stub, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
		orig := isReparseOrSymlinkFn
		t.Cleanup(func() { isReparseOrSymlinkFn = orig })
		isReparseOrSymlinkFn = func(p string) bool { return sameCleanPath(p, stub) }

		t.Setenv("A4SX_CLI_BIN", stub)
		if got := findCLIInDir(stub, emptyState, emptyInstall); got.IsNative() || got.OK() {
			t.Fatalf("reparse-point binary must be refused by findCLIInDir, got %+v", got)
		}
		if _, ok := verifySiblingExe(stub, "windows"); ok {
			t.Fatalf("reparse-point binary must be refused by verifySiblingExe")
		}
	})

	// 4. Symlink or reparse-point parent directory MUST be refused.
	t.Run("refuses_symlink_or_reparse_parent_dir", func(t *testing.T) {
		linkDir := filepath.Join(base, "link-dir")
		if err := os.Symlink(privDir, linkDir); err == nil {
			cand := filepath.Join(linkDir, nativeExeName())
			t.Setenv("A4SX_CLI_BIN", cand)
			if got := findCLIInDir(cand, emptyState, emptyInstall); got.IsNative() || got.OK() {
				t.Fatalf("symlink parent dir must be refused, got %+v", got)
			}
			return
		}
		orig := isReparseOrSymlinkFn
		t.Cleanup(func() { isReparseOrSymlinkFn = orig })
		isReparseOrSymlinkFn = func(p string) bool { return sameCleanPath(p, privDir) }

		t.Setenv("A4SX_CLI_BIN", validBin)
		if got := findCLIInDir(validBin, emptyState, emptyInstall); got.IsNative() || got.OK() {
			t.Fatalf("reparse parent dir must be refused, got %+v", got)
		}
	})

	// 5. World-writable / Everyone-writable parent directory MUST be refused for --a4sx-bin, A4SX_CLI_BIN, and sibling lookup.
	t.Run("refuses_world_writable_dir_and_file", func(t *testing.T) {
		pubDir := filepath.Join(base, "world-writable-dir")
		if err := os.MkdirAll(pubDir, 0o700); err != nil {
			t.Fatal(err)
		}
		pubBin := filepath.Join(pubDir, nativeExeName())
		if err := os.WriteFile(pubBin, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
		makeWorldWritableTestDir(t, pubDir)

		t.Setenv("A4SX_CLI_BIN", pubBin)
		if got := findCLIInDir(pubBin, emptyState, emptyInstall); got.IsNative() || got.OK() {
			t.Fatalf("world-writable parent dir must be refused, got %+v", got)
		}
		hostExe := filepath.Join(pubDir, "a4sx-mesh"+filepath.Ext(nativeExeName()))
		if got, ok := findSiblingBinaryWith("a4sx", "linux", func() (string, error) { return hostExe, nil }, nil); ok {
			t.Fatalf("sibling in world-writable dir must be refused, got %q", got)
		}

		// Private dir, but world-writable binary file MUST also be refused.
		privDir2 := filepath.Join(base, "priv-dir-writable-file")
		if err := os.MkdirAll(privDir2, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, privDir2)
		badFile := filepath.Join(privDir2, nativeExeName())
		if err := os.WriteFile(badFile, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
		makeWorldWritableTestFile(t, badFile)
		t.Setenv("A4SX_CLI_BIN", badFile)
		if got := findCLIInDir(badFile, emptyState, emptyInstall); got.IsNative() || got.OK() {
			t.Fatalf("world-writable binary file must be refused, got %+v", got)
		}
	})

	// 6. Inside a .app bundle, A4SX_CLI_BIN MUST NOT hijack the bundled CLI (fail closed to bundle sibling).
	t.Run("app_bundle_ignores_A4SX_CLI_BIN_env_hijack", func(t *testing.T) {
		macOS := filepath.Join(base, "a4sx Mesh.app", "Contents", "MacOS")
		if err := os.MkdirAll(macOS, 0o755); err != nil {
			t.Fatal(err)
		}
		meshExe := filepath.Join(macOS, "a4sx-mesh")
		bundleCLI := filepath.Join(macOS, "a4sx")
		hijackCLI := filepath.Join(privDir, "a4sx")
		for _, p := range []string{meshExe, bundleCLI, hijackCLI} {
			if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("A4SX_CLI_BIN", hijackCLI)
		bundleExeFn := func() (string, error) { return meshExe, nil }
		got := findCLIWith("", emptyState, "darwin", bundleExeFn, nil)
		if got.Bin != bundleCLI {
			t.Fatalf("inside .app bundle, expected bundle sibling %q (never A4SX_CLI_BIN %q), got %+v", bundleCLI, hijackCLI, got)
		}
		// If bundle sibling is missing, MUST still fail closed even when A4SX_CLI_BIN is valid.
		if err := os.Remove(bundleCLI); err != nil {
			t.Fatal(err)
		}
		gotMissing := findCLIWith("", emptyState, "darwin", bundleExeFn, nil)
		if gotMissing.OK() || gotMissing.Bin != "" {
			t.Fatalf("inside .app bundle with missing sibling, must fail closed despite A4SX_CLI_BIN, got %+v", gotMissing)
		}
	})

	// 7. Non-bundle verified sibling succeeds when private and regular.
	t.Run("non_bundle_verified_sibling_succeeds", func(t *testing.T) {
		sibDir := filepath.Join(base, "verified-sibling")
		if err := os.MkdirAll(sibDir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, sibDir)
		hostExe := filepath.Join(sibDir, "a4sx-mesh")
		sibProxy := filepath.Join(sibDir, "a4sx-ipc-proxy")
		if err := os.WriteFile(hostExe, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sibProxy, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		got, ok := findSiblingBinaryWith("a4sx-ipc-proxy", "linux", func() (string, error) { return hostExe, nil }, nil)
		if !ok || !sameCleanPath(got, sibProxy) {
			t.Fatalf("findSiblingBinaryWith(verified sibling) = (%q, %v), want (%q, true)", got, ok, sibProxy)
		}
	})
}

func TestStalePIDSkipsHTTP(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return false }
	t.Cleanup(func() { procAliveFn = orig })

	dir := t.TempDir()
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_stale.json"), map[string]any{
		"v": 1, "pid": 99999, "proc_start": "12345", "port": serverPort(t, srv), "token": "tok_stale",
		"cell": "cell-stale", "instance_id": "ins_stale",
	})

	statuses := PollProxyStatusesWithClient(dir, srv.Client())
	if hits.Load() != 0 {
		t.Fatalf("stale PID must skip HTTP request, got %d hits", hits.Load())
	}
	ps := statuses["cell-stale"]
	if ps.Reachable || ps.Error != "stale" {
		t.Fatalf("expected stale unreachable status, got %+v", ps)
	}
}

func TestZeroOrMissingPIDSkipsHTTP(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if procAliveFn(0, "") {
		t.Fatalf("procAliveFn(0) must return false")
	}
	if procAliveFn(-42, "") {
		t.Fatalf("procAliveFn(-42) must return false")
	}

	dir := t.TempDir()
	port := serverPort(t, srv)
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_zero.json"), map[string]any{
		"v": 1, "pid": 0, "port": port, "token": "tok_must_not_send_zero",
		"cell": "cell-zero", "instance_id": "ins_zero",
	})
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_neg.json"), map[string]any{
		"v": 1, "pid": -5, "port": port, "token": "tok_must_not_send_neg",
		"cell": "cell-neg", "instance_id": "ins_neg",
	})
	writeJSONFile(t, filepath.Join(dir, "attach", "cells", "ins_missing.json"), map[string]any{
		"v": 1, "port": port, "token": "tok_must_not_send_missing",
		"cell": "cell-missing", "instance_id": "ins_missing",
	})

	statuses := PollProxyStatusesWithClient(dir, srv.Client())
	if hits.Load() != 0 {
		t.Fatalf("PID <= 0 or missing must never send bearer token over HTTP, got %d hits", hits.Load())
	}
	for _, cell := range []string{"cell-zero", "cell-neg", "cell-missing"} {
		ps := statuses[cell]
		if ps.Reachable || ps.Error != "stale" {
			t.Errorf("%s: expected stale unreachable status, got %+v", cell, ps)
		}
	}
}

func TestIsSignedInAndDecodeCLIJSON(t *testing.T) {
	// Signed-out error envelope from `amdx mesh me --json` must decode as error, not valid s.Me.
	v, err := decodeCLIJSON("amdx", []string{"mesh", "me", "--json"},
		[]byte(`{"v": 1, "error": {"code": "not_signed_in", "message": "not signed in"}}`))
	if err == nil || v != nil {
		t.Fatalf("expected error for JSON error envelope, got v=%#v err=%v", v, err)
	}
	if !strings.Contains(err.Error(), "not signed in") {
		t.Fatalf("expected message in error, got %q", err.Error())
	}

	// String error envelope.
	if v2, err2 := decodeCLIJSON("a4sx", []string{"mesh", "me", "--json"}, []byte(`{"error":"unauthorized"}`)); err2 == nil || v2 != nil {
		t.Fatalf("expected error for string error envelope, got v=%#v err=%v", v2, err2)
	}

	// Valid me JSON decodes cleanly and IsSignedIn returns true.
	v3, err3 := decodeCLIJSON("a4sx", []string{"mesh", "me", "--json"},
		[]byte(`{"v": 1, "account": {"email": "alice@example.com"}, "cells": []}`))
	if err3 != nil || !IsSignedIn(v3) {
		t.Fatalf("expected valid signed-in payload, got v=%#v err=%v", v3, err3)
	}

	// IsSignedIn rejects nil, error maps, ok=false, and identity-less envelopes.
	for _, tc := range []struct {
		name string
		me   any
		want bool
	}{
		{"nil", nil, false},
		{"error_object", map[string]any{"v": 1, "error": map[string]any{"code": "auth_required"}}, false},
		{"error_string", map[string]any{"error": "signed out"}, false},
		{"ok_false", map[string]any{"ok": false, "account": "alice"}, false},
		{"empty_map", map[string]any{}, false},
		{"version_only", map[string]any{"v": 1}, false},
		{"signed_in_false", map[string]any{"signed_in": false, "user": "alice"}, false},
		{"signed_in_true", map[string]any{"signed_in": true}, true},
		{"user_map", map[string]any{"user": map[string]any{"id": "u_1"}}, true},
		{"cells_list", map[string]any{"cells": []any{}}, true},
	} {
		if got := IsSignedIn(tc.me); got != tc.want {
			t.Errorf("IsSignedIn(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func BenchmarkPollProxyStatusesW4(b *testing.B) {
	const tok = "tok_bench"
	payload := []byte(`{"cell":"bench-cell","instance_id":"ins_b","impl":"go","version":"0.12.23","inbox":true,"links":2,"link_list":[{"name":"p1","peer":"ins_1","state":"up","transport":"tls","via":"direct"},{"name":"p2","peer":"ins_2","state":"up","transport":"relay","via":"relay"}],"counters":{"msgs_in":10,"msgs_out":8,"frames_in":50,"frames_out":40,"dropped":0},"rates":{"frames_in_per_min":5,"frames_out_per_min":4,"msgs_in_per_min":1,"msgs_out_per_min":1}}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	dir := b.TempDir()
	p := filepath.Join(dir, "attach", "cells", "ins_b.json")
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	st, _ := json.Marshal(map[string]any{
		"v": 1, "pid": os.Getpid(), "port": port, "token": tok, "cell": "bench-cell", "instance_id": "ins_b",
	})
	_ = os.WriteFile(p, st, 0o600)

	client := srv.Client()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := PollProxyStatusesWithClient(dir, client)
		if !got["bench-cell"].Reachable {
			b.Fatal("expected reachable status")
		}
	}
}

func TestTakeInDirPopulatesMeshPeersOwnAndRemote(t *testing.T) {
	orig := snapshotJSONFn
	t.Cleanup(func() { snapshotJSONFn = orig })

	snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "list" {
			return map[string]any{
				"meshes": []any{
					map[string]any{"mesh_id": "msh_team1", "name": "Team Mesh"},
					map[string]any{"mesh_id": "--invalid-mesh", "name": "Bad"},
				},
			}, nil
		}
		if len(args) >= 3 && args[0] == "mesh" && args[1] == "peers" && args[2] == "msh_team1" {
			return map[string]any{
				"v":       1,
				"mesh_id": "msh_team1",
				"peers": []any{
					map[string]any{"instance_id": "ins_own1", "name": "my-cell", "state": "online", "own": true},
					map[string]any{"instance_id": "ins_rem1", "name": "teammate-cell", "state": "online", "own": false, "token": "tok_secret_strip_999"},
				},
			}, nil
		}
		if len(args) >= 3 && args[0] == "mesh" && args[1] == "members" && args[2] == "msh_team1" {
			return map[string]any{
				"members": []any{
					map[string]any{
						"member_id":    "mbr_1",
						"display_name": "Alice Dev",
						"role":         "owner",
						"instances":    []any{map[string]any{"instance_id": "ins_own1", "name": "my-cell"}},
					},
					map[string]any{
						"member_id":    "mbr_2",
						"display_name": "Bob Teammate",
						"role":         "member",
						"instances":    []any{map[string]any{"instance_id": "ins_rem1", "name": "teammate-cell"}},
					},
				},
			}, nil
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
			return map[string]any{"cells": []any{}}, nil
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "me" {
			return map[string]any{"account": map[string]any{"email": "alice@example.com"}}, nil
		}
		return map[string]any{}, nil
	}

	dir := t.TempDir()
	snap := TakeInDir(Amdx{}, dir, filepath.Join(dir, "claude-sessions"), newLoopbackClient(time.Second))

	if _, badPresent := snap.MeshPeers["--invalid-mesh"]; badPresent {
		t.Fatalf("invalid mesh_id must not be queried or stored in MeshPeers")
	}
	rawPeers, ok := snap.MeshPeers["msh_team1"].([]any)
	if !ok || len(rawPeers) != 2 {
		t.Fatalf("expected 2 peers under MeshPeers[msh_team1], got %#v", snap.MeshPeers)
	}
	var sawOwn, sawRemote bool
	for _, item := range rawPeers {
		pm, _ := item.(map[string]any)
		if pm["name"] == "my-cell" && pm["own"] == true && pm["owner"] == "Alice Dev" {
			sawOwn = true
		}
		if pm["name"] == "teammate-cell" && pm["own"] == false && pm["owner"] == "Bob Teammate" {
			sawRemote = true
		}
	}
	if !sawOwn || !sawRemote {
		t.Fatalf("expected both own=true and own=false peers enriched with owner in MeshPeers, got %#v", rawPeers)
	}
	b, _ := json.Marshal(snap.MeshPeers)
	if strings.Contains(string(b), "tok_secret_strip_999") {
		t.Fatalf("secret leaked into MeshPeers JSON: %s", string(b))
	}

	// the account's name comes only from a4sx's own answer (`me`)
	if b, _ = json.Marshal(snap); strings.Contains(string(b), "account_name") {
		t.Fatalf("an account name next to a4sx's own answer: %s", b)
	}
}

func TestDecodeAndPollProxyStatusPushEnvMissing(t *testing.T) {
	origWinNotice := agyPushNoticeWindows
	agyPushNoticeWindows = true
	defer func() { agyPushNoticeWindows = origWinNotice }()
	origExeFn := agyNoticeCLIExeFn
	agyNoticeCLIExeFn = func() string { return "" }
	defer func() { agyNoticeCLIExeFn = origExeFn }()
	wantFor := func(cell string) string {
		return "Ask the agent in this chat to run `a4sx cell attach --as " + cell + "`, then new messages show up by themselves again."
	}
	const withheld = "Messages that came in since then are kept until you do."
	if strings.Contains(wantFor("agy1"), withheld) {
		t.Fatalf("test sanity failed")
	}

	t.Run("uses_native_exe_path_when_configured", func(t *testing.T) {
		const spaceExe = `C:\Users\Jane Doe\AppData\Local\Programs\a4sx\native\a4sx.exe`
		agyNoticeCLIExeFn = func() string { return spaceExe }
		defer func() { agyNoticeCLIExeFn = func() string { return "" } }()
		ps, err := DecodeProxyStatus([]byte(`{"cell":"agy1","agy_attach":true,"push_ready":false,"push_env_missing":true}`))
		if err != nil {
			t.Fatalf("DecodeProxyStatus: %v", err)
		}
		want := cli.ApplyNativeCmd(wantFor("agy1"), cli.NativeCmdForExe(spaceExe))
		if ps.PushNotice != want {
			t.Fatalf("got %q, want %q", ps.PushNotice, want)
		}
	})

	cases := []struct {
		name        string
		raw         string
		wantMissing bool
		wantNotice  string
	}{
		{
			name:        "agy_push_env_missing",
			raw:         `{"cell":"agy1","agy_attach":true,"push_ready":false,"push_env_missing":true}`,
			wantMissing: true,
			wantNotice:  wantFor("agy1"),
		},
		{
			name:        "agy_push_ready_clean",
			raw:         `{"cell":"agy2","agy_attach":true,"push_ready":true,"push_env_missing":false}`,
			wantMissing: false,
			wantNotice:  "",
		},
		{
			name:        "agy_push_ready_suppresses_missing",
			raw:         `{"cell":"agy3","agy_attach":true,"push_ready":true,"push_env_missing":true}`,
			wantMissing: true,
			wantNotice:  "",
		},
		{
			name:        "non_agy_ignored",
			raw:         `{"cell":"cc1","agy_attach":false,"push_ready":false,"push_env_missing":true}`,
			wantMissing: true,
			wantNotice:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := DecodeProxyStatus([]byte(tc.raw))
			if err != nil {
				t.Fatalf("DecodeProxyStatus: %v", err)
			}
			if ps.PushEnvMissing != tc.wantMissing || ps.PushNotice != tc.wantNotice {
				t.Fatalf("got push_env_missing=%v push_notice=%q, want %v %q",
					ps.PushEnvMissing, ps.PushNotice, tc.wantMissing, tc.wantNotice)
			}
			if strings.Contains(ps.PushNotice, withheld) {
				t.Fatalf("push_notice must not include withheld 3rd sentence: %q", ps.PushNotice)
			}
		})
	}

	// PollProxyStatusesWithClient: fallback to cells/<iid>.json when /v1/status omits push_env_missing,
	// and prefer authoritative live /v1/status when it explicitly sets push_env_missing / push_ready.
	responses := map[string]string{
		"Bearer " + strings.Repeat("a", 64): `{"cell":"agy-live","agy_attach":true,"push_ready":false,"push_env_missing":true}`,
		"Bearer " + strings.Repeat("b", 64): `{"cell":"agy-fallback","agy_attach":true,"push_ready":false}`,
		"Bearer " + strings.Repeat("c", 64): `{"cell":"agy-override","agy_attach":true,"push_ready":true,"push_env_missing":false}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := responses[r.Header.Get("Authorization")]
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	port := serverPort(t, srv)

	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid == 4242 }
	defer func() { procAliveFn = origAlive }()

	dir := t.TempDir()
	cellsDir := filepath.Join(dir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeCell := func(iid, cell, tok string, pid int, stateMissing, stateReady bool) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"v": 1, "pid": pid, "port": port, "token": tok,
			"cell": cell, "instance_id": iid,
			"agy_attach": true, "push_ready": stateReady, "push_env_missing": stateMissing,
		})
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCell("ins_a", "agy-live", strings.Repeat("a", 64), 4242, false, false)
	writeCell("ins_b", "agy-fallback", strings.Repeat("b", 64), 4242, true, false)
	writeCell("ins_c", "agy-override", strings.Repeat("c", 64), 4242, true, false)
	writeCell("ins_d", "agy-dead", strings.Repeat("d", 64), 9999, true, false)

	got := PollProxyStatusesWithClient(dir, srv.Client())
	if got["agy-live"].PushNotice != wantFor("agy-live") || !got["agy-live"].PushEnvMissing {
		t.Fatalf("agy-live: got %+v", got["agy-live"])
	}
	if got["agy-fallback"].PushNotice != wantFor("agy-fallback") || !got["agy-fallback"].PushEnvMissing {
		t.Fatalf("agy-fallback: got %+v", got["agy-fallback"])
	}
	if got["agy-override"].PushNotice != "" || got["agy-override"].PushEnvMissing || !got["agy-override"].PushReady {
		t.Fatalf("agy-override: got %+v", got["agy-override"])
	}
	if got["agy-dead"].PushNotice != "" {
		t.Fatalf("agy-dead with push_env_missing in state file must show no push_notice, got %+v", got["agy-dead"])
	}

	// Non-Windows (Linux/macOS disable push in trust_unix.go): never emit push_notice.
	origWin := agyPushNoticeWindows
	agyPushNoticeWindows = false
	defer func() { agyPushNoticeWindows = origWin }()
	if ps, err := DecodeProxyStatus([]byte(`{"cell":"agy1","agy_attach":true,"push_ready":false,"push_env_missing":true}`)); err != nil {
		t.Fatalf("DecodeProxyStatus non-windows: %v", err)
	} else if ps.PushNotice != "" {
		t.Fatalf("non-windows must not emit push_notice, got %q", ps.PushNotice)
	}
}
