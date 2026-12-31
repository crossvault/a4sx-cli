package ccplugin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFormatPeerDetailLine(t *testing.T) {
	cases := []struct {
		name   string
		detail map[string]any
		want   string
	}{
		{
			name:   "legacy-nil",
			detail: nil,
			want:   "legacy-nil",
		},
		{
			name:   "empty-detail",
			detail: map[string]any{},
			want:   "empty-detail",
		},
		{
			name:   "db-specialist",
			detail: map[string]any{"name": "db-specialist", "online": true, "connected": true, "presence": "online", "kind": "agent", "role": "member"},
			want:   "db-specialist (online, member)",
		},
		{
			name:   "web-ui",
			detail: map[string]any{"name": "web-ui", "online": true, "connected": true, "presence": "online", "kind": "browser", "own": true},
			want:   "web-ui (online, browser, own)",
		},
		{
			name:   "bob",
			detail: map[string]any{"name": "bob", "online": false, "presence": "away", "kind": "agent", "role": "admin", "own": false, "person": "person:abcd1234"},
			want:   "bob (away, admin, other, person:abcd1234)",
		},
		{
			name:   "fallback-online-bool",
			detail: map[string]any{"online": false},
			want:   "fallback-online-bool (offline)",
		},
	}
	for _, tc := range cases {
		if got := formatPeerDetailLine(tc.name, tc.detail); got != tc.want {
			t.Errorf("formatPeerDetailLine(%q, %v) = %q, want %q", tc.name, tc.detail, got, tc.want)
		}
	}
}

func TestCCPluginListPeersRequestsDetailAndFallsBack(t *testing.T) {
	attachDir, iid, host := setupCCReviveFixture(t, true)

	var lastQuery string
	var respBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/peers":
			lastQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode(respBody)
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"mesh": "up", "links": 2})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	writeCCCellFile(t, attachDir, iid, host, port)

	// 1. Proxy returns peer_details -> list_peers requests detail=1 and formats metadata.
	respBody = map[string]any{
		"peers": []string{"web-ui", "db-specialist"},
		"peer_details": []map[string]any{
			{"name": "db-specialist", "online": true, "connected": true, "presence": "online", "kind": "agent", "role": "member"},
			{"name": "web-ui", "online": true, "connected": true, "presence": "online", "kind": "browser", "own": true},
		},
	}
	got, isErr := callCCTool("list_peers", nil)
	if isErr {
		t.Fatalf("list_peers error: %q", got)
	}
	if lastQuery != "detail=1" {
		t.Fatalf("GET /v1/peers query = %q, want %q", lastQuery, "detail=1")
	}
	wantDetail := "db-specialist (online, member)\nweb-ui (online, browser, own)"
	if got != wantDetail {
		t.Fatalf("list_peers detail = %q, want %q", got, wantDetail)
	}

	// 2. Older proxy omits peer_details -> falls back to plain sorted peer names.
	respBody = map[string]any{"peers": []string{"carol", "bob"}}
	gotLegacy, isErr := callCCTool("list_peers", nil)
	if isErr {
		t.Fatalf("legacy list_peers error: %q", gotLegacy)
	}
	if gotLegacy != "bob\ncarol" {
		t.Fatalf("legacy list_peers = %q, want %q", gotLegacy, "bob\ncarol")
	}
}
