package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestAttachEndpointPeersDetail(t *testing.T) {
	p := &Proxy{
		Agent: "coordinator-cell",
		conf:  map[string]any{"harness": MCPAttachHarness},
		byName: map[string]string{
			"db-specialist":       "IA012345678901234567890123456789012345678901",
			"frontend-specialist": "IB012345678901234567890123456789012345678901",
		},
		mirrors: map[string]*Mirror{},
		cells:   map[string]*cellMem{},
	}
	ep := &attachEndpoint{
		p:     p,
		token: "tok-g8-detail-test",
	}

	// 1. Plain GET /v1/peers remains backward-compatible (only "peers").
	reqPlain := httptest.NewRequest(http.MethodGet, "/v1/peers", nil)
	reqPlain.Header.Set("Authorization", "Bearer "+ep.token)
	recPlain := httptest.NewRecorder()
	ep.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != 200 {
		t.Fatalf("plain /v1/peers status = %d, body=%s", recPlain.Code, recPlain.Body.String())
	}
	var plainBody map[string]any
	if err := json.Unmarshal(recPlain.Body.Bytes(), &plainBody); err != nil {
		t.Fatalf("unmarshal plain: %v", err)
	}
	if _, hasDetail := plainBody["peer_details"]; hasDetail {
		t.Fatalf("plain /v1/peers unexpectedly included peer_details: %v", plainBody)
	}
	peersList, _ := plainBody["peers"].([]any)
	if len(peersList) != 2 {
		t.Fatalf("plain peers = %v, want 2 peers", peersList)
	}

	// 2. GET /v1/peers?detail=1 includes structured peer_details alongside peers.
	reqDet := httptest.NewRequest(http.MethodGet, "/v1/peers?detail=1", nil)
	reqDet.Header.Set("Authorization", "Bearer "+ep.token)
	recDet := httptest.NewRecorder()
	ep.ServeHTTP(recDet, reqDet)
	if recDet.Code != 200 {
		t.Fatalf("detail /v1/peers?detail=1 status = %d, body=%s", recDet.Code, recDet.Body.String())
	}
	var detBody map[string]any
	if err := json.Unmarshal(recDet.Body.Bytes(), &detBody); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	rawDetails, ok := detBody["peer_details"].([]any)
	if !ok || len(rawDetails) != 2 {
		t.Fatalf("peer_details = %v, want 2 entries", detBody["peer_details"])
	}
	byName := map[string]map[string]any{}
	for _, x := range rawDetails {
		m, _ := x.(map[string]any)
		if name, _ := m["name"].(string); name != "" {
			byName[name] = m
		}
	}
	for _, live := range []string{"db-specialist", "frontend-specialist"} {
		m := byName[live]
		if m == nil {
			t.Fatalf("missing peer_details for %s", live)
		}
		if m["online"] != true || m["connected"] != true || m["presence"] != "online" || m["kind"] != "agent" {
			t.Fatalf("unexpected live peer detail for %s: %v", live, m)
		}
	}

	// 3. Direct peerDetails check with an offline/unconnected peer name.
	offList := ep.peerDetails([]string{"docs-writer"})
	if len(offList) != 1 {
		t.Fatalf("offline peerDetails len = %d, want 1", len(offList))
	}
	offBytes := pyjson.Compact(offList[0])
	var off map[string]any
	_ = json.Unmarshal([]byte(offBytes), &off)
	if off["name"] != "docs-writer" || off["online"] != false || off["connected"] != false || off["presence"] != "offline" {
		t.Fatalf("unexpected offline peer detail: %v", off)
	}
}
