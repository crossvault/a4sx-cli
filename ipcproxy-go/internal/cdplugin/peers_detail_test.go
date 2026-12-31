package cdplugin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestCDPluginListPeersRequestsDetailAndReturnsPeerDetails(t *testing.T) {
	origProcLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origProcLive })

	var seenQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/peers" {
			w.WriteHeader(404)
			return
		}
		seenQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{
			"peers": []string{"backend", "qa-win"},
			"peer_details": []map[string]any{
				{
					"name":      "backend",
					"online":    true,
					"connected": false,
					"presence":  "online",
					"kind":      "agent",
					"role":      "member",
					"own":       true,
					"mesh_id":   "msh_g8test",
				},
				{
					"name":      "qa-win",
					"online":    true,
					"connected": true,
					"presence":  "online",
					"kind":      "agent",
					"role":      "member",
					"own":       true,
					"mesh_id":   "msh_g8test",
				},
			},
		})
	}))
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	attachDir := t.TempDir()
	const iid = "ins_CDPeersDetail01"
	writeCellState(t, attachDir, iid, "coordinator", port, true)

	resps := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid}, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "a4sx_mesh_list_peers", "arguments": map[string]any{}},
	})
	if seenQuery != "detail=1" {
		t.Fatalf("expected detail=1 query, got %q", seenQuery)
	}
	body, isErr := toolCallResult(t, resps[0])
	if isErr {
		t.Fatalf("a4sx_mesh_list_peers unexpectedly errored: %v", body)
	}
	details, ok := body["peer_details"].([]any)
	if !ok || len(details) != 2 {
		t.Fatalf("missing peer_details: %v", body)
	}
	first, _ := details[0].(map[string]any)
	if first["name"] != "backend" || first["online"] != true || first["connected"] != false {
		t.Fatalf("unexpected first peer_detail: %v", first)
	}
}
