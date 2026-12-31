package cdplugin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestCDPluginSendRefusalReturnsErrorAndRefusalsPassThrough(t *testing.T) {
	origProcLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origProcLive })

	refusal := []map[string]any{{
		"from":          "a4sx",
		"authority":     "a4sx",
		"not_from_peer": true,
		"msg_id":        "01LATE.L1",
		"to":            "bob",
		"reason":        "rate_limited",
		"text":          "[a4sx ipc-proxy notice] your message to bob was NOT delivered: rate limited. Nothing reached bob.",
		"at":            "2026-12-25T11:20:00Z",
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/send":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     false,
				"msg_id": "01CDREF01.L1",
				"notice": map[string]any{
					"text":   "[a4sx ipc-proxy notice] your message to bob was NOT delivered: rate limited. Nothing reached bob.",
					"failed": true,
				},
			})
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bound":              true,
				"mcp_attach":         true,
				"a4sx_send_refusals": refusal,
			})
		case "/v1/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"peers":              []string{"bob"},
				"a4sx_send_refusals": refusal,
			})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	attachDir := t.TempDir()
	const iid = "ins_CDRefusal01"
	writeCellState(t, attachDir, iid, "cd-cell", port, true)

	// 1. Refused send -> isError=true, ok=false, failed notice preserved.
	resps := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid}, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "bob", "text": "hi"}},
	})
	body, isErr := toolCallResult(t, resps[0])
	if !isErr || body["ok"] != false {
		t.Fatalf("expected isErr=true ok=false, got isErr=%v body=%v", isErr, body)
	}
	n, _ := body["notice"].(map[string]any)
	if n == nil || n["failed"] != true {
		t.Fatalf("expected failed:true notice, got %v", n)
	}

	// 2. a4sx_send_refusals passes through on status and list_peers.
	for _, tool := range []string{"a4sx_mesh_status", "a4sx_mesh_list_peers"} {
		rs := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid}, map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": map[string]any{}},
		})
		b, errFlag := toolCallResult(t, rs[0])
		if errFlag {
			t.Fatalf("%s unexpectedly errored: %v", tool, b)
		}
		got, ok := b["a4sx_send_refusals"].([]any)
		if !ok || len(got) != 1 {
			t.Fatalf("%s missing a4sx_send_refusals: %v", tool, b)
		}
	}
}
