package cdplugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
)

func writeGrokCellState(t *testing.T, attachDir, iid, cellName string, port int) {
	t.Helper()
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"v":           1,
		"pid":         os.Getpid(),
		"proc_start":  "test-start",
		"port":        port,
		"token":       testToken,
		"cell":        cellName,
		"mesh_id":     "mesh_01",
		"instance_id": iid,
		"mcp_attach":  true,
		"harness":     "grok-build",
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func listedToolNames(t *testing.T, resp map[string]any) map[string]bool {
	t.Helper()
	res, _ := resp["result"].(map[string]any)
	rawTools, ok := res["tools"].([]any)
	if !ok {
		t.Fatalf("tools/list missing tools array: %v", resp)
	}
	names := make(map[string]bool, len(rawTools))
	for _, rt := range rawTools {
		m, _ := rt.(map[string]any)
		if n, _ := m["name"].(string); n != "" {
			names[n] = true
		}
	}
	return names
}

func TestCDPluginGrokWokenRunOmitsAndRefusesSend(t *testing.T) {
	origProcLive := mcpProcLive
	mcpProcLive = func(pid int, start string) bool { return start == "test-start" }
	t.Cleanup(func() { mcpProcLive = origProcLive })

	var wakeInFlight atomic.Bool
	var sendCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bound":               true,
				"mcp_attach":          true,
				"cell":                "grok-cell",
				"grok_wake_in_flight": wakeInFlight.Load(),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/send":
			sendCalls.Add(1)
			_, _ = w.Write([]byte(`{"ok":true,"msg_id":"should-not-happen"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	const iid = "ins_grokwake01"
	attachDir := t.TempDir()
	writeGrokCellState(t, attachDir, iid, "grok-cell", port)

	// 1. Woken Grok run (grok_wake_in_flight: true):
	//    - tools/list MUST completely omit a4sx_mesh_send_message and send_message.
	//    - Direct tools/call to a4sx_mesh_send_message MUST be refused (403 send_not_allowed) without hitting POST /v1/send.
	//    - Direct tools/call to send_message MUST be refused (unknown_tool).
	wakeInFlight.Store(true)
	resps := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid, Harness: "grok"},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name":      "a4sx_mesh_send_message",
			"arguments": map[string]any{"to": "alice", "text": "sneaky send"},
		}},
		map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{
			"name":      "send_message",
			"arguments": map[string]any{"to": "alice", "text": "sneaky alias"},
		}},
	)
	names := listedToolNames(t, resps[0])
	if names["a4sx_mesh_send_message"] || names["send_message"] {
		t.Fatalf("woken run tools/list MUST omit send tools, got %v", names)
	}
	for _, want := range []string{"a4sx_mesh_status", "a4sx_mesh_list_peers", "a4sx_mesh_read_inbox", "a4sx_mesh_read_message"} {
		if !names[want] {
			t.Fatalf("woken run tools/list missing %q: %v", want, names)
		}
	}
	if payload, isErr := toolCallResult(t, resps[1]); !isErr || payload["error"] != "send_not_allowed" || payload["status"] != float64(403) {
		t.Fatalf("direct a4sx_mesh_send_message in woken run: isErr=%v payload=%v", isErr, payload)
	}
	if payload, isErr := toolCallResult(t, resps[2]); !isErr || payload["error"] != "unknown_tool" {
		t.Fatalf("direct send_message in woken run: isErr=%v payload=%v", isErr, payload)
	}
	if got := sendCalls.Load(); got != 0 {
		t.Fatalf("POST /v1/send must never be called during woken run, got %d", got)
	}

	// 2. Explicit MCPOpts.NoSend=true (even when grok_wake_in_flight: false):
	//    - tools/list MUST omit a4sx_mesh_send_message.
	//    - Direct tools/call MUST be refused (403 send_not_allowed) without hitting POST /v1/send.
	wakeInFlight.Store(false)
	respsNoSend := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid, Harness: "grok", NoSend: true},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name":      "a4sx_mesh_send_message",
			"arguments": map[string]any{"to": "alice", "text": "blocked by NoSend"},
		}},
	)
	namesNoSend := listedToolNames(t, respsNoSend[0])
	if namesNoSend["a4sx_mesh_send_message"] || namesNoSend["send_message"] {
		t.Fatalf("NoSend tools/list MUST omit send tools, got %v", namesNoSend)
	}
	if payload, isErr := toolCallResult(t, respsNoSend[1]); !isErr || payload["error"] != "send_not_allowed" || payload["status"] != float64(403) {
		t.Fatalf("direct a4sx_mesh_send_message with NoSend: isErr=%v payload=%v", isErr, payload)
	}
	if got := sendCalls.Load(); got != 0 {
		t.Fatalf("POST /v1/send must never be called with NoSend, got %d", got)
	}

	// 3. Normal interactive Grok run (grok_wake_in_flight: false, NoSend: false):
	//    - tools/list includes a4sx_mesh_send_message.
	respsLive := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid, Harness: "grok"},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
	)
	namesLive := listedToolNames(t, respsLive[0])
	if !namesLive["a4sx_mesh_send_message"] {
		t.Fatalf("interactive Grok run tools/list should include a4sx_mesh_send_message, got %v", namesLive)
	}
}
