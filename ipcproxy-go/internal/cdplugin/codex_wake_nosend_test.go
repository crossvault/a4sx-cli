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

func writeCodexCellState(t *testing.T, attachDir, iid, cellName string, port int) {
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
		"harness":     "codex",
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCDPluginCodexWokenRunOmitsAndRefusesSend(t *testing.T) {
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
				"bound":                true,
				"mcp_attach":           true,
				"cell":                 "codex-cell",
				"codex_wake_in_flight": wakeInFlight.Load(),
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

	const iid = "ins_codexwake01"
	attachDir := t.TempDir()
	writeCodexCellState(t, attachDir, iid, "codex-cell", port)

	// 1. Woken Codex run (codex_wake_in_flight: true):
	//    - tools/list MUST omit a4sx_mesh_send_message.
	//    - Direct tools/call to a4sx_mesh_send_message MUST be refused (403 send_not_allowed) without hitting POST /v1/send.
	wakeInFlight.Store(true)
	for _, h := range []string{"codex", "codex-cli", "codex-desktop"} {
		resps := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid, Harness: h},
			map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
			map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "alice", "text": "sneaky send"},
			}},
		)
		names := listedToolNames(t, resps[0])
		if names["a4sx_mesh_send_message"] || names["send_message"] {
			t.Fatalf("harness=%q woken run tools/list MUST omit send tools, got %v", h, names)
		}
		for _, want := range []string{"a4sx_mesh_status", "a4sx_mesh_list_peers", "a4sx_mesh_read_inbox", "a4sx_mesh_read_message"} {
			if !names[want] {
				t.Fatalf("harness=%q woken run tools/list missing %q: %v", h, want, names)
			}
		}
		if payload, isErr := toolCallResult(t, resps[1]); !isErr || payload["error"] != "send_not_allowed" || payload["status"] != float64(403) {
			t.Fatalf("harness=%q direct a4sx_mesh_send_message in woken run: isErr=%v payload=%v", h, isErr, payload)
		}
	}
	if got := sendCalls.Load(); got != 0 {
		t.Fatalf("POST /v1/send must never be called during woken Codex run, got %d", got)
	}

	// 2. Normal interactive Codex run (codex_wake_in_flight: false):
	//    - tools/list includes a4sx_mesh_send_message.
	wakeInFlight.Store(false)
	respsLive := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid, Harness: "codex"},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
	)
	namesLive := listedToolNames(t, respsLive[0])
	if !namesLive["a4sx_mesh_send_message"] {
		t.Fatalf("interactive Codex run tools/list should include a4sx_mesh_send_message, got %v", namesLive)
	}
}
