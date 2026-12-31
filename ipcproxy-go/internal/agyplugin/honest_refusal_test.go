package agyplugin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestAgyPluginSendRefusalReturnsErrorAndRefusalsPassThrough(t *testing.T) {
	refusal := []map[string]any{{
		"from":          "a4sx",
		"authority":     "a4sx",
		"not_from_peer": true,
		"msg_id":        "01AGYLATE.L1",
		"to":            "bob",
		"reason":        "denied",
		"text":          "[a4sx ipc-proxy notice] your message to bob was NOT delivered: not allowed by the flow policy. Nothing reached bob.",
		"at":            "2026-12-25T11:20:00Z",
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/send":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     false,
				"msg_id": "01AGYREF01.L1",
				"notice": map[string]any{
					"text":   "[a4sx ipc-proxy notice] your message to bob was NOT delivered: not allowed by the flow policy. Nothing reached bob.",
					"failed": true,
				},
			})
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bound":              true,
				"agy_attach":         true,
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
	host := liveTestHost(t)
	if rc := RunSessionStart(attachDir, host, strings.NewReader(`{"conversation_id":"`+mcpTestConvID+`"}`)); rc != 0 {
		t.Fatalf("RunSessionStart: %d", rc)
	}
	bindDoc, _ := json.Marshal(map[string]any{
		"v": 1, "seq": 1,
		"sessions": map[string]any{
			mcpTestConvID: map[string]any{"seq": 1, "instance_id": mcpTestIID, "cell": "cella", "mesh_name": "Team"},
		},
	})
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cellDoc, _ := json.Marshal(map[string]any{
		"v": 1, "pid": host.PID, "proc_start": host.Start, "port": port,
		"token": strings.Repeat("a", 64), "cell": "cella", "instance_id": mcpTestIID, "agy_attach": true,
	})
	if err := os.WriteFile(filepath.Join(cellsDir, mcpTestIID+".json"), cellDoc, 0o600); err != nil {
		t.Fatal(err)
	}

	resps := runMCPSequence(t, MCPOpts{AttachDir: attachDir, Host: host, Aliases: true}, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "send_message", "arguments": map[string]any{"to": "bob", "text": "hi"},
		}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "status", "arguments": map[string]any{},
		}},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{
			"name": "list_peers", "arguments": map[string]any{},
		}},
	})
	body, isErr := toolCallResult(t, resps[0])
	if !isErr || body["ok"] != false {
		t.Fatalf("send_message expected isErr=true ok=false, got isErr=%v body=%v", isErr, body)
	}
	for i := 1; i <= 2; i++ {
		b, errFlag := toolCallResult(t, resps[i])
		if errFlag {
			t.Fatalf("resp %d unexpectedly errored: %v", i, b)
		}
		got, ok := b["a4sx_send_refusals"].([]any)
		if !ok || len(got) != 1 {
			t.Fatalf("resp %d missing a4sx_send_refusals: %v", i, b)
		}
	}
}
