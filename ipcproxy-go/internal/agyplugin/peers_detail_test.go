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

func TestAgyPluginListPeersRequestsDetailAndReturnsPeerDetails(t *testing.T) {
	var seenQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/peers" {
			w.WriteHeader(404)
			return
		}
		seenQueries = append(seenQueries, r.URL.RawQuery)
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
					"role":      "admin",
					"own":       false,
					"person":    "person:bob",
					"mesh_id":   "msh_g8test",
				},
			},
		})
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
			mcpTestConvID: map[string]any{"seq": 1, "instance_id": mcpTestIID, "cell": "coordinator", "mesh_name": "Team"},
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
		"token": strings.Repeat("a", 64), "cell": "coordinator", "instance_id": mcpTestIID, "agy_attach": true,
	})
	if err := os.WriteFile(filepath.Join(cellsDir, mcpTestIID+".json"), cellDoc, 0o600); err != nil {
		t.Fatal(err)
	}

	resps := runMCPSequence(t, MCPOpts{AttachDir: attachDir, Host: host, Aliases: true}, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "list_peers", "arguments": map[string]any{},
		}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "a4sx_mesh_list_peers", "arguments": map[string]any{},
		}},
	})
	if len(seenQueries) != 2 || seenQueries[0] != "detail=1" || seenQueries[1] != "detail=1" {
		t.Fatalf("expected both calls to request detail=1, got %v", seenQueries)
	}
	for i, resp := range resps {
		body, isErr := toolCallResult(t, resp)
		if isErr {
			t.Fatalf("resp %d unexpectedly errored: %v", i, body)
		}
		details, ok := body["peer_details"].([]any)
		if !ok || len(details) != 2 {
			t.Fatalf("resp %d missing peer_details: %v", i, body)
		}
		first, _ := details[0].(map[string]any)
		second, _ := details[1].(map[string]any)
		if first["name"] != "backend" || first["online"] != true || first["presence"] != "online" {
			t.Fatalf("resp %d unexpected first peer_detail: %v", i, first)
		}
		if second["name"] != "qa-win" || second["person"] != "person:bob" || second["role"] != "admin" {
			t.Fatalf("resp %d unexpected second peer_detail: %v", i, second)
		}
	}
}
