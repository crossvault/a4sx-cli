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

func TestAgyPluginSendPassesNoticesTrueAndSurfacesPullOnlyNotice(t *testing.T) {
	const wantNotice = "[a4sx ipc-proxy notice] Sent to \u00abcursor-cell\u00bb. That cell only looks when its person asks it to."
	var sawNotices []bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/send" {
			w.WriteHeader(404)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n, _ := body["notices"].(bool)
		sawNotices = append(sawNotices, n)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"msg_id": "01AGYPULL01.L1",
			"notice": map[string]any{
				"text":   wantNotice,
				"failed": false,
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
			"name": "send_message", "arguments": map[string]any{"to": "cursor-cell", "text": "hi 1"},
		}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "cursor-cell", "text": "hi 2", "cell": mcpTestIID},
		}},
	})
	if len(sawNotices) != 2 || !sawNotices[0] || !sawNotices[1] {
		t.Fatalf("expected notices:true on both send calls, got %v", sawNotices)
	}
	for i, resp := range resps {
		body, isErr := toolCallResult(t, resp)
		if isErr || body["ok"] != true {
			t.Fatalf("call %d: expected non-error ok, got isErr=%v body=%v", i, isErr, body)
		}
		n, _ := body["notice"].(map[string]any)
		if n == nil || n["failed"] != false || n["text"] != wantNotice {
			t.Fatalf("call %d: notice = %v, want non-failed %q", i, n, wantNotice)
		}
	}
}
