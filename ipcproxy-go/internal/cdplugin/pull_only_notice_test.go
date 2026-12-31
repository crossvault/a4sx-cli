package cdplugin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestCDPluginSendPassesNoticesTrueAndSurfacesPullOnlyNotice(t *testing.T) {
	origProcLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origProcLive })

	const wantNotice = "[a4sx ipc-proxy notice] Sent to \u00abgrok-cell\u00bb. That cell only looks when its person asks it to."
	var sawNotices bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/send" {
			w.WriteHeader(404)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		sawNotices, _ = body["notices"].(bool)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"msg_id": "01CDPULL01.L1",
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
	const iid = "ins_CDPullOnly01"
	writeCellState(t, attachDir, iid, "cd-cell", port, true)

	resps := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid}, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "a4sx_mesh_send_message",
			"arguments": map[string]any{"to": "grok-cell", "text": "hello grok"},
		},
	})
	if !sawNotices {
		t.Fatal("cdplugin /v1/send must send notices:true")
	}
	body, isErr := toolCallResult(t, resps[0])
	if isErr || body["ok"] != true {
		t.Fatalf("expected non-error ok, got isErr=%v body=%v", isErr, body)
	}
	n, _ := body["notice"].(map[string]any)
	if n == nil || n["failed"] != false || n["text"] != wantNotice {
		t.Fatalf("notice = %v, want non-failed %q", n, wantNotice)
	}
}
