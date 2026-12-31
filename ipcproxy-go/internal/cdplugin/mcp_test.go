package cdplugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeCellState(t *testing.T, attachDir, iid, cellName string, port int, mcpAttach bool) {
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
		"mcp_attach":  mcpAttach,
		"harness":     "claude-desktop",
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func runRPC(t *testing.T, opts MCPOpts, reqs ...map[string]any) []map[string]any {
	t.Helper()
	var in bytes.Buffer
	for _, r := range reqs {
		b, _ := json.Marshal(r)
		in.Write(b)
		in.WriteByte('\n')
	}
	var out bytes.Buffer
	if err := ServeMCP(&in, &out, opts); err != nil {
		t.Fatalf("ServeMCP: %v", err)
	}
	var resps []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("decode resp %q: %v", line, err)
		}
		resps = append(resps, m)
	}
	return resps
}

func toolCallResult(t *testing.T, resp map[string]any) (map[string]any, bool) {
	t.Helper()
	res, _ := resp["result"].(map[string]any)
	isErr, _ := res["isError"].(bool)
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("empty tool content: %v", resp)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("parse tool text %q: %v", text, err)
	}
	return payload, isErr
}

func TestCDPluginMCPFiveTools(t *testing.T) {
	origProcLive := mcpProcLive
	mcpProcLive = func(pid int, start string) bool { return start == "test-start" }
	t.Cleanup(func() { mcpProcLive = origProcLive })

	var ackedMsg string
	var lastSend map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			_, _ = w.Write([]byte(`{"bound":true,"mcp_attach":true,"cell":"cd1","unread_count":1,"token":"should-not-leak"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/peers":
			_, _ = w.Write([]byte(`{"peers":["peerA","peerB"]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/send":
			_ = json.NewDecoder(r.Body).Decode(&lastSend)
			_, _ = w.Write([]byte(`{"ok":true,"msg_id":"out-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
			unread := r.URL.Query().Get("unread")
			limit := r.URL.Query().Get("limit")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"unread_count": 1,
				"unread_q":     unread,
				"limit_q":      limit,
				"messages": []map[string]any{
					{"msg_id": "m1", "from": "peerA", "read": false, "bytes": 5},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox/abcdef012345":
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"error":"ambiguous_ref"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox/m1":
			_, _ = w.Write([]byte(`{"msg_id":"m1","from":"peerA","body":"hello","read":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inbox/m1/ack":
			ackedMsg = "m1"
			_, _ = w.Write([]byte(`{"ok":true,"acked":true,"msg_id":"m1"}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	attachDir := t.TempDir()
	writeCellState(t, attachDir, "ins_CDCell01", "cd1", port, true)

	resps := runRPC(t, MCPOpts{AttachDir: attachDir},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
		map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}}},
		map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_list_peers", "arguments": map[string]any{}}},
		map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "peerA", "text": "ping"}}},
		map[string]any{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_read_inbox", "arguments": map[string]any{"unread_only": true, "limit": 5}}},
		map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_read_message", "arguments": map[string]any{"msg_id": "m1", "ack": true}}},
		map[string]any{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_read_message", "arguments": map[string]any{"msg_id": "../escape"}}},
		map[string]any{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_read_message", "arguments": map[string]any{"msg_id": "abcdef012345"}}},
		map[string]any{"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": map[string]any{"name": "nonexistent_tool", "arguments": map[string]any{}}},
	)
	if len(resps) != 10 {
		t.Fatalf("got %d responses, want 10", len(resps))
	}

	// Verify exact 5 normative tools.
	toolsRaw := resps[1]["result"].(map[string]any)["tools"].([]any)
	wantTools := []string{
		"a4sx_mesh_status",
		"a4sx_mesh_list_peers",
		"a4sx_mesh_send_message",
		"a4sx_mesh_read_inbox",
		"a4sx_mesh_read_message",
	}
	if len(toolsRaw) != len(wantTools) {
		t.Fatalf("tools/list count = %d, want %d", len(toolsRaw), len(wantTools))
	}
	for i, w := range wantTools {
		got := toolsRaw[i].(map[string]any)["name"].(string)
		if got != w {
			t.Fatalf("tool[%d] = %q, want %q", i, got, w)
		}
	}

	// Status strips token.
	stPayload, isErr := toolCallResult(t, resps[2])
	if isErr || stPayload["cell"] != "cd1" {
		t.Fatalf("status = (%v, err=%v)", stPayload, isErr)
	}
	if _, hasTok := stPayload["token"]; hasTok {
		t.Fatalf("status leaked token: %v", stPayload)
	}

	// Peers.
	peersPayload, isErr := toolCallResult(t, resps[3])
	if isErr || len(peersPayload["peers"].([]any)) != 2 {
		t.Fatalf("list_peers = (%v, err=%v)", peersPayload, isErr)
	}

	// Send.
	sendPayload, isErr := toolCallResult(t, resps[4])
	if isErr || sendPayload["ok"] != true || lastSend["to"] != "peerA" || lastSend["text"] != "ping" {
		t.Fatalf("send_message = (%v, err=%v, lastSend=%v)", sendPayload, isErr, lastSend)
	}

	// Read inbox forwards unread_only and limit.
	inboxPayload, isErr := toolCallResult(t, resps[5])
	if isErr || inboxPayload["unread_q"] != "1" || inboxPayload["limit_q"] != "5" {
		t.Fatalf("read_inbox = (%v, err=%v)", inboxPayload, isErr)
	}

	// Read message with ack=true.
	msgPayload, isErr := toolCallResult(t, resps[6])
	if isErr || msgPayload["body"] != "hello" || msgPayload["acked"] != true || ackedMsg != "m1" {
		t.Fatalf("read_message = (%v, err=%v, acked=%q)", msgPayload, isErr, ackedMsg)
	}

	// Path traversal msg_id -> 404 not_found with MCPReadMsgGoneText.
	badMsgPayload, isErr := toolCallResult(t, resps[7])
	if !isErr || badMsgPayload["error"] != "not_found" || badMsgPayload["message"] != MCPReadMsgGoneText {
		t.Fatalf("bad msg_id = (%v, err=%v)", badMsgPayload, isErr)
	}

	// Ambiguous ref -> 409 ambiguous_ref with MCPReadMsgAmbiguousText.
	ambigPayload, isErr := toolCallResult(t, resps[8])
	if !isErr || ambigPayload["error"] != "ambiguous_ref" || ambigPayload["message"] != MCPReadMsgAmbiguousText {
		t.Fatalf("ambiguous ref = (%v, err=%v)", ambigPayload, isErr)
	}

	// Unknown tool.
	unkPayload, isErr := toolCallResult(t, resps[9])
	if !isErr || unkPayload["error"] != "unknown_tool" {
		t.Fatalf("unknown tool = (%v, err=%v)", unkPayload, isErr)
	}

	// Integral float limit (5.0) is accepted as limit=5; fractional (5.5) and string ("5") are ignored.
	rawIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"a4sx_mesh_read_inbox","arguments":{"limit":5.0}}}`,
		`{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"a4sx_mesh_read_inbox","arguments":{"limit":5.5}}}`,
		`{"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"a4sx_mesh_read_inbox","arguments":{"limit":"5"}}}`,
	}, "\n") + "\n"
	var rawOut bytes.Buffer
	if err := ServeMCP(strings.NewReader(rawIn), &rawOut, MCPOpts{AttachDir: attachDir}); err != nil {
		t.Fatalf("ServeMCP float limit: %v", err)
	}
	limLines := strings.Split(strings.TrimSpace(rawOut.String()), "\n")
	if len(limLines) != 3 {
		t.Fatalf("expected 3 responses for float limit test, got %d: %s", len(limLines), rawOut.String())
	}
	for i, wantLim := range []string{"5", "", ""} {
		var r map[string]any
		if err := json.Unmarshal([]byte(limLines[i]), &r); err != nil {
			t.Fatalf("line %d invalid json: %v", i, err)
		}
		p, isErr := toolCallResult(t, r)
		if isErr || p["limit_q"] != wantLim {
			t.Fatalf("case %d: limit_q=%v want=%q (full=%v err=%v)", i, p["limit_q"], wantLim, p, isErr)
		}
	}
}

func TestProxyStarterSingleFlightStoppedAndCredentialStrip(t *testing.T) {
	attachDir := t.TempDir()
	const iid = "ins_CDStart01"

	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret-123")
	t.Setenv("OPENAI_API_KEY", "sk-openai-secret-456")
	t.Setenv("GITHUB_TOKEN", "ghp_secret_789")
	t.Setenv("A4SX_SESSION", "sess_secret_abc")
	t.Setenv("A4SX_DEBUG", "1")

	origStart := StartProxyFunc
	t.Cleanup(func() { StartProxyFunc = origStart })

	var calls atomic.Int32
	var capturedEnv []string
	var envMu sync.Mutex
	entered := make(chan struct{})
	var enterOnce sync.Once
	gate := make(chan struct{})

	StartProxyFunc = func(dir, id string, scrubbedEnv []string) {
		calls.Add(1)
		envMu.Lock()
		capturedEnv = append([]string(nil), scrubbedEnv...)
		envMu.Unlock()
		enterOnce.Do(func() { close(entered) })
		<-gate
	}

	ps := newProxyStarter(10 * time.Second)
	now := time.Unix(1000, 0)
	ps.now = func() time.Time { return now }

	// Single-flight: 5 concurrent callers trigger StartProxyFunc exactly once.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ps.ensure(attachDir, iid)
		}()
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(gate)
		t.Fatal("StartProxyFunc never entered")
	}
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("single-flight StartProxyFunc calls = %d, want 1", got)
	}

	// Verify credentials were stripped from child env while operational A4SX_DEBUG remained.
	envMap := map[string]string{}
	for _, e := range capturedEnv {
		if k, v, ok := strings.Cut(e, "="); ok {
			envMap[strings.ToUpper(k)] = v
		}
	}
	for _, forbidden := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "A4SX_SESSION"} {
		if _, found := envMap[forbidden]; found {
			t.Fatalf("credential %s was NOT stripped from child env", forbidden)
		}
	}
	if envMap["A4SX_DEBUG"] != "1" {
		t.Fatalf("operational env A4SX_DEBUG was not preserved")
	}

	// Cooldown blocks immediate retry.
	gate = make(chan struct{})
	close(gate)
	if ps.ensure(attachDir, iid) {
		t.Fatalf("expected cooldown to block immediate retry")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls after cooldown block = %d, want 1", calls.Load())
	}

	// Advance clock past cooldown, but set stopped sentinel -> MUST NOT start.
	now = now.Add(15 * time.Second)
	stopPath := filepath.Join(ccattach.ProxyDirOf(attachDir, iid), "stopped")
	if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ps.ensure(attachDir, iid) {
		t.Fatalf("expected stopped sentinel to prevent start")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls with stopped sentinel = %d, want 1", calls.Load())
	}

	// Remove stopped sentinel -> start succeeds.
	if err := os.Remove(stopPath); err != nil {
		t.Fatal(err)
	}
	if !ps.ensure(attachDir, iid) {
		t.Fatalf("expected start after clearing stopped sentinel")
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after clearing stopped sentinel = %d, want 2", calls.Load())
	}
}

func TestCDPluginStatusRespectsStoppedSentinel(t *testing.T) {
	origProcLive := mcpProcLive
	mcpProcLive = func(pid int, start string) bool { return false }
	t.Cleanup(func() { mcpProcLive = origProcLive })

	origStart := StartProxyFunc
	var calls atomic.Int32
	StartProxyFunc = func(dir, id string, _ []string) { calls.Add(1) }
	t.Cleanup(func() { StartProxyFunc = origStart })

	attachDir := t.TempDir()
	const iid = "ins_CDStopped01"
	writeCellState(t, attachDir, iid, "cd-stopped", 45123, true)
	stopPath := filepath.Join(ccattach.ProxyDirOf(attachDir, iid), "stopped")
	if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	resps := runRPC(t, MCPOpts{AttachDir: attachDir},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}}},
	)
	payload, isErr := toolCallResult(t, resps[0])
	if isErr || payload["stopped"] != true || payload["bound"] != true {
		t.Fatalf("stopped status = (%v, err=%v)", payload, isErr)
	}
	if msg, _ := payload["message"].(string); !strings.Contains(msg, "--harness claude-desktop") {
		t.Fatalf("stopped status message should mention --harness claude-desktop, got %q", msg)
	}
	if calls.Load() != 0 {
		t.Fatalf("StartProxyFunc called %d times despite stopped sentinel", calls.Load())
	}

	// Unbound status message must also mention --harness claude-desktop.
	unboundResps := runRPC(t, MCPOpts{AttachDir: t.TempDir()},
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}}},
	)
	ubPayload, ubErr := toolCallResult(t, unboundResps[0])
	if ubErr || ubPayload["bound"] != false {
		t.Fatalf("unbound status = (%v, err=%v)", ubPayload, ubErr)
	}
	if msg, _ := ubPayload["message"].(string); !strings.Contains(msg, "--harness claude-desktop") {
		t.Fatalf("unbound status message should mention --harness claude-desktop, got %q", msg)
	}
}

// A send whose answer is lost was written: it isn't sent again, the proxy isn't started, and Claude is told that the
// message may have gone out. A send nobody took is sent once, on the restarted proxy.
func TestCDPluginSendNeverRepeated(t *testing.T) {
	origProcLive, origStart := mcpProcLive, StartProxyFunc
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive, StartProxyFunc = origProcLive, origStart })

	const iid = "ins_CDSend01"
	serve := func(cut bool) (int, *atomic.Int32) {
		var posts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.Method == http.MethodPost && r.URL.Path == "/v1/send" && body["text"] == "ping" {
				posts.Add(1)
			}
			if cut {
				panic(http.ErrAbortHandler) // the connection closes without an answer
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		t.Cleanup(srv.Close)
		_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
		port, _ := strconv.Atoi(p)
		return port, &posts
	}
	send := func(attachDir string) (map[string]any, bool) {
		resps := runRPC(t, MCPOpts{AttachDir: attachDir, CellIID: iid}, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "peerA", "text": "ping"}}})
		return toolCallResult(t, resps[0])
	}
	goodPort, goodPosts := serve(false)
	var starts atomic.Int32
	StartProxyFunc = func(dir, id string, _ []string) {
		starts.Add(1)
		writeCellState(t, dir, id, "cd1", goodPort, true)
	}

	cutPort, cutPosts := serve(true)
	dir := t.TempDir()
	writeCellState(t, dir, iid, "cd1", cutPort, true)
	ans, isErr := send(dir)
	want := strings.ReplaceAll(TextGrokMaybe, "{why}", "RemoteDisconnected")
	if !isErr || ans["error"] != "maybe_sent" || ans["message"] != want {
		t.Errorf("answer lost: %v (error %v)", ans, isErr)
	}
	if cutPosts.Load() != 1 || goodPosts.Load() != 0 || starts.Load() != 0 {
		t.Errorf("answer lost: %d posts, %d on a second proxy, %d starts; want 1, 0, 0", cutPosts.Load(), goodPosts.Load(), starts.Load())
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0") // a port where nobody listens
	if err != nil {
		t.Fatal(err)
	}
	downPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	dir = t.TempDir()
	writeCellState(t, dir, iid, "cd1", downPort, true)
	if ans, isErr = send(dir); isErr || ans["ok"] != true || goodPosts.Load() != 1 || starts.Load() != 1 {
		t.Errorf("refused: %v (error %v), %d posts, %d starts; want ok, 1, 1", ans, isErr, goodPosts.Load(), starts.Load())
	}
}

func TestCDPluginAutoRevivesDeadProxyOnStartup(t *testing.T) {
	t.Run("all_mcp_desktop_harnesses_revive_on_initialize_without_tool_call", func(t *testing.T) {
		origProcLive := mcpProcLive
		mcpProcLive = func(int, string) bool { return false }
		t.Cleanup(func() { mcpProcLive = origProcLive })

		for _, harness := range []string{
			"claude-desktop", "chatgpt", "codex-desktop", "opencode", "cursor", "grok",
		} {
			t.Run(harness, func(t *testing.T) {
				attachDir := t.TempDir()
				const iid = "ins_MCPHarness01"
				bindDoc, _ := json.Marshal(map[string]any{
					"v":   1,
					"seq": 3,
					"sessions": map[string]any{
						harness + "-" + iid: map[string]any{
							"seq":         3,
							"instance_id": iid,
							"cell":        "cell-" + harness,
							"harness":     harness,
						},
					},
				})
				if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindDoc, 0o600); err != nil {
					t.Fatal(err)
				}

				var calls atomic.Int32
				var revivedIID atomic.Value
				entered := make(chan struct{})
				release := make(chan struct{})
				revived := make(chan struct{})

				inR, inW := io.Pipe()
				outR, outW := io.Pipe()
				serveDone := make(chan error, 1)
				go func() {
					serveDone <- ServeMCP(inR, outW, MCPOpts{
						AttachDir: attachDir,
						ReviveProxy: func(ctx context.Context, gotIID string) error {
							calls.Add(1)
							revivedIID.Store(gotIID)
							close(entered)
							<-release
							close(revived)
							return nil
						},
					})
					_ = outW.Close()
				}()

				<-entered

				// Desktop app sends initialize + notifications/initialized + tools/list (NO tools/call).
				// MCP handshake MUST succeed immediately while proxy revival runs in background.
				br := bufio.NewReader(outR)
				readID := func(wantID int) {
					t.Helper()
					line, err := br.ReadBytes('\n')
					if err != nil {
						t.Fatalf("read reply %d: %v", wantID, err)
					}
					var resp map[string]any
					if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
						t.Fatalf("decode reply %d: %v", wantID, err)
					}
					if int(resp["id"].(float64)) != wantID {
						t.Fatalf("reply id = %v, want %d", resp["id"], wantID)
					}
				}
				_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
				readID(1)
				_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
				_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
				readID(2)

				close(release)
				<-revived
				_ = inW.Close()
				if err := <-serveDone; err != nil {
					t.Fatalf("ServeMCP: %v", err)
				}
				if got := calls.Load(); got != 1 {
					t.Fatalf("%s startup ReviveProxy calls = %d, want 1", harness, got)
				}
				if got, _ := revivedIID.Load().(string); got != iid {
					t.Fatalf("%s revived iid = %q, want %q", harness, got, iid)
				}
			})
		}
	})

	t.Run("already_live_proxy_triggers_zero_spawns_on_startup", func(t *testing.T) {
		origProcLive := mcpProcLive
		mcpProcLive = func(int, string) bool { return true }
		t.Cleanup(func() { mcpProcLive = origProcLive })

		attachDir := t.TempDir()
		writeCellState(t, attachDir, "ins_CDLive01", "cd-live", 45124, true)

		var calls atomic.Int32
		resps := runRPC(t, MCPOpts{
			AttachDir: attachDir,
			ReviveProxy: func(context.Context, string) error {
				calls.Add(1)
				return nil
			},
		},
			map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}},
			map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
		)
		if len(resps) != 2 {
			t.Fatalf("got %d responses, want 2", len(resps))
		}
		if calls.Load() != 0 {
			t.Fatalf("live proxy triggered %d startup revivals, want 0", calls.Load())
		}
	})

	t.Run("stopped_unbound_and_ambiguous_trigger_zero_spawns_on_startup", func(t *testing.T) {
		origProcLive := mcpProcLive
		mcpProcLive = func(int, string) bool { return false }
		t.Cleanup(func() { mcpProcLive = origProcLive })

		// 1. Stopped sentinel present -> 0 spawns.
		stoppedDir := t.TempDir()
		const stopIID = "ins_CDStopStart01"
		writeCellState(t, stoppedDir, stopIID, "cd-stop", 45125, true)
		stopPath := filepath.Join(ccattach.ProxyDirOf(stoppedDir, stopIID), "stopped")
		if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// 2. Ambiguous (2 bound cells, no explicit CellIID) -> 0 spawns.
		ambigDir := t.TempDir()
		writeCellState(t, ambigDir, "ins_CDAmbig01", "cd-a", 45126, true)
		writeCellState(t, ambigDir, "ins_CDAmbig02", "cd-b", 45127, true)

		// 3. Unbound (empty attachDir) -> 0 spawns.
		emptyDir := t.TempDir()

		for name, dir := range map[string]string{
			"stopped":   stoppedDir,
			"ambiguous": ambigDir,
			"unbound":   emptyDir,
		} {
			var calls atomic.Int32
			_ = runRPC(t, MCPOpts{
				AttachDir: dir,
				ReviveProxy: func(context.Context, string) error {
					calls.Add(1)
					return nil
				},
			}, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}})
			if calls.Load() != 0 {
				t.Fatalf("%s case triggered %d startup revivals, want 0", name, calls.Load())
			}
		}
	})

	t.Run("startup_and_tool_call_coalesce_single_revive", func(t *testing.T) {
		origProcLive := mcpProcLive
		var live atomic.Bool
		mcpProcLive = func(int, string) bool { return live.Load() }
		t.Cleanup(func() { mcpProcLive = origProcLive })

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/status" {
				_, _ = w.Write([]byte(`{"bound":true,"mcp_attach":true,"cell":"cd-coal"}`))
				return
			}
			w.WriteHeader(404)
		}))
		t.Cleanup(srv.Close)
		port := srv.Listener.Addr().(*net.TCPAddr).Port

		attachDir := t.TempDir()
		const iid = "ins_CDCoalesce01"
		writeCellState(t, attachDir, iid, "cd-coal", 45128, true)

		var calls atomic.Int32
		entered := make(chan struct{})
		release := make(chan struct{})

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		serveDone := make(chan error, 1)
		go func() {
			serveDone <- ServeMCP(inR, outW, MCPOpts{
				AttachDir: attachDir,
				ReviveProxy: func(ctx context.Context, gotIID string) error {
					if calls.Add(1) == 1 {
						close(entered)
						<-release
						writeCellState(t, attachDir, gotIID, "cd-coal", port, true)
						live.Store(true)
					}
					return nil
				},
			})
			_ = outW.Close()
		}()

		<-entered
		// Issue a tool call while startup revival is in-flight; must coalesce onto the same flight.
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a4sx_mesh_status","arguments":{}}}`+"\n")
		time.Sleep(25 * time.Millisecond)
		close(release)

		br := bufio.NewReader(outR)
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read status reply: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
			t.Fatalf("decode reply: %v", err)
		}
		payload, isErr := toolCallResult(t, resp)
		if isErr || payload["bound"] != true || payload["cell"] != "cd-coal" {
			t.Fatalf("status after coalesced revive = (%v, isErr=%v)", payload, isErr)
		}
		_ = inW.Close()
		if err := <-serveDone; err != nil {
			t.Fatalf("ServeMCP: %v", err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("coalesced ReviveProxy calls = %d, want 1", got)
		}
	})

	t.Run("failed_revive_graceful_error_no_crash_no_spin", func(t *testing.T) {
		origProcLive := mcpProcLive
		mcpProcLive = func(int, string) bool { return false }
		t.Cleanup(func() { mcpProcLive = origProcLive })

		attachDir := t.TempDir()
		const iid = "ins_CDFailRevive01"
		writeCellState(t, attachDir, iid, "cd-fail", 45129, true)

		var calls atomic.Int32
		resps := runRPC(t, MCPOpts{
			AttachDir: attachDir,
			ReviveProxy: func(context.Context, string) error {
				calls.Add(1)
				return errors.New("broken_setup")
			},
		},
			map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}}},
			map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}}},
		)
		if len(resps) != 2 {
			t.Fatalf("got %d responses, want 2", len(resps))
		}
		for i, r := range resps {
			payload, isErr := toolCallResult(t, r)
			if isErr || payload["bound"] != false {
				t.Fatalf("resp[%d] expected graceful unbound status, got (%v, isErr=%v)", i, payload, isErr)
			}
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("ReviveProxy calls across startup+2 calls = %d, want 1 (cooldown prevents spin-loop)", got)
		}
	})
}
