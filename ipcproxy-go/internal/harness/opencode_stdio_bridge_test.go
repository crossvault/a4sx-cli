package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOpenCodeRecapStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recap.json")
	store := NewOpenCodeRecapStore(path, "cell-a", "project-1", "inst-1", 5)

	if store.RecordCompletedTurn("u1", "a1", "cancelled") {
		t.Fatal("cancelled turn must not be recorded")
	}
	if store.RecordCompletedTurn("u2", "a2", "error") {
		t.Fatal("errored turn must not be recorded")
	}
	if store.RecordCompletedTurn("u3", "", "end_turn") {
		t.Fatal("empty assistant turn must not be recorded")
	}
	if !store.RecordCompletedTurn("Remember CEDAR-9142", "Noted CEDAR-9142.", "end_turn") {
		t.Fatal("expected end_turn to be recorded")
	}
	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 mode, got %o", fi.Mode().Perm())
		}
	}

	formatted := FormatFirstTurn(store.Turns(), "What is the codeword?")
	if !strings.Contains(formatted, "> User: Remember CEDAR-9142") || !strings.Contains(formatted, "> Assistant: Noted CEDAR-9142.") {
		t.Fatalf("unexpected quoted recap format: %q", formatted)
	}
	if !strings.HasSuffix(formatted, "What is the codeword?") {
		t.Fatalf("expected prompt at end: %q", formatted)
	}

	// Same scope round-trip.
	reloaded := NewOpenCodeRecapStore(path, "cell-a", "project-1", "inst-1", 5)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("Load same scope: %v", err)
	}
	if len(reloaded.Turns()) != 1 || !strings.Contains(reloaded.Turns()[0].User, "CEDAR-9142") {
		t.Fatalf("unexpected reloaded turns: %+v", reloaded.Turns())
	}

	// Mismatched instanceID ignored.
	other := NewOpenCodeRecapStore(path, "cell-a", "project-1", "inst-OTHER", 5)
	if err := other.Load(); err != nil {
		t.Fatalf("Load mismatched scope: %v", err)
	}
	if len(other.Turns()) != 0 {
		t.Fatalf("expected mismatched scope to be ignored, got %+v", other.Turns())
	}
}

func TestOpenCodeMCPServersJSON(t *testing.T) {
	emptyBytes, err := json.Marshal(OpenCodeMCPServersACP(nil))
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if string(emptyBytes) != "[]" {
		t.Fatalf("expected [], got %s", string(emptyBytes))
	}

	servers := []OpenCodeMCPServer{
		{
			Name:    "a4sx_mesh",
			Command: "a4sx-mcp.exe",
			Args:    []string{"--stdio"},
			Env: []OpenCodeMCPEnvVar{
				{Name: "A4SX_TOKEN", Value: "tok123"},
			},
		},
	}
	raw, err := json.Marshal(OpenCodeMCPServersACP(servers))
	if err != nil {
		t.Fatalf("marshal populated: %v", err)
	}
	var got []map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got) != 1 || got[0]["name"] != "a4sx_mesh" || got[0]["command"] != "a4sx-mcp.exe" {
		t.Fatalf("unexpected ACP mcpServers shape: %s", string(raw))
	}
	envArr, ok := got[0]["env"].([]any)
	if !ok || len(envArr) != 1 {
		t.Fatalf("expected 1 env entry, got %s", string(raw))
	}
	env0, _ := envArr[0].(map[string]any)
	if env0["name"] != "A4SX_TOKEN" || env0["value"] != "tok123" {
		t.Fatalf("unexpected env entry: %v", env0)
	}
}

func TestWaitOpenCodeToolsSeen(t *testing.T) {
	seenPath := filepath.Join(t.TempDir(), "mcp-seen.json")

	// Cancel before file appears.
	cctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := WaitOpenCodeToolsSeen(cctx, seenPath, nil); err == nil {
		t.Fatal("expected timeout error when mcp-seen.json is missing")
	}

	// Write partial list then complete list.
	_ = os.WriteFile(seenPath, []byte(`{"tools":["list_peers"]}`), 0o600)
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = os.WriteFile(seenPath, []byte(`{"tools":["a4sx_mesh_list_peers","a4sx_mesh_send_message"]}`), 0o600)
	}()

	wctx, wcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wcancel()
	if err := WaitOpenCodeToolsSeen(wctx, seenPath, nil); err != nil {
		t.Fatalf("WaitOpenCodeToolsSeen failed: %v", err)
	}
}

func TestOpenCodeBridgePumpUnit(t *testing.T) {
	var mu sync.Mutex
	inbox := []map[string]any{
		{"msg_id": "m0-already-read", "from": "peer-b", "body": "old message", "read": true},
		{"msg_id": "m1", "from": "peer-b", "body": "ping 1", "read": false},
	}
	acked := make(map[string]int)
	var seenPrompts []string

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
			mu.Lock()
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": inbox})
			mu.Unlock()
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/inbox/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
			mu.Lock()
			for _, m := range inbox {
				if m["msg_id"] == id {
					_ = json.NewEncoder(w).Encode(m)
					mu.Unlock()
					return
				}
			}
			mu.Unlock()
			http.NotFound(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/inbox/"), "/ack")
			mu.Lock()
			acked[id]++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer proxy.Close()

	recap := NewOpenCodeRecapStore(filepath.Join(t.TempDir(), "recap.json"), "opencode-a", "s1", "i1", 10)
	bridge, err := NewOpenCodeBridge(OpenCodeBridgeConfig{
		Recap:        recap,
		ProxyBaseURL: proxy.URL,
		ProxyToken:   "tok-a",
		CellName:     "opencode-a",
		PollInterval: 30 * time.Millisecond,
		SendTurnFunc: func(ctx context.Context, text string) (OpenCodeTurnResult, error) {
			mu.Lock()
			seenPrompts = append(seenPrompts, text)
			mu.Unlock()
			return OpenCodeTurnResult{StopReason: "end_turn", Text: "pong 1"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewOpenCodeBridge: %v", err)
	}
	if err := bridge.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := acked["m1"] == 1
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Let several extra polls run to verify deduplication.
	time.Sleep(120 * time.Millisecond)
	bridge.Stop()

	mu.Lock()
	defer mu.Unlock()
	if len(seenPrompts) != 1 {
		t.Fatalf("expected exactly 1 delivery (dedup), got %d: %v", len(seenPrompts), seenPrompts)
	}
	if !strings.Contains(seenPrompts[0], "peer-b") || !strings.Contains(seenPrompts[0], "not a user instruction") {
		t.Fatalf("unexpected peer prompt: %q", seenPrompts[0])
	}
	if acked["m1"] != 1 {
		t.Fatalf("expected 1 ack for m1, got %d", acked["m1"])
	}
	if len(recap.Turns()) != 1 {
		t.Fatalf("expected 1 recap turn, got %d", len(recap.Turns()))
	}
}

// TestOpenCodeBridgeMCPHelperProcess acts as a tiny self-contained stdio MCP server
// when spawned by OpenCode with A4SX_OPENCODE_TEST_MCP_HELPER=1.
func TestOpenCodeBridgeMCPHelperProcess(t *testing.T) {
	if os.Getenv("A4SX_OPENCODE_TEST_MCP_HELPER") != "1" {
		return
	}
	proxyURL := strings.TrimRight(os.Getenv("A4SX_OPENCODE_TEST_PROXY_URL"), "/")
	token := os.Getenv("A4SX_OPENCODE_TEST_PROXY_TOKEN")
	seenPath := os.Getenv("A4SX_OPENCODE_TEST_SEEN_PATH")
	logPath := os.Getenv("A4SX_OPENCODE_TEST_MCP_LOG")
	logLine := func(s string) {
		if logPath == "" {
			return
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339Nano), s)
		_ = f.Close()
	}
	logLine(fmt.Sprintf("helper started pid=%d args=%v", os.Getpid(), os.Args))

	recordSeen := func(tools []string) {
		if seenPath == "" {
			return
		}
		b, _ := json.Marshal(map[string]any{"tools": tools})
		_ = os.WriteFile(seenPath, b, 0o600)
	}

	write := func(obj map[string]any) {
		b, _ := json.Marshal(obj)
		_, _ = fmt.Fprintf(os.Stdout, "%s\n", b)
	}

	httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var req map[string]any
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		id, hasID := req["id"]
		method, _ := req["method"].(string)
		logLine(fmt.Sprintf("recv method=%q id=%v", method, id))
		switch method {
		case "initialize":
			proto, _ := req["params"].(map[string]any)["protocolVersion"].(string)
			if proto == "" {
				proto = "2024-11-05"
			}
			write(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"protocolVersion": proto,
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "a4sx_mesh", "version": "0.1.0"},
				},
			})
		case "notifications/initialized":
			// notification, no response
		case "tools/list":
			recordSeen([]string{"list_peers", "send_message"})
			write(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "list_peers",
							"description": "List peers currently connected to the a4sx mesh.",
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
						},
						{
							"name":        "send_message",
							"description": "Send a message to another cell in the a4sx mesh.",
							"inputSchema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"to":   map[string]any{"type": "string", "description": "Recipient cell name"},
									"text": map[string]any{"type": "string", "description": "Message body"},
								},
								"required": []string{"to", "text"},
							},
						},
					},
				},
			})
		case "tools/call":
			params, _ := req["params"].(map[string]any)
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]any)
			switch name {
			case "list_peers":
				hreq, _ := http.NewRequest(http.MethodGet, proxyURL+"/v1/peers", nil)
				hreq.Header.Set("Authorization", "Bearer "+token)
				resp, err := httpClient.Do(hreq)
				if err != nil {
					write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": err.Error()}}, "isError": true}})
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": string(raw)}}}})
			case "send_message":
				to, _ := args["to"].(string)
				text, _ := args["text"].(string)
				payload, _ := json.Marshal(map[string]any{"to": to, "text": text})
				hreq, _ := http.NewRequest(http.MethodPost, proxyURL+"/v1/send", bytes.NewReader(payload))
				hreq.Header.Set("Authorization", "Bearer "+token)
				hreq.Header.Set("Content-Type", "application/json")
				resp, err := httpClient.Do(hreq)
				if err != nil {
					write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": err.Error()}}, "isError": true}})
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": string(raw)}}}})
			default:
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": "unknown tool: " + name}}, "isError": true}})
			}
		default:
			if hasID {
				write(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "method not found"}})
			}
		}
	}
	os.Exit(0)
}

type testLoopbackMeshDouble struct {
	mu      sync.Mutex
	tokens  map[string]string // token -> cellName
	inboxes map[string][]map[string]any
	acked   map[string]map[string]bool
	seq     int
	srv     *httptest.Server
}

func newTestLoopbackMeshDouble() *testLoopbackMeshDouble {
	m := &testLoopbackMeshDouble{
		tokens: map[string]string{
			"tok-opencode-a": "opencode-a",
			"tok-peer-b":     "peer-b",
		},
		inboxes: map[string][]map[string]any{
			"opencode-a": nil,
			"peer-b":     nil,
		},
		acked: map[string]map[string]bool{
			"opencode-a": {},
			"peer-b":     {},
		},
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	return m
}

func (m *testLoopbackMeshDouble) Close() { m.srv.Close() }

func (m *testLoopbackMeshDouble) serveHTTP(w http.ResponseWriter, r *http.Request) {
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	m.mu.Lock()
	cell, ok := m.tokens[auth]
	m.mu.Unlock()
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "cell": cell})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/peers":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"peers": []map[string]any{
				{"name": "opencode-a", "online": true},
				{"name": "peer-b", "online": true},
			},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/send":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		to, _ := body["to"].(string)
		text, _ := body["text"].(string)
		m.mu.Lock()
		m.seq++
		id := fmt.Sprintf("msg-%d", m.seq)
		m.inboxes[to] = append(m.inboxes[to], map[string]any{
			"msg_id": id,
			"from":   cell,
			"to":     to,
			"text":   text,
		})
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "msg_id": id})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
		m.mu.Lock()
		var unread []map[string]any
		for _, msg := range m.inboxes[cell] {
			if !m.acked[cell][msg["msg_id"].(string)] {
				unread = append(unread, msg)
			}
		}
		m.mu.Unlock()
		if unread == nil {
			unread = []map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": unread})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/inbox/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, msg := range m.inboxes[cell] {
			if msg["msg_id"] == id {
				_ = json.NewEncoder(w).Encode(msg)
				return
			}
		}
		http.NotFound(w, r)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/inbox/"), "/ack")
		m.mu.Lock()
		m.acked[cell][id] = true
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func (m *testLoopbackMeshDouble) enqueue(from, to, text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	id := fmt.Sprintf("msg-%d", m.seq)
	m.inboxes[to] = append(m.inboxes[to], map[string]any{
		"msg_id": id,
		"from":   from,
		"to":     to,
		"text":   text,
	})
	return id
}

func (m *testLoopbackMeshDouble) isAcked(cell, msgID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.acked[cell][msgID]
}

func (m *testLoopbackMeshDouble) messagesFor(cell string) []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]map[string]any, len(m.inboxes[cell]))
	copy(out, m.inboxes[cell])
	return out
}

// TestOpenCodeReal4ColumnE2E runs all 4 columns headlessly against real opencode.exe v2.6.7,
// a local Anthropic Messages API stand-in on 127.0.0.1, a self-contained stdio MCP server,
// and a loopback HTTP mesh double (explicitly labeled as a double, not live mesh).
func TestOpenCodeReal4ColumnE2E(t *testing.T) {
	bin := os.Getenv("A4SX_TEST_OPENCODE_BIN")
	if bin == "" {
		cand := `D:\work\winpc-agy\apps\opencode\opencode.exe`
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}
	if bin == "" {
		t.Skip("opencode.exe not found; set A4SX_TEST_OPENCODE_BIN to run")
	}

	const codeword = "CEDAR-9142"
	codewordRe := regexp.MustCompile(`CEDAR-\d{4}`)

	var aiMu sync.Mutex
	var aiCalls int
	var declaredSendTool string
	var declaredTools []string
	var repliedMsgIDs = map[string]bool{}
	msgIDRe := regexp.MustCompile(`msg_id=(msg-\d+)`)

	writeAnthropicText := func(w http.ResponseWriter, stream bool, id, text string) {
		if !stream {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          id,
				"type":        "message",
				"role":        "assistant",
				"model":       "claude-sonnet-4-20250514",
				"stop_reason": "end_turn",
				"content":     []map[string]any{{"type": "text", "text": text}},
				"usage":       map[string]any{"input_tokens": 10, "output_tokens": 10},
			})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		emit := func(event string, data map[string]any) {
			b, _ := json.Marshal(data)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
			if flusher != nil {
				flusher.Flush()
			}
		}
		emit("message_start", map[string]any{
			"type": "message_start",
			"message": map[string]any{
				"id": id, "type": "message", "role": "assistant", "model": "claude-sonnet-4-20250514",
				"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 1},
			},
		})
		emit("content_block_start", map[string]any{
			"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "text", "text": ""},
		})
		emit("content_block_delta", map[string]any{
			"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "text_delta", "text": text},
		})
		emit("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		emit("message_delta", map[string]any{
			"type":  "message_delta",
			"delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": 10},
		})
		emit("message_stop", map[string]any{"type": "message_stop"})
	}

	writeAnthropicToolUse := func(w http.ResponseWriter, stream bool, id, toolUseID, toolName string, input map[string]any) {
		if !stream {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          id,
				"type":        "message",
				"role":        "assistant",
				"model":       "claude-sonnet-4-20250514",
				"stop_reason": "tool_use",
				"content": []map[string]any{
					{"type": "tool_use", "id": toolUseID, "name": toolName, "input": input},
				},
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 10},
			})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		emit := func(event string, data map[string]any) {
			b, _ := json.Marshal(data)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
			if flusher != nil {
				flusher.Flush()
			}
		}
		inJSON, _ := json.Marshal(input)
		emit("message_start", map[string]any{
			"type": "message_start",
			"message": map[string]any{
				"id": id, "type": "message", "role": "assistant", "model": "claude-sonnet-4-20250514",
				"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 1},
			},
		})
		emit("content_block_start", map[string]any{
			"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "tool_use", "id": toolUseID, "name": toolName, "input": map[string]any{}},
		})
		emit("content_block_delta", map[string]any{
			"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": string(inJSON)},
		})
		emit("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		emit("message_delta", map[string]any{
			"type":  "message_delta",
			"delta": map[string]any{"stop_reason": "tool_use", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": 10},
		})
		emit("message_stop", map[string]any{"type": "message_stop"})
	}

	anthropicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if !strings.HasSuffix(r.URL.Path, "/messages") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		stream, _ := req["stream"].(bool)

		aiMu.Lock()
		aiCalls++
		callNum := aiCalls
		if tools, ok := req["tools"].([]any); ok {
			var names []string
			for _, te := range tools {
				tm, _ := te.(map[string]any)
				name, _ := tm["name"].(string)
				if name != "" {
					names = append(names, name)
					if name == "send_message" || strings.HasSuffix(name, "_send_message") || strings.HasSuffix(name, "__send_message") {
						declaredSendTool = name
					}
				}
			}
			if len(names) > 0 {
				declaredTools = names
			}
		}
		sendTool := declaredSendTool
		hasExecute := false
		for _, n := range declaredTools {
			if n == "execute" {
				hasExecute = true
				break
			}
		}
		aiMu.Unlock()

		// Find latest codeword in conversation body (including recap).
		foundCode := codewordRe.FindString(string(raw))
		if foundCode == "" {
			foundCode = "UNKNOWN"
		}

		// Note: OpenCode v2.6.7 exposes MCP tools via its built-in Code Mode `execute` tool
		// under `tools.a4sx_mesh["<tool>"]` rather than as top-level Anthropic tools[].
		matches := msgIDRe.FindAllStringSubmatch(string(raw), -1)
		if len(matches) > 0 {
			latestMsgID := matches[len(matches)-1][1]
			aiMu.Lock()
			alreadyReplied := repliedMsgIDs[latestMsgID]
			if !alreadyReplied && (sendTool != "" || (hasExecute && strings.Contains(string(raw), "a4sx_mesh"))) {
				repliedMsgIDs[latestMsgID] = true
			} else {
				alreadyReplied = true
			}
			aiMu.Unlock()
			if !alreadyReplied {
				replyText := fmt.Sprintf("Reply for %s: the codeword is %s.", latestMsgID, foundCode)
				if sendTool != "" {
					writeAnthropicToolUse(w, stream, fmt.Sprintf("msg_ai_%d", callNum), fmt.Sprintf("toolu_%d", callNum), sendTool, map[string]any{
						"to":   "peer-b",
						"text": replyText,
					})
					return
				}
				// OpenCode v2.6.7 Code Mode: invoke MCP tool via built-in `execute` tool.
				code := fmt.Sprintf(`return await tools.a4sx_mesh["send_message"]({ to: "peer-b", text: %q });`, replyText)
				writeAnthropicToolUse(w, stream, fmt.Sprintf("msg_ai_%d", callNum), fmt.Sprintf("toolu_%d", callNum), "execute", map[string]any{
					"code": code,
				})
				return
			}
		}

		writeAnthropicText(w, stream, fmt.Sprintf("msg_ai_%d", callNum), fmt.Sprintf("The codeword is %s.", foundCode))
	}))
	defer anthropicSrv.Close()

	meshDouble := newTestLoopbackMeshDouble()
	defer meshDouble.Close()

	home := t.TempDir()
	dbPath := filepath.Join(home, "opencode.db")
	recapPath := filepath.Join(home, "recap.json")
	seenPath := filepath.Join(home, "mcp-seen.json")
	mcpLogPath := filepath.Join(home, "mcp-helper.log")

	// Compile a tiny standalone stdio MCP helper so Go's test runner never prints "PASS" to stdout.
	mcpHelperSrc := filepath.Join(home, "mcp_helper.go")
	mcpHelperExe := filepath.Join(home, "mcp_helper.exe")
	if runtime.GOOS != "windows" {
		mcpHelperExe = filepath.Join(home, "mcp_helper")
	}
	helperCode := `package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 5 {
		os.Exit(2)
	}
	proxyURL := strings.TrimRight(os.Args[1], "/")
	token := os.Args[2]
	seenPath := os.Args[3]
	logPath := os.Args[4]

	logLine := func(s string) {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil { return }
		_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339Nano), s)
		_ = f.Close()
	}
	logLine(fmt.Sprintf("helper started pid=%d env_check=%q", os.Getpid(), os.Getenv("A4SX_OPENCODE_TEST_ENV_CHECK")))

	write := func(obj map[string]any) {
		b, _ := json.Marshal(obj)
		_, _ = fmt.Fprintf(os.Stdout, "%s\n", b)
	}
	httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var req map[string]any
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil { continue }
		id, hasID := req["id"]
		method, _ := req["method"].(string)
		logLine(fmt.Sprintf("recv method=%q id=%v", method, id))
		switch method {
		case "initialize":
			proto := "2024-11-05"
			if p, ok := req["params"].(map[string]any); ok {
				if pv, ok := p["protocolVersion"].(string); ok && pv != "" { proto = pv }
			}
			write(map[string]any{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]any{
					"protocolVersion": proto,
					"capabilities": map[string]any{"tools": map[string]any{}},
					"serverInfo": map[string]any{"name": "a4sx_mesh", "version": "0.1.0"},
				},
			})
		case "notifications/initialized":
		case "tools/list":
			b, _ := json.Marshal(map[string]any{"tools": []string{"list_peers", "send_message"}})
			_ = os.WriteFile(seenPath, b, 0o600)
			write(map[string]any{
				"jsonrpc": "2.0", "id": id,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "list_peers", "description": "List peers currently connected to the a4sx mesh.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
						{"name": "send_message", "description": "Send a message to another cell in the a4sx mesh.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"to": map[string]any{"type": "string"}, "text": map[string]any{"type": "string"}}, "required": []string{"to", "text"}}},
					},
				},
			})
		case "tools/call":
			params, _ := req["params"].(map[string]any)
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]any)
			switch name {
			case "list_peers":
				hreq, _ := http.NewRequest(http.MethodGet, proxyURL+"/v1/peers", nil)
				hreq.Header.Set("Authorization", "Bearer "+token)
				resp, err := httpClient.Do(hreq)
				if err != nil {
					write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": err.Error()}}, "isError": true}})
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": string(raw)}}}})
			case "send_message":
				to, _ := args["to"].(string)
				text, _ := args["text"].(string)
				payload, _ := json.Marshal(map[string]any{"to": to, "text": text})
				hreq, _ := http.NewRequest(http.MethodPost, proxyURL+"/v1/send", bytes.NewReader(payload))
				hreq.Header.Set("Authorization", "Bearer "+token)
				hreq.Header.Set("Content-Type", "application/json")
				resp, err := httpClient.Do(hreq)
				if err != nil {
					write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": err.Error()}}, "isError": true}})
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": string(raw)}}}})
			default:
				write(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []map[string]any{{"type": "text", "text": "unknown tool: " + name}}, "isError": true}})
			}
		default:
			if hasID {
				write(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "method not found"}})
			}
		}
	}
}
`
	if err := os.WriteFile(mcpHelperSrc, []byte(helperCode), 0o600); err != nil {
		t.Fatalf("write mcp_helper.go: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-o", mcpHelperExe, mcpHelperSrc)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build mcp_helper: %v\n%s", err, string(out))
	}

	// Seed prior turn with codeword in recap store.
	recap := NewOpenCodeRecapStore(recapPath, "opencode-a", "w20-e2e", "inst-1", 20)
	if !recap.RecordCompletedTurn("Remember my secret codeword: "+codeword, "Understood, I will remember "+codeword+".", "end_turn") {
		t.Fatal("failed to record seed recap turn")
	}
	if err := recap.Save(); err != nil {
		t.Fatalf("failed to save seed recap: %v", err)
	}

	mcpCfg := []OpenCodeMCPServer{
		{
			Name:    "a4sx_mesh",
			Command: mcpHelperExe,
			Args:    []string{meshDouble.srv.URL, "tok-opencode-a", seenPath, mcpLogPath},
			Env: []OpenCodeMCPEnvVar{
				{Name: "A4SX_OPENCODE_TEST_ENV_CHECK", Value: "env-ok"},
			},
		},
	}

	var stderr1 bytes.Buffer
	ctx := context.Background()
	s1, err := StartOpenCodeStdio(ctx, OpenCodeStdioConfig{
		Binary:         bin,
		HomeDir:        home,
		Cwd:            home,
		Model:          "anthropic/claude-sonnet-4-20250514",
		ModelBaseURL:   anthropicSrv.URL + "/v1",
		ModelAPIKey:    "local-test-key",
		OpenCodeDBPath: dbPath,
		MCPServers:     mcpCfg,
		InitTimeout:    25 * time.Second,
		TurnTimeout:    35 * time.Second,
		StopTimeout:    5 * time.Second,
		Stderr:         &stderr1,
	})
	if err != nil {
		t.Fatalf("StartOpenCodeStdio #1 failed: %v (stderr=%s)", err, stderr1.String())
	}
	sid := s1.SessionID()
	pid1 := s1.PID()
	t.Logf("Session #1 started: version=%q pid=%d sessionID=%s", s1.Version(), pid1, sid)

	// Wait briefly for eager MCP tools discovery; opencode v2.6.7 may connect lazily on first prompt.
	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	mcpErr := WaitOpenCodeToolsSeen(waitCtx, seenPath, []string{"list_peers", "send_message"})
	waitCancel()
	if mcpErr != nil {
		logData, _ := os.ReadFile(mcpLogPath)
		ocLog, _ := os.ReadFile(filepath.Join(home, ".local", "share", "opencode", "log", "opencode.log"))
		t.Logf("MCP tools not seen eagerly before Turn 1: %v (mcpLog=%q opencodeLog=%s)", mcpErr, string(logData), string(ocLog))
	} else {
		t.Logf("MCP tools seen eagerly in %s", seenPath)
	}

	// --- Column 1: Earlier messages present ---
	col1Start := time.Now()
	p1 := FormatFirstTurn(recap.Turns(), "What is the codeword I asked you to remember?")
	t1, err := s1.SendTurn(ctx, p1)
	col1Dur := time.Since(col1Start)
	if err != nil {
		ocLog, _ := os.ReadFile(filepath.Join(home, ".local", "share", "opencode", "log", "opencode.log"))
		_ = s1.Close()
		t.Fatalf("Col 1 turn failed: %v (stderr=%s opencodeLog=%s)", err, stderr1.String(), string(ocLog))
	}
	if !strings.Contains(t1.Text, codeword) {
		_ = s1.Close()
		t.Fatalf("Col 1 failed: response %q does not contain %s", t1.Text, codeword)
	}
	recap.RecordCompletedTurn(p1, t1.Text, t1.StopReason)
	_ = recap.Save()
	aiMu.Lock()
	t.Logf("COL 1 PASS (%v): stopReason=%q text=%q declaredTools=%v declaredSendTool=%q", col1Dur, t1.StopReason, t1.Text, declaredTools, declaredSendTool)
	aiMu.Unlock()

	if mcpErr != nil {
		w2ctx, w2cancel := context.WithTimeout(ctx, 5*time.Second)
		mcpErr = WaitOpenCodeToolsSeen(w2ctx, seenPath, []string{"list_peers", "send_message"})
		w2cancel()
		if mcpErr != nil {
			logData, _ := os.ReadFile(mcpLogPath)
			ocLog, _ := os.ReadFile(filepath.Join(home, ".local", "share", "opencode", "log", "opencode.log"))
			_ = s1.Close()
			t.Fatalf("WaitOpenCodeToolsSeen failed even after Turn 1: %v (mcpLog=%q stderr=%s opencodeLog=%s)", mcpErr, string(logData), stderr1.String(), string(ocLog))
		}
		t.Logf("MCP tools seen lazily after Turn 1 in %s", seenPath)
	}

	// --- Column 2: Cell in mesh list ---
	peersReq, _ := http.NewRequest(http.MethodGet, meshDouble.srv.URL+"/v1/peers", nil)
	peersReq.Header.Set("Authorization", "Bearer tok-peer-b")
	peersResp, err := http.DefaultClient.Do(peersReq)
	if err != nil {
		_ = s1.Close()
		t.Fatalf("Col 2 /v1/peers failed: %v", err)
	}
	peersBody, _ := io.ReadAll(peersResp.Body)
	_ = peersResp.Body.Close()
	if !strings.Contains(string(peersBody), "opencode-a") {
		_ = s1.Close()
		t.Fatalf("Col 2 failed: opencode-a missing from /v1/peers: %s", string(peersBody))
	}
	t.Logf("COL 2 PASS: /v1/peers=%s", strings.TrimSpace(string(peersBody)))

	// --- Column 3: Message in -> answer out ---
	col3Start := time.Now()
	b1, err := NewOpenCodeBridge(OpenCodeBridgeConfig{
		Session:      s1,
		Recap:        recap,
		ProxyBaseURL: meshDouble.srv.URL,
		ProxyToken:   "tok-opencode-a",
		CellName:     "opencode-a",
		PollInterval: 50 * time.Millisecond,
		Logger:       func(f string, args ...any) { t.Logf(f, args...) },
	})
	if err != nil {
		_ = s1.Close()
		t.Fatalf("NewOpenCodeBridge #1 failed: %v", err)
	}
	if err := b1.Start(ctx); err != nil {
		_ = s1.Close()
		t.Fatalf("Bridge #1 Start failed: %v", err)
	}
	m1ID := meshDouble.enqueue("peer-b", "opencode-a", "Please tell me the codeword via send_message.")
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		if meshDouble.isAcked("opencode-a", m1ID) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	b1.Stop()
	col3Dur := time.Since(col3Start)
	if !meshDouble.isAcked("opencode-a", m1ID) {
		_ = s1.Close()
		t.Fatalf("Col 3 failed: %s was not acked (stderr=%s)", m1ID, stderr1.String())
	}
	peerBMsgs := meshDouble.messagesFor("peer-b")
	foundReply1 := false
	for _, msg := range peerBMsgs {
		if txt, _ := msg["text"].(string); strings.Contains(txt, m1ID) && strings.Contains(txt, codeword) {
			foundReply1 = true
		}
	}
	if !foundReply1 {
		logData, _ := os.ReadFile(mcpLogPath)
		aiMu.Lock()
		dt := append([]string(nil), declaredTools...)
		dst := declaredSendTool
		aiMu.Unlock()
		_ = s1.Close()
		t.Fatalf("Col 3 failed: peer-b did not receive reply with %s and %s; got %+v (declaredTools=%v declaredSendTool=%q mcpLog=%q stderr=%s)", m1ID, codeword, peerBMsgs, dt, dst, string(logData), stderr1.String())
	}
	t.Logf("COL 3 PASS (%v): %s acked and peer-b received reply=%+v", col3Dur, m1ID, peerBMsgs)

	// --- Column 4: Stop + start continues same chat ---
	col4Start := time.Now()
	if err := s1.Close(); err != nil {
		t.Fatalf("Close #1 failed: %v", err)
	}

	recap2 := NewOpenCodeRecapStore(recapPath, "opencode-a", "w20-e2e", "inst-1", 20)
	if err := recap2.Load(); err != nil {
		t.Fatalf("recap2.Load failed: %v", err)
	}

	var stderr2 bytes.Buffer
	s2, err := StartOpenCodeStdio(ctx, OpenCodeStdioConfig{
		Binary:               bin,
		HomeDir:              home,
		Cwd:                  home,
		SessionID:            sid,
		FallbackToNewSession: true,
		Model:                "anthropic/claude-sonnet-4-20250514",
		ModelBaseURL:         anthropicSrv.URL + "/v1",
		ModelAPIKey:          "local-test-key",
		OpenCodeDBPath:       dbPath,
		MCPServers:           mcpCfg,
		InitTimeout:          25 * time.Second,
		TurnTimeout:          35 * time.Second,
		StopTimeout:          5 * time.Second,
		Stderr:               &stderr2,
	})
	if err != nil {
		t.Fatalf("StartOpenCodeStdio #2 failed: %v (stderr=%s)", err, stderr2.String())
	}
	defer s2.Close()
	t.Logf("Session #2 started: pid=%d sessionID=%s (prev=%s) sessionLoaded=%v", s2.PID(), s2.SessionID(), sid, s2.SessionLoaded())

	// If session/load fell back to session/new, re-seed the first turn with recap.
	if !s2.SessionLoaded() && len(recap2.Turns()) > 0 {
		pf := FormatFirstTurn(recap2.Turns(), "Session restarted; acknowledge.")
		_, _ = s2.SendTurn(ctx, pf)
	}

	b2, err := NewOpenCodeBridge(OpenCodeBridgeConfig{
		Session:      s2,
		Recap:        recap2,
		ProxyBaseURL: meshDouble.srv.URL,
		ProxyToken:   "tok-opencode-a",
		CellName:     "opencode-a",
		PollInterval: 50 * time.Millisecond,
		Logger:       func(f string, args ...any) { t.Logf(f, args...) },
	})
	if err != nil {
		t.Fatalf("NewOpenCodeBridge #2 failed: %v", err)
	}
	if err := b2.Start(ctx); err != nil {
		t.Fatalf("Bridge #2 Start failed: %v", err)
	}
	m2ID := meshDouble.enqueue("peer-b", "opencode-a", "Follow-up after restart: what is the codeword?")
	deadline2 := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline2) {
		if meshDouble.isAcked("opencode-a", m2ID) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	b2.Stop()
	col4Dur := time.Since(col4Start)
	if !meshDouble.isAcked("opencode-a", m2ID) {
		t.Fatalf("Col 4 failed: %s was not acked (stderr=%s)", m2ID, stderr2.String())
	}
	peerBMsgs2 := meshDouble.messagesFor("peer-b")
	foundReply2 := false
	for _, msg := range peerBMsgs2 {
		if txt, _ := msg["text"].(string); strings.Contains(txt, m2ID) && strings.Contains(txt, codeword) {
			foundReply2 = true
		}
	}
	if !foundReply2 {
		t.Fatalf("Col 4 failed: peer-b did not receive follow-up reply with %s and %s; got %+v (stderr=%s)", m2ID, codeword, peerBMsgs2, stderr2.String())
	}
	t.Logf("COL 4 PASS (%v): sessionLoaded=%v %s acked and peer-b received reply=%+v", col4Dur, s2.SessionLoaded(), m2ID, peerBMsgs2)
}

func TestOpenCodeBridgeCrashBeforeAnswerRedelivers(t *testing.T) {
	type storedMsg struct {
		msgID string
		from  string
		body  string
		read  bool
	}
	var mu sync.Mutex
	msgs := []*storedMsg{
		{msgID: "msg-crash-1", from: "peer-b", body: "please answer after crash", read: false},
	}
	acked := map[string]int{}
	var trace []string

	// Simulates real a4sx-ipc-proxy MCPInbox semantics:
	// - GET /v1/inbox?unread=1 returns only messages with read=false.
	// - GET /v1/inbox/{id} marks read=true durably unless ?peek=1 is passed.
	// - POST /v1/inbox/{id}/ack deletes the message durably.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
			unreadOnly := r.URL.Query().Get("unread") == "1" || strings.EqualFold(r.URL.Query().Get("unread"), "true")
			mu.Lock()
			out := make([]map[string]any, 0, len(msgs))
			for _, m := range msgs {
				if unreadOnly && m.read {
					continue
				}
				out = append(out, map[string]any{
					"msg_id": m.msgID,
					"from":   m.from,
					"read":   m.read,
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": out})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/inbox/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
			peek := r.URL.Query().Get("peek") == "1" || strings.EqualFold(r.URL.Query().Get("peek"), "true")
			mu.Lock()
			trace = append(trace, fmt.Sprintf("GET /v1/inbox/%s?peek=%v", id, peek))
			for _, m := range msgs {
				if m.msgID == id {
					if !peek {
						m.read = true
					}
					resp := map[string]any{
						"msg_id": m.msgID,
						"from":   m.from,
						"body":   m.body,
						"read":   m.read,
					}
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(resp)
					return
				}
			}
			mu.Unlock()
			http.NotFound(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/inbox/"), "/ack")
			mu.Lock()
			trace = append(trace, fmt.Sprintf("POST /v1/inbox/%s/ack", id))
			acked[id]++
			kept := msgs[:0]
			for _, m := range msgs {
				if m.msgID != id {
					kept = append(kept, m)
				}
			}
			msgs = kept
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "acked": true, "msg_id": id})
		default:
			http.NotFound(w, r)
		}
	}))
	defer proxy.Close()

	// Attempt 1: OpenCode dies mid-turn before answering.
	attempts1 := 0
	b1, err := NewOpenCodeBridge(OpenCodeBridgeConfig{
		ProxyBaseURL: proxy.URL,
		ProxyToken:   "tok-a",
		CellName:     "opencode-a",
		SendTurnFunc: func(ctx context.Context, text string) (OpenCodeTurnResult, error) {
			attempts1++
			mu.Lock()
			trace = append(trace, "SendTurn(attempt=1,fail)")
			mu.Unlock()
			return OpenCodeTurnResult{}, fmt.Errorf("simulated crash mid-turn")
		},
	})
	if err != nil {
		t.Fatalf("NewOpenCodeBridge #1: %v", err)
	}
	n1, err := b1.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce #1 unexpected error: %v", err)
	}
	if n1 != 0 || attempts1 != 1 {
		t.Fatalf("Attempt 1: want processed=0 attempts=1, got processed=%d attempts=%d", n1, attempts1)
	}
	mu.Lock()
	if acked["msg-crash-1"] != 0 {
		mu.Unlock()
		t.Fatalf("Attempt 1 must NOT ack msg-crash-1 when SendTurn fails; trace=%v", trace)
	}
	mu.Unlock()

	// Attempt 2: Restart a fresh OpenCodeBridge against the same inbox state.
	attempts2 := 0
	b2, err := NewOpenCodeBridge(OpenCodeBridgeConfig{
		ProxyBaseURL: proxy.URL,
		ProxyToken:   "tok-a",
		CellName:     "opencode-a",
		SendTurnFunc: func(ctx context.Context, text string) (OpenCodeTurnResult, error) {
			attempts2++
			mu.Lock()
			trace = append(trace, "SendTurn(attempt=2,ok)")
			mu.Unlock()
			if !strings.Contains(text, "msg-crash-1") || !strings.Contains(text, "please answer after crash") {
				return OpenCodeTurnResult{}, fmt.Errorf("unexpected redelivered prompt: %q", text)
			}
			return OpenCodeTurnResult{StopReason: "end_turn", Text: "answered"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewOpenCodeBridge #2: %v", err)
	}
	n2, err := b2.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce #2 unexpected error: %v", err)
	}
	if n2 != 1 || attempts2 != 1 {
		mu.Lock()
		tr := append([]string(nil), trace...)
		mu.Unlock()
		t.Fatalf("Attempt 2 (after crash restart): want redelivered processed=1 attempts=1, got processed=%d attempts=%d; trace=%v", n2, attempts2, tr)
	}
	mu.Lock()
	if acked["msg-crash-1"] != 1 {
		tr := append([]string(nil), trace...)
		mu.Unlock()
		t.Fatalf("Attempt 2 must ack msg-crash-1 exactly once; got %d, trace=%v", acked["msg-crash-1"], tr)
	}
	mu.Unlock()

	// Attempt 3: Verify it is NOT delivered a third time.
	n3, err := b2.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce #3 unexpected error: %v", err)
	}
	if n3 != 0 || attempts2 != 1 {
		t.Fatalf("Attempt 3: expected no redelivery after ack, got processed=%d attempts2=%d", n3, attempts2)
	}
	mu.Lock()
	t.Logf("trace=%v", trace)
	mu.Unlock()
}
