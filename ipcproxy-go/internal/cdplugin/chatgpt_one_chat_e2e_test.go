package cdplugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
)

type e2eInboxMsg struct {
	ID    string `json:"id"`
	From  string `json:"from"`
	Text  string `json:"text"`
	Acked bool   `json:"acked"`
}

type e2eSentMsg struct {
	To   string `json:"to"`
	Text string `json:"text"`
}

type e2eMockProxy struct {
	mu       sync.Mutex
	cellName string
	iid      string
	harness  string
	pid      int
	start    string
	port     int
	srv      *httptest.Server
	inbox    []e2eInboxMsg
	sent     []e2eSentMsg
	hits     atomic.Int32
}

func newE2EMockProxy(t *testing.T, cellName, iid, harness string, pid int, start string) *e2eMockProxy {
	t.Helper()
	p := &e2eMockProxy{
		cellName: cellName,
		iid:      iid,
		harness:  harness,
		pid:      pid,
		start:    start,
	}
	p.startServer(t)
	return p
}

func (p *e2eMockProxy) startServer(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    true,
				"bound": true,
				"cell":  p.cellName,
				"mesh":  "up",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    true,
				"cell":  p.cellName,
				"peers": []string{"peer-alpha", "peer-beta"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/send":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			to, _ := body["to"].(string)
			text, _ := body["text"].(string)
			p.mu.Lock()
			p.sent = append(p.sent, e2eSentMsg{To: to, Text: text})
			p.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":   true,
				"cell": p.cellName,
				"sent": true,
				"to":   to,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
			unreadOnly := r.URL.Query().Get("unread") == "1"
			p.mu.Lock()
			var msgs []e2eInboxMsg
			for _, m := range p.inbox {
				if unreadOnly && m.Acked {
					continue
				}
				msgs = append(msgs, m)
			}
			p.mu.Unlock()
			if msgs == nil {
				msgs = []e2eInboxMsg{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":       true,
				"cell":     p.cellName,
				"messages": msgs,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/inbox/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
			p.mu.Lock()
			var found *e2eInboxMsg
			for i := range p.inbox {
				if p.inbox[i].ID == id {
					m := p.inbox[i]
					found = &m
					break
				}
			}
			p.mu.Unlock()
			if found == nil {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "not_found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    true,
				"cell":  p.cellName,
				"id":    found.ID,
				"from":  found.From,
				"text":  found.Text,
				"acked": found.Acked,
			})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/inbox/") && strings.HasSuffix(r.URL.Path, "/ack"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/inbox/"), "/ack")
			p.mu.Lock()
			acked := false
			for i := range p.inbox {
				if p.inbox[i].ID == id {
					p.inbox[i].Acked = true
					acked = true
					break
				}
			}
			p.mu.Unlock()
			if !acked {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "not_found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "acked": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	_, portStr, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port from %q: %v", srv.URL, err)
	}
	p.srv = srv
	p.port = port
}

func (p *e2eMockProxy) writeState(t *testing.T, attachDir string) {
	t.Helper()
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"v":           1,
		"pid":         p.pid,
		"proc_start":  p.start,
		"port":        p.port,
		"token":       testToken,
		"cell":        p.cellName,
		"mesh_id":     "msh_0123456789abcdef0123456789abcdef",
		"instance_id": p.iid,
		"mcp_attach":  true,
		"harness":     p.harness,
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(cellsDir, p.iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p *e2eMockProxy) enqueue(msg e2eInboxMsg) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inbox = append(p.inbox, msg)
}

func (p *e2eMockProxy) sentCopy() []e2eSentMsg {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]e2eSentMsg, len(p.sent))
	copy(out, p.sent)
	return out
}

func (p *e2eMockProxy) stop() {
	if p.srv != nil {
		p.srv.Close()
		p.srv = nil
	}
}

// TestChatGPTOneChatOneCellThrowawayProfileE2E proves all 6 Package A2 lifecycle operations
// end-to-end in an isolated throwaway profile (CODEX_HOME + A4SX_ATTACH_DIR + A4SX_CHATGPT_ADD_CHAT=1):
//  1. Add Chat 1 (thread-1) -> bindings.json["thread-1"]
//  2. Receive a mesh message in Chat 1 via MCP tools/call with _meta.threadId="thread-1"
//  3. Send a mesh reply from Chat 1 via MCP tools/call with _meta.threadId="thread-1"
//  4. Two chats at once (thread-1 + thread-2) + old-kind codex-ins_... (devlaptop-chatgpt): strict isolation
//  5. Back after a restart: stop/restart MCP server & proxies -> both chats recover and deliver queued messages
//  6. Remove: unbind/remove Chat 1 cleanly -> Chat 1 refused, Chat 2 & old-kind cell keep working
func TestChatGPTOneChatOneCellThrowawayProfileE2E(t *testing.T) {
	home := t.TempDir()
	codexHome := filepath.Join(home, "codex-home")
	if err := os.MkdirAll(codexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("CODEX_HOME", codexHome)
	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	t.Setenv("A4SX_ATTACH_DIR", attachDir)
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")

	// Track live proxy PIDs/starts so we can simulate real proxy stop & restart.
	var liveMu sync.Mutex
	liveProcs := map[int]string{}
	setProcLive := func(pid int, start string, alive bool) {
		liveMu.Lock()
		defer liveMu.Unlock()
		if alive {
			liveProcs[pid] = start
		} else {
			delete(liveProcs, pid)
		}
	}
	origLive := mcpProcLive
	mcpProcLive = func(pid int, start string) bool {
		liveMu.Lock()
		defer liveMu.Unlock()
		return start != "" && liveProcs[pid] == start
	}
	t.Cleanup(func() { mcpProcLive = origLive })

	// Seed throwaway CODEX_HOME/session_index.jsonl with Chat 1, Chat 2, Chat 3.
	sessionIndex := strings.Join([]string{
		`{"id":"thread-1","thread_name":"Chat One","updated_at":"2026-12-25T09:00:00Z"}`,
		`{"id":"thread-2","thread_name":"Chat Two","updated_at":"2026-12-25T09:05:00Z"}`,
		`{"id":"thread-3","thread_name":"Chat Three Unbound","updated_at":"2026-12-25T09:10:00Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(sessionIndex), 0o600); err != nil {
		t.Fatal(err)
	}

	const (
		meshID   = "msh_0123456789abcdef0123456789abcdef"
		iidChat1 = "ins_cgchat01"
		iidChat2 = "ins_cgchat02"
		iidOld   = "ins_oldcg01"
	)

	// --- Step 1: Add Chat 1 (thread-1) -> bindings.json["thread-1"] ---
	proxy1 := newE2EMockProxy(t, "cg-chat-1", iidChat1, "chatgpt", 10001, "start-c1-v1")
	setProcLive(proxy1.pid, proxy1.start, true)
	proxy1.writeState(t, attachDir)

	if _, err := ccattach.Bind("thread-1", ccattach.Entry{
		Name:       "cg-chat-1",
		InstanceID: iidChat1,
		MeshID:     meshID,
		Harness:    "chatgpt",
		ProxyKind:  "mcp-attach",
	}, home, nil, nil); err != nil {
		t.Fatalf("Step 1 bind thread-1: %v", err)
	}

	opts := MCPOpts{AttachDir: attachDir, Harness: "chatgpt"}
	resps1 := runRPC(t, opts, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "a4sx_mesh_status",
			"arguments": map[string]any{},
			"_meta":     map[string]any{"threadId": "thread-1"},
		},
	})
	st1, err1 := toolCallResult(t, resps1[0])
	if err1 || st1["cell"] != "cg-chat-1" {
		t.Fatalf("Step 1 status(thread-1) = (%v, err=%v), want cell=cg-chat-1", st1, err1)
	}

	// --- Step 2: Receive a mesh message in Chat 1 via MCP tools/call ---
	proxy1.enqueue(e2eInboxMsg{ID: "msg_c1_001", From: "peer-alpha", Text: "ping for chat 1"})
	resps2 := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 10, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true, "limit": 10},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 11, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_message",
				"arguments": map[string]any{"msg_id": "msg_c1_001", "ack": true},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
	)
	inbox1, errIn1 := toolCallResult(t, resps2[0])
	if errIn1 || inbox1["cell"] != "cg-chat-1" {
		t.Fatalf("Step 2 read_inbox(thread-1) = (%v, err=%v)", inbox1, errIn1)
	}
	msgs1, _ := inbox1["messages"].([]any)
	if len(msgs1) != 1 || msgs1[0].(map[string]any)["id"] != "msg_c1_001" {
		t.Fatalf("Step 2 inbox messages = %v, want [msg_c1_001]", msgs1)
	}
	msg1, errMsg1 := toolCallResult(t, resps2[1])
	if errMsg1 || msg1["text"] != "ping for chat 1" || msg1["acked"] != true {
		t.Fatalf("Step 2 read_message(msg_c1_001) = (%v, err=%v)", msg1, errMsg1)
	}

	// --- Step 3: Send a mesh reply from Chat 1 via MCP tools/call ---
	resps3 := runRPC(t, opts, map[string]any{
		"jsonrpc": "2.0", "id": 20, "method": "tools/call",
		"params": map[string]any{
			"name":      "a4sx_mesh_send_message",
			"arguments": map[string]any{"to": "peer-alpha", "text": "pong from chat 1"},
			"_meta":     map[string]any{"threadId": "thread-1"},
		},
	})
	send1, errSend1 := toolCallResult(t, resps3[0])
	if errSend1 || send1["sent"] != true || send1["cell"] != "cg-chat-1" {
		t.Fatalf("Step 3 send_message(thread-1) = (%v, err=%v)", send1, errSend1)
	}
	if sent := proxy1.sentCopy(); len(sent) != 1 || sent[0].To != "peer-alpha" || sent[0].Text != "pong from chat 1" {
		t.Fatalf("Step 3 proxy1 sent = %+v, want [{peer-alpha pong from chat 1}]", sent)
	}

	// --- Step 4: Two chats at once (+ old-kind codex-ins_... simulating devlaptop-chatgpt) ---
	proxy2 := newE2EMockProxy(t, "cg-chat-2", iidChat2, "chatgpt", 10002, "start-c2-v1")
	setProcLive(proxy2.pid, proxy2.start, true)
	proxy2.writeState(t, attachDir)
	if _, err := ccattach.Bind("thread-2", ccattach.Entry{
		Name:       "cg-chat-2",
		InstanceID: iidChat2,
		MeshID:     meshID,
		Harness:    "chatgpt",
		ProxyKind:  "mcp-attach",
	}, home, nil, nil); err != nil {
		t.Fatalf("Step 4 bind thread-2: %v", err)
	}

	proxy1.enqueue(e2eInboxMsg{ID: "msg_c1_002", From: "peer-alpha", Text: "only for chat 1"})
	proxy2.enqueue(e2eInboxMsg{ID: "msg_c2_001", From: "peer-beta", Text: "only for chat 2"})

	// 4a. Without old-kind cell: Chat 1 sees only Chat 1, Chat 2 sees only Chat 2, unbound Chat 3 fails closed.
	proxy1.hits.Store(0)
	proxy2.hits.Store(0)
	resps4a := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 30, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 31, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-2"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 32, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-3"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 33, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thread-3"},
			},
		},
	)
	p4c1, e4c1 := toolCallResult(t, resps4a[0])
	if e4c1 || p4c1["cell"] != "cg-chat-1" {
		t.Fatalf("Step 4a chat1 inbox = (%v, err=%v)", p4c1, e4c1)
	}
	if m := p4c1["messages"].([]any); len(m) != 1 || m[0].(map[string]any)["id"] != "msg_c1_002" {
		t.Fatalf("Step 4a chat1 messages = %v, want only msg_c1_002", m)
	}
	p4c2, e4c2 := toolCallResult(t, resps4a[1])
	if e4c2 || p4c2["cell"] != "cg-chat-2" {
		t.Fatalf("Step 4a chat2 inbox = (%v, err=%v)", p4c2, e4c2)
	}
	if m := p4c2["messages"].([]any); len(m) != 1 || m[0].(map[string]any)["id"] != "msg_c2_001" {
		t.Fatalf("Step 4a chat2 messages = %v, want only msg_c2_001", m)
	}
	p4c3In, e4c3In := toolCallResult(t, resps4a[2])
	if !e4c3In || p4c3In["error"] != "unbound" {
		t.Fatalf("Step 4a unbound thread-3 read_inbox = (%v, err=%v), want unbound error", p4c3In, e4c3In)
	}
	p4c3St, e4c3St := toolCallResult(t, resps4a[3])
	if e4c3St || p4c3St["bound"] != false {
		t.Fatalf("Step 4a unbound thread-3 status = (%v, err=%v), want bound=false", p4c3St, e4c3St)
	}
	if proxy1.hits.Load() != 1 || proxy2.hits.Load() != 1 {
		t.Fatalf("Step 4a hits = (p1:%d, p2:%d), want (1, 1) — unbound thread-3 must not hit either chat", proxy1.hits.Load(), proxy2.hits.Load())
	}

	// 4b. Add old-kind codex-ins_oldcg01 (simulating devlaptop-chatgpt) alongside thread-1 & thread-2.
	proxyOld := newE2EMockProxy(t, "devlaptop-chatgpt", iidOld, "codex", 10003, "start-old-v1")
	setProcLive(proxyOld.pid, proxyOld.start, true)
	proxyOld.writeState(t, attachDir)
	if _, err := ccattach.Bind("codex-"+iidOld, ccattach.Entry{
		Name:       "devlaptop-chatgpt",
		InstanceID: iidOld,
		MeshID:     meshID,
		Harness:    "codex",
		ProxyKind:  "mcp-attach",
	}, home, nil, nil); err != nil {
		t.Fatalf("Step 4b bind codex-ins_oldcg01: %v", err)
	}
	proxyOld.enqueue(e2eInboxMsg{ID: "msg_old_001", From: "peer-alpha", Text: "for devlaptop-chatgpt"})

	proxy1.hits.Store(0)
	proxy2.hits.Store(0)
	proxyOld.hits.Store(0)
	resps4b := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 40, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 41, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-2"},
			},
		},
		// Unbound thread-3 never gets Chat 1 or Chat 2's cell; with old-kind present it routes to old-kind.
		map[string]any{
			"jsonrpc": "2.0", "id": 42, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-3"},
			},
		},
		// Old-kind without _meta keeps working uninterrupted.
		map[string]any{
			"jsonrpc": "2.0", "id": 43, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-alpha", "text": "old-kind still alive"},
			},
		},
	)
	if r, e := toolCallResult(t, resps4b[0]); e || r["cell"] != "cg-chat-1" {
		t.Fatalf("Step 4b thread-1 = (%v, err=%v), want cg-chat-1", r, e)
	}
	if r, e := toolCallResult(t, resps4b[1]); e || r["cell"] != "cg-chat-2" {
		t.Fatalf("Step 4b thread-2 = (%v, err=%v), want cg-chat-2", r, e)
	}
	if r, e := toolCallResult(t, resps4b[2]); e || r["cell"] != "devlaptop-chatgpt" {
		t.Fatalf("Step 4b thread-3 with old-kind = (%v, err=%v), want devlaptop-chatgpt (never chat1/chat2)", r, e)
	}
	if r, e := toolCallResult(t, resps4b[3]); e || r["cell"] != "devlaptop-chatgpt" || r["sent"] != true {
		t.Fatalf("Step 4b old-kind send = (%v, err=%v), want devlaptop-chatgpt sent=true", r, e)
	}
	// proxyOld gets 3 hits: GET /v1/inbox (thread-3), GET /v1/status (codex_wake_in_flight check before send), POST /v1/send.
	if proxy1.hits.Load() != 1 || proxy2.hits.Load() != 1 || proxyOld.hits.Load() != 3 {
		t.Fatalf("Step 4b hits = (p1:%d, p2:%d, old:%d), want (1, 1, 3)", proxy1.hits.Load(), proxy2.hits.Load(), proxyOld.hits.Load())
	}

	// --- Step 5: Back after a restart (stop/restart MCP server & all proxies) ---
	proxy1.stop()
	setProcLive(proxy1.pid, proxy1.start, false)
	proxy2.stop()
	setProcLive(proxy2.pid, proxy2.start, false)
	proxyOld.stop()
	setProcLive(proxyOld.pid, proxyOld.start, false)

	// Prepare restarted proxy instances that ReviveProxy will bring up on fresh ports/PIDs.
	proxy1R := newE2EMockProxy(t, "cg-chat-1", iidChat1, "chatgpt", 20001, "start-c1-v2")
	proxy1R.enqueue(e2eInboxMsg{ID: "msg_c1_after_restart", From: "peer-alpha", Text: "queued while chat 1 restarted"})
	proxy2R := newE2EMockProxy(t, "cg-chat-2", iidChat2, "chatgpt", 20002, "start-c2-v2")
	proxy2R.enqueue(e2eInboxMsg{ID: "msg_c2_after_restart", From: "peer-beta", Text: "queued while chat 2 restarted"})
	proxyOldR := newE2EMockProxy(t, "devlaptop-chatgpt", iidOld, "codex", 20003, "start-old-v2")
	proxyOldR.enqueue(e2eInboxMsg{ID: "msg_old_after_restart", From: "peer-alpha", Text: "queued while old-kind restarted"})

	var revivedMu sync.Mutex
	var revivedOrder []string
	optsRestarted := MCPOpts{
		AttachDir: attachDir,
		Harness:   "chatgpt",
		ReviveProxy: func(_ context.Context, iid string) error {
			revivedMu.Lock()
			revivedOrder = append(revivedOrder, iid)
			revivedMu.Unlock()
			switch iid {
			case iidChat1:
				setProcLive(proxy1R.pid, proxy1R.start, true)
				proxy1R.writeState(t, attachDir)
			case iidChat2:
				setProcLive(proxy2R.pid, proxy2R.start, true)
				proxy2R.writeState(t, attachDir)
			case iidOld:
				setProcLive(proxyOldR.pid, proxyOldR.start, true)
				proxyOldR.writeState(t, attachDir)
			}
			return nil
		},
	}

	// Brand-new ServeMCP session (simulating ChatGPT restarting its MCP server).
	resps5 := runRPC(t, optsRestarted,
		map[string]any{
			"jsonrpc": "2.0", "id": 50, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 51, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
				"_meta":     map[string]any{"threadId": "thread-2"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 52, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_read_inbox",
				"arguments": map[string]any{"unread_only": true},
			},
		},
	)
	r5c1, e5c1 := toolCallResult(t, resps5[0])
	if e5c1 || r5c1["cell"] != "cg-chat-1" {
		t.Fatalf("Step 5 restart thread-1 = (%v, err=%v)", r5c1, e5c1)
	}
	if m := r5c1["messages"].([]any); len(m) != 1 || m[0].(map[string]any)["id"] != "msg_c1_after_restart" {
		t.Fatalf("Step 5 thread-1 queued msg = %v, want msg_c1_after_restart", m)
	}
	r5c2, e5c2 := toolCallResult(t, resps5[1])
	if e5c2 || r5c2["cell"] != "cg-chat-2" {
		t.Fatalf("Step 5 restart thread-2 = (%v, err=%v)", r5c2, e5c2)
	}
	if m := r5c2["messages"].([]any); len(m) != 1 || m[0].(map[string]any)["id"] != "msg_c2_after_restart" {
		t.Fatalf("Step 5 thread-2 queued msg = %v, want msg_c2_after_restart", m)
	}
	r5old, e5old := toolCallResult(t, resps5[2])
	if e5old || r5old["cell"] != "devlaptop-chatgpt" {
		t.Fatalf("Step 5 restart old-kind = (%v, err=%v)", r5old, e5old)
	}
	if m := r5old["messages"].([]any); len(m) != 1 || m[0].(map[string]any)["id"] != "msg_old_after_restart" {
		t.Fatalf("Step 5 old-kind queued msg = %v, want msg_old_after_restart", m)
	}

	// --- Step 6: Remove Chat 1 cleanly ---
	// 6a. Forget/remove Chat 1 via UnbindForgottenCellInDir while Chat 2 AND old-kind cell still exist.
	// Chat 1 MUST be refused with cell_forgotten (NEVER silently fall back to devlaptop-chatgpt!).
	unboundSIDs, err := ccattach.UnbindForgottenCellInDir(attachDir, iidChat1, "cg-chat-1")
	if err != nil || len(unboundSIDs) != 1 || unboundSIDs[0] != "thread-1" {
		t.Fatalf("Step 6a UnbindForgottenCellInDir = (%v, %v), want [thread-1]", unboundSIDs, err)
	}
	proxy1R.stop()
	setProcLive(proxy1R.pid, proxy1R.start, false)
	proxy1R.hits.Store(0)
	proxy2R.hits.Store(0)
	proxyOldR.hits.Store(0)

	resps6a := runRPC(t, optsRestarted,
		map[string]any{
			"jsonrpc": "2.0", "id": 60, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 61, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-alpha", "text": "should be refused"},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 62, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thread-2"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 63, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
			},
		},
	)
	r6aSt1, e6aSt1 := toolCallResult(t, resps6a[0])
	if !e6aSt1 || r6aSt1["error"] != "cell_forgotten" {
		t.Fatalf("Step 6a removed thread-1 status = (%v, err=%v), want error=cell_forgotten (must not fall back to old-kind!)", r6aSt1, e6aSt1)
	}
	r6aSend1, e6aSend1 := toolCallResult(t, resps6a[1])
	if !e6aSend1 || r6aSend1["error"] != "cell_forgotten" {
		t.Fatalf("Step 6a removed thread-1 send = (%v, err=%v), want error=cell_forgotten", r6aSend1, e6aSend1)
	}
	r6aSt2, e6aSt2 := toolCallResult(t, resps6a[2])
	if e6aSt2 || r6aSt2["cell"] != "cg-chat-2" {
		t.Fatalf("Step 6a thread-2 still working = (%v, err=%v), want cg-chat-2", r6aSt2, e6aSt2)
	}
	r6aOld, e6aOld := toolCallResult(t, resps6a[3])
	if e6aOld || r6aOld["cell"] != "devlaptop-chatgpt" {
		t.Fatalf("Step 6a old-kind still working = (%v, err=%v), want devlaptop-chatgpt", r6aOld, e6aOld)
	}
	if proxy1R.hits.Load() != 0 || proxy2R.hits.Load() != 1 || proxyOldR.hits.Load() != 1 {
		t.Fatalf("Step 6a hits = (p1:%d, p2:%d, old:%d), want (0, 1, 1)", proxy1R.hits.Load(), proxy2R.hits.Load(), proxyOldR.hits.Load())
	}

	// 6b. Plain unbind (UnbindCellInDir) with no old-kind cell -> unbound refused, Chat 2 keeps working.
	if err := ccattach.UnbindCellInDir(attachDir, iidOld); err != nil {
		t.Fatalf("Step 6b unbind old-kind: %v", err)
	}
	proxyOldR.stop()
	setProcLive(proxyOldR.pid, proxyOldR.start, false)

	// Re-bind thread-1 briefly then plain-unbind via UnbindCellInDir (no forgotten tombstone).
	if _, err := ccattach.Bind("thread-1", ccattach.Entry{
		Name:       "cg-chat-1",
		InstanceID: iidChat1,
		MeshID:     meshID,
		Harness:    "chatgpt",
		ProxyKind:  "mcp-attach",
	}, home, nil, nil); err != nil {
		t.Fatalf("Step 6b rebind thread-1: %v", err)
	}
	if err := ccattach.UnbindCellInDir(attachDir, iidChat1); err != nil {
		t.Fatalf("Step 6b UnbindCellInDir(iidChat1): %v", err)
	}
	resps6b := runRPC(t, optsRestarted,
		map[string]any{
			"jsonrpc": "2.0", "id": 70, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 71, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-alpha", "text": "nope"},
				"_meta":     map[string]any{"threadId": "thread-1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 72, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thread-2"},
			},
		},
	)
	r6bSt1, e6bSt1 := toolCallResult(t, resps6b[0])
	if e6bSt1 || r6bSt1["bound"] != false {
		t.Fatalf("Step 6b plain-unbound thread-1 status = (%v, err=%v), want bound=false", r6bSt1, e6bSt1)
	}
	r6bSend1, e6bSend1 := toolCallResult(t, resps6b[1])
	if !e6bSend1 || r6bSend1["error"] != "unbound" {
		t.Fatalf("Step 6b plain-unbound thread-1 send = (%v, err=%v), want error=unbound", r6bSend1, e6bSend1)
	}
	r6bSt2, e6bSt2 := toolCallResult(t, resps6b[2])
	if e6bSt2 || r6bSt2["cell"] != "cg-chat-2" {
		t.Fatalf("Step 6b thread-2 still working = (%v, err=%v), want cg-chat-2", r6bSt2, e6bSt2)
	}
}

// TestChatGPTForgottenLastChatReportsCellForgotten ensures that forgetting the LAST chat-bound
// cell (when no other thread-keyed bindings and no old-kind cell remain) still returns cell_forgotten.
func TestChatGPTForgottenLastChatReportsCellForgotten(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)
	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatalf("ccattach.Dir: %v", err)
	}
	t.Setenv("A4SX_ATTACH_DIR", attachDir)
	if _, err := ccattach.Bind("thread-only", ccattach.Entry{
		Name:       "cg-only",
		InstanceID: "ins_cgonly01",
		MeshID:     "msh_0123456789abcdef0123456789abcdef",
		Harness:    "chatgpt",
		ProxyKind:  "mcp-attach",
	}, home, nil, nil); err != nil {
		t.Fatalf("bind thread-only: %v", err)
	}
	if _, err := ccattach.UnbindForgottenCellInDir(attachDir, "ins_cgonly01", "cg-only"); err != nil {
		t.Fatalf("UnbindForgottenCellInDir: %v", err)
	}

	opts := MCPOpts{AttachDir: attachDir, Harness: "chatgpt"}
	resps := runRPC(t, opts, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "a4sx_mesh_status",
			"arguments": map[string]any{},
			"_meta":     map[string]any{"threadId": "thread-only"},
		},
	})
	body, isErr := toolCallResult(t, resps[0])
	if !isErr || body["error"] != "cell_forgotten" {
		t.Fatalf("forgotten last chat = (%v, err=%v), want error=cell_forgotten", body, isErr)
	}
}
