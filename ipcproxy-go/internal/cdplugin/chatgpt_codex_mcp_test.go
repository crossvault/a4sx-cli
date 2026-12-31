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
	"sync/atomic"
	"testing"
)

func writeHarnessCellState(t *testing.T, attachDir, iid, cellName, harness string, port int) {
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
		"harness":     harness,
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTestBindings(t *testing.T, attachDir string, sessions map[string]any) {
	t.Helper()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"v": 1, "sessions": sessions}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func startFakeProxy(t *testing.T, cellName string, hits *atomic.Int32) (*httptest.Server, int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "bound": true, "cell": cellName, "mesh": "up"})
		case "/v1/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "cell": cellName, "peers": []string{"peer-a"}})
		case "/v1/send":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "cell": cellName, "sent": true})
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
	return srv, port
}

// Condition 2: Fail-closed cell identity for Codex/ChatGPT — NEVER fall back to latest chat.
func TestCodexMCPFailClosedWithoutChatID(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "codex-cell-1", &hits)
	writeHarnessCellState(t, attachDir, "ins_codex01", "codex-cell-1", "codex", port)
	writeTestBindings(t, attachDir, map[string]any{
		"thr_bound_01": map[string]any{
			"cell":        "codex-cell-1",
			"instance_id": "ins_codex01",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	})

	var reviveCalls atomic.Int32
	for _, h := range []string{"codex", "codex-desktop", "chatgpt"} {
		t.Run(h, func(t *testing.T) {
			hits.Store(0)
			reviveCalls.Store(0)
			opts := MCPOpts{
				AttachDir: attachDir,
				Harness:   h,
				ReviveProxy: func(context.Context, string) error {
					reviveCalls.Add(1)
					return nil
				},
			}
			resps := runRPC(t, opts,
				map[string]any{
					"jsonrpc": "2.0", "id": 1, "method": "tools/call",
					"params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}},
				},
				map[string]any{
					"jsonrpc": "2.0", "id": 2, "method": "tools/call",
					"params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "peer-a", "text": "hello"}},
				},
			)
			if len(resps) != 2 {
				t.Fatalf("got %d responses, want 2", len(resps))
			}
			if hits.Load() != 0 {
				t.Fatalf("proxy was called %d times without chat ID; must fail closed!", hits.Load())
			}
			if reviveCalls.Load() != 0 {
				t.Fatalf("proxy revive called %d times without chat ID; must fail closed!", reviveCalls.Load())
			}
			for i, resp := range resps {
				payload, isErr := toolCallResult(t, resp)
				if !isErr {
					t.Errorf("resp[%d] isError=false, want true: %v", i, payload)
				}
				if payload["error"] != "missing_chat_id" {
					t.Errorf("resp[%d] error=%v, want missing_chat_id", i, payload["error"])
				}
				if payload["message"] != MCPMissingChatIDText {
					t.Errorf("resp[%d] message=%q, want %q", i, payload["message"], MCPMissingChatIDText)
				}
			}
		})
	}
}

func TestCodexMCPFailClosedUnboundChatID(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "codex-cell-1", &hits)
	writeHarnessCellState(t, attachDir, "ins_codex01", "codex-cell-1", "codex", port)
	writeTestBindings(t, attachDir, map[string]any{
		"thr_bound_01": map[string]any{
			"cell":        "codex-cell-1",
			"instance_id": "ins_codex01",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	})

	opts := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thr_unbound_99"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-a", "text": "hello"},
				"_meta":     map[string]any{"sessionId": "thr_unbound_99"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "../evil"},
			},
		},
	)
	if hits.Load() != 0 {
		t.Fatalf("proxy was called %d times for unbound/bad chat ID; must fail closed!", hits.Load())
	}
	p0, isErr0 := toolCallResult(t, resps[0])
	if isErr0 || p0["bound"] != false || p0["message"] != MCPChatUnboundText {
		t.Errorf("unbound status = (%v, isErr=%v), want bound=false msg=%q", p0, isErr0, MCPChatUnboundText)
	}
	p1, isErr1 := toolCallResult(t, resps[1])
	if !isErr1 || p1["error"] != "unbound" || p1["message"] != MCPChatUnboundText {
		t.Errorf("unbound send = (%v, isErr=%v), want unbound msg=%q", p1, isErr1, MCPChatUnboundText)
	}
	p2, isErr2 := toolCallResult(t, resps[2])
	if !isErr2 || p2["error"] != "bad_chat_id" {
		t.Errorf("bad chat id = (%v, isErr=%v), want bad_chat_id", p2, isErr2)
	}
}

func TestCodexMCPRoutesDeterministicallyByMetaAndScopesHarness(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hitsA, hitsB, hitsCD atomic.Int32
	_, portA := startFakeProxy(t, "codex-alpha", &hitsA)
	_, portB := startFakeProxy(t, "codex-beta", &hitsB)
	_, portCD := startFakeProxy(t, "claude-desktop-cell", &hitsCD)

	writeHarnessCellState(t, attachDir, "ins_codexA", "codex-alpha", "codex", portA)
	writeHarnessCellState(t, attachDir, "ins_codexB", "codex-beta", "chatgpt", portB)
	writeHarnessCellState(t, attachDir, "ins_cd01", "claude-desktop-cell", "claude-desktop", portCD)

	writeTestBindings(t, attachDir, map[string]any{
		"thr_alpha_1": map[string]any{
			"cell":        "codex-alpha",
			"instance_id": "ins_codexA",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
		"thr_beta_2": map[string]any{
			"cell":        "codex-beta",
			"instance_id": "ins_codexB",
			"harness":     "chatgpt",
			"proxy_kind":  "mcp-attach",
		},
		"claude-desktop-ins_cd01": map[string]any{
			"cell":        "claude-desktop-cell",
			"instance_id": "ins_cd01",
			"harness":     "claude-desktop",
			"proxy_kind":  "mcp-attach",
		},
	})

	// 1. Codex MCP routes threadId -> alpha, sessionId -> beta.
	optsCodex := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, optsCodex,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thr_alpha_1"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"sessionId": "thr_beta_2"},
			},
		},
		// Attempting to reference the Claude Desktop binding via Codex MCP MUST fail closed.
		map[string]any{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "claude-desktop-ins_cd01"},
			},
		},
	)
	p0, err0 := toolCallResult(t, resps[0])
	if err0 || p0["cell"] != "codex-alpha" {
		t.Fatalf("alpha route = (%v, err=%v), want codex-alpha", p0, err0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if err1 || p1["cell"] != "codex-beta" {
		t.Fatalf("beta route = (%v, err=%v), want codex-beta", p1, err1)
	}
	p2, _ := toolCallResult(t, resps[2])
	if p2["bound"] != false {
		t.Fatalf("codex MCP resolved claude-desktop binding: %v", p2)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 1 || hitsCD.Load() != 0 {
		t.Fatalf("hits = (A:%d B:%d CD:%d), want (1,1,0)", hitsA.Load(), hitsB.Load(), hitsCD.Load())
	}

	// 2. Claude Desktop MCP (--harness claude-desktop) resolves ONLY claude-desktop-cell, never collides with Codex cells!
	optsCD := MCPOpts{AttachDir: attachDir, Harness: "claude-desktop"}
	cdResps := runRPC(t, optsCD, map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}},
	})
	pCD, errCD := toolCallResult(t, cdResps[0])
	if errCD || pCD["cell"] != "claude-desktop-cell" {
		t.Fatalf("claude-desktop route = (%v, err=%v), want claude-desktop-cell", pCD, errCD)
	}
	if hitsCD.Load() != 1 {
		t.Fatalf("hitsCD = %d, want 1", hitsCD.Load())
	}
}

// Repair test 1: Old Codex cell (codex-ins_...) without _meta can read & send.
func TestOldCodexCellWithoutMetaCanReadAndSend(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "old-codex", &hits)
	writeHarnessCellState(t, attachDir, "ins_oldcx1", "old-codex", "codex", port)
	writeTestBindings(t, attachDir, map[string]any{
		"codex-ins_oldcx1": map[string]any{
			"cell":        "old-codex",
			"instance_id": "ins_oldcx1",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	})

	opts := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "peer-a", "text": "hi"}},
		},
	)
	p0, err0 := toolCallResult(t, resps[0])
	if err0 || p0["cell"] != "old-codex" {
		t.Fatalf("status = (%v, err=%v), want cell=old-codex", p0, err0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if err1 || p1["sent"] != true {
		t.Fatalf("send = (%v, err=%v), want sent=true", p1, err1)
	}
	// 3 proxy hits: GET /v1/status (a4sx_mesh_status), GET /v1/status (codex_wake_in_flight check before send), POST /v1/send.
	if hits.Load() != 3 {
		t.Fatalf("hits = %d, want 3", hits.Load())
	}
}

// Repair test 2: Old Codex cell (codex-ins_...) with a foreign threadId in _meta can read & send.
func TestOldCodexCellWithForeignThreadIDCanReadAndSend(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "old-codex", &hits)
	writeHarnessCellState(t, attachDir, "ins_oldcx2", "old-codex", "codex", port)
	writeTestBindings(t, attachDir, map[string]any{
		"codex-ins_oldcx2": map[string]any{
			"cell":        "old-codex",
			"instance_id": "ins_oldcx2",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	})

	opts := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thr_foreign_unknown"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-a", "text": "hi"},
				"_meta":     map[string]any{"threadId": "thr_foreign_unknown"},
			},
		},
	)
	p0, err0 := toolCallResult(t, resps[0])
	if err0 || p0["cell"] != "old-codex" {
		t.Fatalf("status = (%v, err=%v), want cell=old-codex", p0, err0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if err1 || p1["sent"] != true {
		t.Fatalf("send = (%v, err=%v), want sent=true", p1, err1)
	}
}

// Repair test 3: Old Cursor cell (cursor-ins_...) with a sessionId in _meta can read & send.
func TestOldCursorCellWithSessionIDInMetaCanReadAndSend(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "old-cursor", &hits)
	writeHarnessCellState(t, attachDir, "ins_cur01", "old-cursor", "cursor", port)
	writeTestBindings(t, attachDir, map[string]any{
		"cursor-ins_cur01": map[string]any{
			"cell":        "old-cursor",
			"instance_id": "ins_cur01",
			"harness":     "cursor",
			"proxy_kind":  "mcp-attach",
		},
	})

	opts := MCPOpts{AttachDir: attachDir, Harness: "cursor"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"sessionId": "cursor-chat-99"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-a", "text": "hi from cursor"},
				"_meta":     map[string]any{"sessionId": "cursor-chat-99"},
			},
		},
	)
	p0, err0 := toolCallResult(t, resps[0])
	if err0 || p0["cell"] != "old-cursor" {
		t.Fatalf("status = (%v, err=%v), want cell=old-cursor", p0, err0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if err1 || p1["sent"] != true {
		t.Fatalf("send = (%v, err=%v), want sent=true", p1, err1)
	}
}

// Repair test 4: Old Codex cell AND chat-bound Codex cell side by side.
func TestOldCodexCellAndChatBoundCodexCellSideBySide(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hitsOld, hitsChat atomic.Int32
	_, portOld := startFakeProxy(t, "codex-old", &hitsOld)
	_, portChat := startFakeProxy(t, "codex-chat", &hitsChat)
	writeHarnessCellState(t, attachDir, "ins_old1", "codex-old", "codex", portOld)
	writeHarnessCellState(t, attachDir, "ins_chat1", "codex-chat", "codex", portChat)
	writeTestBindings(t, attachDir, map[string]any{
		"codex-ins_old1": map[string]any{
			"cell":        "codex-old",
			"instance_id": "ins_old1",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
		"thr_bound_chat": map[string]any{
			"cell":        "codex-chat",
			"instance_id": "ins_chat1",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	})

	opts := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, opts,
		// Bound threadId -> chat-bound cell.
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thr_bound_chat"},
			},
		},
		// Missing threadId -> old-kind cell (NEVER chat-bound cell).
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
			},
		},
		// Foreign threadId -> old-kind cell (NEVER chat-bound cell).
		map[string]any{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thr_some_other_chat"},
			},
		},
	)
	p0, err0 := toolCallResult(t, resps[0])
	if err0 || p0["cell"] != "codex-chat" {
		t.Fatalf("bound threadId = (%v, err=%v), want codex-chat", p0, err0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if err1 || p1["cell"] != "codex-old" {
		t.Fatalf("missing threadId = (%v, err=%v), want codex-old", p1, err1)
	}
	p2, err2 := toolCallResult(t, resps[2])
	if err2 || p2["cell"] != "codex-old" {
		t.Fatalf("foreign threadId = (%v, err=%v), want codex-old", p2, err2)
	}
	if hitsChat.Load() != 1 || hitsOld.Load() != 2 {
		t.Fatalf("hits = (chat:%d, old:%d), want (1, 2)", hitsChat.Load(), hitsOld.Load())
	}
}

// Repair test 5: Old Codex cell is revived by reviveBoundMCPProxyOnStart when the program starts.
func TestOldCodexCellRevivedOnStart(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return false }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	writeTestBindings(t, attachDir, map[string]any{
		"codex-ins_oldrev": map[string]any{
			"cell":        "old-codex-down",
			"instance_id": "ins_oldrev",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
		"thr_chat_down": map[string]any{
			"cell":        "chat-codex-down",
			"instance_id": "ins_chatdown",
			"harness":     "codex",
			"proxy_kind":  "mcp-attach",
		},
	})

	var revived []string
	opts := MCPOpts{
		AttachDir: attachDir,
		Harness:   "codex",
		ReviveProxy: func(_ context.Context, iid string) error {
			revived = append(revived, iid)
			return nil
		},
	}
	reviveBoundMCPProxyOnStart(context.Background(), opts, newProxyStarterWithRevive(proxyStartCooldown, opts.ReviveProxy))
	if len(revived) != 1 || revived[0] != "ins_oldrev" {
		t.Fatalf("revived on start = %v, want [ins_oldrev]", revived)
	}
}

// Test 1: running chat cell + unreadable bindings.json -> refused & NOT revived.
func TestCodexRule2RefusesWhenBindingsUnreadable(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "codex-chat-secret", &hits)
	writeHarnessCellState(t, attachDir, "ins_chatunr", "codex-chat-secret", "codex", port)
	// Corrupt / unreadable bindings.json (simulates mid-replace or unreadable file).
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
				"_meta":     map[string]any{"threadId": "thr_other_chat"},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-a", "text": "leak?"},
				"_meta":     map[string]any{"threadId": "thr_other_chat"},
			},
		},
	)
	if hits.Load() != 0 {
		t.Fatalf("proxy was called %d times when bindings.json unreadable; must refuse!", hits.Load())
	}
	p0, _ := toolCallResult(t, resps[0])
	if p0["bound"] != false {
		t.Fatalf("status with unreadable bindings.json = %v, want bound=false", p0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if !err1 || p1["error"] != "unbound" {
		t.Fatalf("send with unreadable bindings.json = (%v, err=%v), want unbound error", p1, err1)
	}

	// Also must NOT be revived on start when proxy is down.
	mcpProcLive = func(int, string) bool { return false }
	var revived []string
	opts.ReviveProxy = func(_ context.Context, iid string) error {
		revived = append(revived, iid)
		return nil
	}
	reviveBoundMCPProxyOnStart(context.Background(), opts, newProxyStarterWithRevive(proxyStartCooldown, opts.ReviveProxy))
	if len(revived) != 0 {
		t.Fatalf("revived %v when bindings.json unreadable; must not revive!", revived)
	}
}

// Test 2: running chat cell + binding removed from bindings.json -> refused & NOT revived.
func TestCodexRule2RefusesWhenBindingRemoved(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "codex-chat-removed", &hits)
	writeHarnessCellState(t, attachDir, "ins_chatrem", "codex-chat-removed", "codex", port)
	writeTestBindings(t, attachDir, map[string]any{}) // binding removed, cells/<id>.json still on disk

	opts := MCPOpts{AttachDir: attachDir, Harness: "codex"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_status",
				"arguments": map[string]any{},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name":      "a4sx_mesh_send_message",
				"arguments": map[string]any{"to": "peer-a", "text": "leak?"},
			},
		},
	)
	if hits.Load() != 0 {
		t.Fatalf("proxy was called %d times when binding removed; must refuse!", hits.Load())
	}
	p0, _ := toolCallResult(t, resps[0])
	if p0["bound"] != false {
		t.Fatalf("status with removed binding = %v, want bound=false", p0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if !err1 || p1["error"] != "unbound" {
		t.Fatalf("send with removed binding = (%v, err=%v), want unbound error", p1, err1)
	}

	// Also must NOT be revived on start when proxy is down.
	mcpProcLive = func(int, string) bool { return false }
	var revived []string
	opts.ReviveProxy = func(_ context.Context, iid string) error {
		revived = append(revived, iid)
		return nil
	}
	reviveBoundMCPProxyOnStart(context.Background(), opts, newProxyStarterWithRevive(proxyStartCooldown, opts.ReviveProxy))
	if len(revived) != 0 {
		t.Fatalf("revived %v when binding removed; must not revive!", revived)
	}
}

// Test 3: old ChatGPT/Codex cell with positive <program>-ins_... key works & revives.
func TestCodexRule2AllowsPositiveOldKindKey(t *testing.T) {
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	attachDir := t.TempDir()
	var hits atomic.Int32
	_, port := startFakeProxy(t, "old-chatgpt", &hits)
	writeHarnessCellState(t, attachDir, "ins_oldcg1", "old-chatgpt", "chatgpt", port)
	writeTestBindings(t, attachDir, map[string]any{
		"chatgpt-ins_oldcg1": map[string]any{
			"cell":        "old-chatgpt",
			"instance_id": "ins_oldcg1",
			"harness":     "chatgpt",
			"proxy_kind":  "mcp-attach",
		},
	})

	opts := MCPOpts{AttachDir: attachDir, Harness: "chatgpt"}
	resps := runRPC(t, opts,
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "peer-a", "text": "ok"}},
		},
	)
	p0, err0 := toolCallResult(t, resps[0])
	if err0 || p0["cell"] != "old-chatgpt" {
		t.Fatalf("status = (%v, err=%v), want old-chatgpt", p0, err0)
	}
	p1, err1 := toolCallResult(t, resps[1])
	if err1 || p1["sent"] != true {
		t.Fatalf("send = (%v, err=%v), want sent=true", p1, err1)
	}

	// Revives on start when proxy is down.
	mcpProcLive = func(int, string) bool { return false }
	var revived []string
	opts.ReviveProxy = func(_ context.Context, iid string) error {
		revived = append(revived, iid)
		return nil
	}
	reviveBoundMCPProxyOnStart(context.Background(), opts, newProxyStarterWithRevive(proxyStartCooldown, opts.ReviveProxy))
	if len(revived) != 1 || revived[0] != "ins_oldcg1" {
		t.Fatalf("revived = %v, want [ins_oldcg1]", revived)
	}
}
