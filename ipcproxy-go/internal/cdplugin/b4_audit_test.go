package cdplugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestB4LookupChatIDBindingRejectsSyntheticKey(t *testing.T) {
	dir := t.TempDir()
	cellsDir := filepath.Join(dir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	t.Cleanup(func() { mcpProcLive = origLive })

	tok := strings.Repeat("a", 64)
	for _, iid := range []string{"ins_old1", "ins_old2"} {
		cellJSON := `{"instance_id":"` + iid + `","cell":"c_` + iid + `","mesh_id":"m1","port":18080,"pid":1234,"proc_start":"100","token":"` + tok + `","mcp_attach":true,"harness":"codex"}`
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), []byte(cellJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bindingsJSON := `{"v":1,"sessions":{
		"codex-ins_old1":{"instance_id":"ins_old1","cell":"c_ins_old1","harness":"codex","proxy_kind":"mcp-attach"},
		"codex-ins_old2":{"instance_id":"ins_old2","cell":"c_ins_old2","harness":"codex","proxy_kind":"mcp-attach"}
	}}`
	if err := os.WriteFile(filepath.Join(dir, "bindings.json"), []byte(bindingsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// lookupChatIDBinding must NEVER match a synthetic <program>-ins_... binding key.
	if iid, _, ok := lookupChatIDBinding(dir, "codex-ins_old1", "codex"); ok || iid != "" {
		t.Fatalf("lookupChatIDBinding matched synthetic key codex-ins_old1: ok=%v iid=%q", ok, iid)
	}

	// dispatchMCPTool with forged _meta.threadId="codex-ins_old1" must NOT bypass Rule 2's ambiguous_cell check.
	out, isErr := dispatchMCPTool("a4sx_mesh_status", map[string]any{}, map[string]any{"threadId": "codex-ins_old1"}, MCPOpts{
		AttachDir: dir,
		Harness:   "codex",
	}, nil, newProxyStarter(0))
	if !isErr || !strings.Contains(out, `"ambiguous_cell"`) {
		t.Fatalf("expected ambiguous_cell when forged synthetic threadId is sent with two old-kind cells, got isErr=%v out=%s", isErr, out)
	}
}

func TestB4ExtractMetaChatIDRejectsConflictingKeys(t *testing.T) {
	if id, bad := extractMetaChatID(map[string]any{"threadId": "chat-a", "sessionId": "chat-b"}); !bad || id != "" {
		t.Fatalf("conflicting threadId/sessionId should fail closed: got id=%q bad=%v", id, bad)
	}
	if id, bad := extractMetaChatID(map[string]any{"threadId": "chat-a", "thread_id": "chat-b"}); !bad || id != "" {
		t.Fatalf("conflicting threadId/thread_id should fail closed: got id=%q bad=%v", id, bad)
	}
	if id, bad := extractMetaChatID(map[string]any{"threadId": "chat-a", "sessionId": 12345}); !bad || id != "" {
		t.Fatalf("non-string second chat ID key should fail closed: got id=%q bad=%v", id, bad)
	}
	if id, bad := extractMetaChatID(map[string]any{"threadId": "chat-a", "thread_id": "chat-a"}); bad || id != "chat-a" {
		t.Fatalf("identical threadId/thread_id should succeed: got id=%q bad=%v", id, bad)
	}
}
