package cdplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshmcp"
)

func setupRoutingFuzzFixture(tb testing.TB) (attachDir string, cellAHits *atomic.Int64, cleanup func()) {
	tb.Helper()
	dir := tb.TempDir()

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"cell":"cellA","peers":[]}`))
	}))

	u, err := url.Parse(srv.URL)
	if err != nil {
		srv.Close()
		tb.Fatalf("parse httptest url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		srv.Close()
		tb.Fatalf("parse httptest port: %v", err)
	}

	const (
		iidA         = "ins_1111111111111111"
		iidForgotten = "ins_2222222222222222"
	)

	cellsDir := filepath.Join(dir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		srv.Close()
		tb.Fatalf("mkdir cells: %v", err)
	}
	cellDoc := map[string]any{
		"v":           1,
		"pid":         os.Getpid(),
		"proc_start":  "fuzz-start",
		"port":        port,
		"token":       testToken,
		"cell":        "cellA",
		"mesh_id":     "msh_0123456789abcdef0123456789abcdef",
		"instance_id": iidA,
		"mcp_attach":  true,
		"harness":     "chatgpt",
	}
	rawCell, _ := json.Marshal(cellDoc)
	if err := os.WriteFile(filepath.Join(cellsDir, iidA+".json"), rawCell, 0o600); err != nil {
		srv.Close()
		tb.Fatalf("write cell state: %v", err)
	}

	// Bind chat-bound-a -> cellA, and chat-forgotten-f -> iidForgotten (then forget iidForgotten).
	bindingsDoc := map[string]any{
		"v":   1,
		"seq": 2,
		"sessions": map[string]any{
			"chat-bound-a": map[string]any{
				"seq":         1,
				"instance_id": iidA,
				"cell":        "cellA",
				"mesh_id":     "msh_0123456789abcdef0123456789abcdef",
				"harness":     "chatgpt",
				"proxy_kind":  "mcp-attach",
			},
			"chat-forgotten-f": map[string]any{
				"seq":         2,
				"instance_id": iidForgotten,
				"cell":        "cellF",
				"mesh_id":     "msh_0123456789abcdef0123456789abcdef",
				"harness":     "chatgpt",
				"proxy_kind":  "mcp-attach",
			},
		},
	}
	rawBindings, _ := json.Marshal(bindingsDoc)
	if err := os.WriteFile(filepath.Join(dir, "bindings.json"), rawBindings, 0o600); err != nil {
		srv.Close()
		tb.Fatalf("write bindings.json: %v", err)
	}
	if _, err := ccattach.UnbindForgottenCellInDir(dir, iidForgotten, "cellF"); err != nil {
		srv.Close()
		tb.Fatalf("UnbindForgottenCellInDir: %v", err)
	}

	origProcLive := mcpProcLive
	mcpProcLive = func(int, string) bool { return true }
	return dir, &hits, func() {
		mcpProcLive = origProcLive
		srv.Close()
	}
}

func FuzzExtractMetaChatIDAndRouting(f *testing.F) {
	attachDir, cellAHits, cleanup := setupRoutingFuzzFixture(f)
	defer cleanup()

	f.Add([]byte(`{"threadId":"chat-bound-a"}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"threadId":"chat-forgotten-f"}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"threadId":"chat-unbound-other"}`), "", "a4sx_mesh_list_peers")
	f.Add([]byte(`{"sessionId":"chat-unbound-other"}`), "cellA", "a4sx_mesh_read_inbox")
	f.Add([]byte(`{"thread_id":"../etc/passwd"}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"session_id":"a..b"}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"threadId":12345}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"threadId":""}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"threadId":"   "}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{"threadId":"chatgpt-ins_1111111111111111"}`), "", "a4sx_mesh_status")
	f.Add([]byte(`{}`), "", "a4sx_mesh_status")
	f.Add([]byte(`not-json`), "", "a4sx_mesh_send_message")

	opts := MCPOpts{
		AttachDir: attachDir,
		Harness:   "chatgpt",
	}
	cli := &meshmcp.AttachClient{HTTPClient: &http.Client{Timeout: 2 * time.Second}}
	starter := newProxyStarterWithRevive(time.Hour, func(context.Context, string) error {
		return errors.New("fuzz_no_spawn")
	})

	knownTools := map[string]bool{
		"a4sx_mesh_status":       true,
		"a4sx_mesh_list_peers":   true,
		"a4sx_mesh_send_message": true,
		"a4sx_mesh_read_inbox":   true,
		"a4sx_mesh_read_message": true,
	}

	f.Fuzz(func(t *testing.T, rawMeta []byte, wantCell, toolName string) {
		var meta map[string]any
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			// Also exercise arbitrary fuzzed strings directly in threadId/sessionId.
			meta = map[string]any{"threadId": string(rawMeta)}
		}

		chatID, badChatID := extractMetaChatID(meta)
		if chatID != "" {
			if badChatID {
				t.Fatalf("extractMetaChatID returned non-empty chatID %q with bad=true", chatID)
			}
			if !mcpChatIDRe.MatchString(chatID) || strings.Contains(chatID, "..") {
				t.Fatalf("extractMetaChatID accepted invalid chatID %q", chatID)
			}
		}

		args := map[string]any{}
		if wantCell != "" {
			args["cell"] = wantCell
		}
		if toolName == "a4sx_mesh_send_message" {
			args["to"] = "peer1"
			args["text"] = "hello"
		}
		if toolName == "a4sx_mesh_read_message" {
			args["message_id"] = "msg_1"
		}

		hitsBefore := cellAHits.Load()
		text, isErr := dispatchMCPTool(toolName, args, meta, opts, cli, starter)
		hitsAfter := cellAHits.Load()

		// CRITICAL INVARIANT: Any chat other than "chat-bound-a" (including unbound,
		// forgotten, missing, or malformed _meta) MUST NEVER route to cellA.
		if chatID != "chat-bound-a" && hitsAfter != hitsBefore {
			t.Fatalf("ISOLATION VIOLATION: chatID=%q (bad=%v, wantCell=%q, tool=%q) routed to cellA!", chatID, badChatID, wantCell, toolName)
		}

		if knownTools[toolName] {
			if badChatID {
				if !isErr || !strings.Contains(text, "bad_chat_id") {
					t.Fatalf("malformed _meta did not fail closed with bad_chat_id: isErr=%v text=%q", isErr, text)
				}
			} else if chatID == "chat-forgotten-f" {
				if !isErr || !strings.Contains(text, "cell_forgotten") {
					t.Fatalf("forgotten chat did not fail closed with cell_forgotten: isErr=%v text=%q", isErr, text)
				}
			}
		}
	})
}

func canonicalJSON(raw json.RawMessage) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func FuzzParseAndMergeConfigJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"theme":"dark","mcpServers":{"foreign":{"command":"/usr/bin/other","args":["--flag"],"env":{"FOO":"bar"}}}}`),
		[]byte("\xef\xbb\xbf" + `{"globalShortcut":"Ctrl+Space","mcpServers":{"a4sx-mesh":{"command":"/old/a4sx","args":["cd-plugin","mcp"],"env":{"CUSTOM":"1"}},"keep":{"url":"https://example.com"}}}`),
		[]byte(`{"mcpServers":null,"nested":{"a":[1,2,3],"big":9007199254740993}}`),
		[]byte(`{"mcpServers":[]}`),
		[]byte(`{"mcpServers":"bad"}`),
		[]byte(`{"mcpServers":{}} trailing`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`{bad json`),
	}
	for _, s := range seeds {
		f.Add(s, "/usr/local/bin/a4sx")
	}

	f.Fuzz(func(t *testing.T, raw []byte, exe string) {
		// 1. Fuzz sanitizeUntrustedString: never panics, never leaks forbidden runes.
		san := sanitizeUntrustedString(string(raw))
		for _, r := range san {
			if isForbiddenUntrustedRune(r) {
				t.Fatalf("sanitizeUntrustedString leaked forbidden rune U+%04X", r)
			}
		}

		// 2. Fuzz parseConfigJSON.
		pc, err := parseConfigJSON(raw, "/tmp/claude_desktop_config.json")
		if err != nil {
			return
		}

		// Snapshot all foreign top-level keys and foreign mcpServers entries.
		foreignTop := make(map[string]string)
		for k, v := range pc.rawDoc {
			if k == "mcpServers" {
				continue
			}
			if c, ok := canonicalJSON(v); ok {
				foreignTop[k] = c
			}
		}
		foreignServers := make(map[string]string)
		for k, v := range pc.rawServers {
			if k == "a4sx-mesh" {
				continue
			}
			if c, ok := canonicalJSON(v); ok {
				foreignServers[k] = c
			}
		}

		// 3. Merge our server entry (preserving existing own entry if present).
		curOwn := pc.rawServers["a4sx-mesh"]
		entryBytes, _, _, err := mergePreservedOwnEntry(curOwn, exe)
		if err != nil {
			t.Fatalf("mergePreservedOwnEntry failed: %v", err)
		}
		mergedBytes, err := replaceServerInParsed(pc, "a4sx-mesh", entryBytes, true)
		if err != nil {
			t.Fatalf("replaceServerInParsed failed: %v", err)
		}
		pcAfterAdd, err := parseConfigJSON(mergedBytes, "/tmp/claude_desktop_config.json")
		if err != nil {
			t.Fatalf("re-parse after add failed: %v", err)
		}
		if _, ok := pcAfterAdd.rawServers["a4sx-mesh"]; !ok {
			t.Fatalf("a4sx-mesh missing after replaceServerInParsed")
		}
		for k, want := range foreignTop {
			gotRaw, ok := pcAfterAdd.rawDoc[k]
			if !ok {
				t.Fatalf("foreign top-level key %q dropped after add", k)
			}
			got, ok := canonicalJSON(gotRaw)
			if !ok || got != want {
				t.Fatalf("foreign top-level key %q corrupted after add: got %q want %q", k, got, want)
			}
		}
		for k, want := range foreignServers {
			gotRaw, ok := pcAfterAdd.rawServers[k]
			if !ok {
				t.Fatalf("foreign mcpServers key %q dropped after add", k)
			}
			got, ok := canonicalJSON(gotRaw)
			if !ok || got != want {
				t.Fatalf("foreign mcpServers key %q corrupted after add: got %q want %q", k, got, want)
			}
		}

		// 4. Remove our server entry and verify all foreign keys are still intact.
		removedBytes, err := removeServerFromParsed(pcAfterAdd, "a4sx-mesh")
		if err != nil {
			t.Fatalf("removeServerFromParsed failed: %v", err)
		}
		pcAfterRem, err := parseConfigJSON(removedBytes, "/tmp/claude_desktop_config.json")
		if err != nil {
			t.Fatalf("re-parse after remove failed: %v", err)
		}
		if _, exists := pcAfterRem.rawServers["a4sx-mesh"]; exists {
			t.Fatalf("a4sx-mesh still present after removeServerFromParsed")
		}
		for k, want := range foreignTop {
			gotRaw, ok := pcAfterRem.rawDoc[k]
			if !ok {
				t.Fatalf("foreign top-level key %q dropped after remove", k)
			}
			got, ok := canonicalJSON(gotRaw)
			if !ok || got != want {
				t.Fatalf("foreign top-level key %q corrupted after remove: got %q want %q", k, got, want)
			}
		}
		for k, want := range foreignServers {
			gotRaw, ok := pcAfterRem.rawServers[k]
			if !ok {
				t.Fatalf("foreign mcpServers key %q dropped after remove", k)
			}
			got, ok := canonicalJSON(gotRaw)
			if !ok || got != want {
				t.Fatalf("foreign mcpServers key %q corrupted after remove: got %q want %q", k, got, want)
			}
		}
	})
}

func TestPropertyUnboundAndForgottenNeverRouteToOtherChat(t *testing.T) {
	attachDir, cellAHits, cleanup := setupRoutingFuzzFixture(t)
	defer cleanup()

	opts := MCPOpts{AttachDir: attachDir, Harness: "chatgpt"}
	cli := &meshmcp.AttachClient{HTTPClient: &http.Client{Timeout: 2 * time.Second}}
	starter := newProxyStarterWithRevive(time.Hour, func(context.Context, string) error {
		return errors.New("no_spawn")
	})

	cases := []struct {
		name      string
		meta      map[string]any
		wantErr   bool
		wantToken string
	}{
		{"missing_meta", nil, true, "missing_chat_id"},
		{"empty_meta", map[string]any{}, true, "missing_chat_id"},
		{"unbound_chat", map[string]any{"threadId": "chat-brand-new-999"}, true, "unbound"},
		{"forgotten_chat", map[string]any{"threadId": "chat-forgotten-f"}, true, "cell_forgotten"},
		{"traversal_chat", map[string]any{"threadId": "../chat-bound-a"}, true, "bad_chat_id"},
		{"non_string_chat", map[string]any{"sessionId": 42}, true, "bad_chat_id"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := cellAHits.Load()
			text, isErr := dispatchMCPTool("a4sx_mesh_list_peers", map[string]any{}, tc.meta, opts, cli, starter)
			after := cellAHits.Load()
			if after != before {
				t.Fatalf("case %s routed to cellA!", tc.name)
			}
			if isErr != tc.wantErr {
				t.Fatalf("case %s isErr=%v want %v (text=%q)", tc.name, isErr, tc.wantErr, text)
			}
			if !strings.Contains(text, tc.wantToken) {
				t.Fatalf("case %s text=%q missing %q", tc.name, text, tc.wantToken)
			}
		})
	}

	// Positive control: the genuinely bound chat DOES route to cellA.
	before := cellAHits.Load()
	_, isErr := dispatchMCPTool("a4sx_mesh_list_peers", map[string]any{}, map[string]any{"threadId": "chat-bound-a"}, opts, cli, starter)
	if isErr || cellAHits.Load() != before+1 {
		t.Fatalf("bound chat did not route to cellA: isErr=%v hits=%d", isErr, cellAHits.Load()-before)
	}
}

func TestPropertyConfigMergeRoundTripPreservesForeignKeys(t *testing.T) {
	orig := `{
  "theme": "dark",
  "precisionNumber": 9007199254740993,
  "unicodeKey": "hello \u2603 world",
  "nested": {"arr": [true, false, null, {"deep": "val"}]},
  "mcpServers": {
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_TOKEN": "keep-me"}},
    "remote-svc": {"url": "https://mcp.example.com/sse"}
  }
}`
	pc, err := parseConfigJSON([]byte(orig), "/tmp/config.json")
	if err != nil {
		t.Fatalf("parseConfigJSON: %v", err)
	}
	entry, _, _, err := mergePreservedOwnEntry(nil, "/usr/local/bin/a4sx")
	if err != nil {
		t.Fatalf("mergePreservedOwnEntry: %v", err)
	}
	added, err := replaceServerInParsed(pc, "a4sx-mesh", entry, true)
	if err != nil {
		t.Fatalf("replaceServerInParsed: %v", err)
	}
	pc2, err := parseConfigJSON(added, "/tmp/config.json")
	if err != nil {
		t.Fatalf("re-parse after add: %v", err)
	}
	removed, err := removeServerFromParsed(pc2, "a4sx-mesh")
	if err != nil {
		t.Fatalf("removeServerFromParsed: %v", err)
	}
	pc3, err := parseConfigJSON(removed, "/tmp/config.json")
	if err != nil {
		t.Fatalf("re-parse after remove: %v", err)
	}

	for _, k := range []string{"theme", "precisionNumber", "unicodeKey", "nested"} {
		want, _ := canonicalJSON(pc.rawDoc[k])
		got, _ := canonicalJSON(pc3.rawDoc[k])
		if got != want {
			t.Fatalf("key %q changed: got %s want %s", k, got, want)
		}
	}
	for _, k := range []string{"github", "remote-svc"} {
		want, _ := canonicalJSON(pc.rawServers[k])
		got, _ := canonicalJSON(pc3.rawServers[k])
		if got != want {
			t.Fatalf("server %q changed: got %s want %s", k, got, want)
		}
	}
}
