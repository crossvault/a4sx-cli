package cdplugin

import (
	"strings"
	"testing"
)

func TestMCPToolStatusDescAndUnboundMatchesHarness(t *testing.T) {
	cases := []struct {
		harness        string
		wantDescSubstr string
		wantUnbound    string
		wantAttachFlag string
		forbidSubstr   string
	}{
		{"", "Claude Desktop", "this Claude Desktop session isn't attached", "--harness claude-desktop", ""},
		{"claude-desktop", "Claude Desktop", "this Claude Desktop session isn't attached", "--harness claude-desktop", ""},
		{"claude-code", "Claude Code", "this Claude Code session isn't attached", "--harness claude-code", "Claude Desktop"},
		{"antigravity", "Antigravity", "this Antigravity session isn't attached", "--harness antigravity", "Claude Desktop"},
		{"chatgpt", "ChatGPT", "this ChatGPT session isn't attached", "--harness chatgpt", "Claude Desktop"},
		{"codex", "Codex", "this Codex session isn't attached", "--harness codex", "Claude Desktop"},
		{"cursor", "Cursor", "this Cursor session isn't attached", "--harness cursor", "Claude Desktop"},
		{"opencode", "OpenCode", "this OpenCode session isn't attached", "--harness opencode", "Claude Desktop"},
		{"grok", "Grok", "this Grok session isn't attached", "--harness grok", "Claude Desktop"},
		{"grok-build", "Grok", "this Grok session isn't attached", "--harness grok", "Claude Desktop"},
		{"unknown-program", "Show this chat's a4sx cell", "This chat isn't attached", "", "Claude Desktop"},
	}

	for _, tc := range cases {
		name := tc.harness
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			resps := runRPC(t, MCPOpts{AttachDir: t.TempDir(), Harness: tc.harness},
				map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
				map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_status", "arguments": map[string]any{}}},
				map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "a4sx_mesh_send_message", "arguments": map[string]any{"to": "peerA", "text": "hi"}}},
			)
			if len(resps) != 3 {
				t.Fatalf("got %d responses, want 3", len(resps))
			}

			// 1. Check tools/list description for a4sx_mesh_status
			toolsRaw := resps[0]["result"].(map[string]any)["tools"].([]any)
			var desc string
			for _, raw := range toolsRaw {
				tm := raw.(map[string]any)
				if tm["name"] == "a4sx_mesh_status" {
					desc, _ = tm["description"].(string)
					break
				}
			}
			if desc == "" {
				t.Fatalf("a4sx_mesh_status tool not found in tools/list")
			}
			if !strings.Contains(desc, tc.wantDescSubstr) {
				t.Errorf("harness=%q: desc %q does not contain %q", tc.harness, desc, tc.wantDescSubstr)
			}
			if tc.forbidSubstr != "" && strings.Contains(desc, tc.forbidSubstr) {
				t.Errorf("harness=%q: desc %q must not contain %q", tc.harness, desc, tc.forbidSubstr)
			}

			// 2. Check unbound a4sx_mesh_status message
			stPayload, isErr := toolCallResult(t, resps[1])
			if isErr || stPayload["bound"] != false {
				t.Fatalf("harness=%q: status = (%v, isErr=%v), want bound=false", tc.harness, stPayload, isErr)
			}
			msg, _ := stPayload["message"].(string)
			if !strings.Contains(msg, tc.wantUnbound) {
				t.Errorf("harness=%q: unbound status message %q does not contain %q", tc.harness, msg, tc.wantUnbound)
			}
			if tc.wantAttachFlag != "" && !strings.Contains(msg, tc.wantAttachFlag) {
				t.Errorf("harness=%q: unbound status message %q does not contain %q", tc.harness, msg, tc.wantAttachFlag)
			}
			if tc.forbidSubstr != "" && strings.Contains(msg, tc.forbidSubstr) {
				t.Errorf("harness=%q: unbound status message %q must not contain %q", tc.harness, msg, tc.forbidSubstr)
			}

			// 3. Check unbound a4sx_mesh_send_message error message
			sendPayload, sendErr := toolCallResult(t, resps[2])
			if !sendErr {
				t.Fatalf("harness=%q: expected send error when unbound, got %v", tc.harness, sendPayload)
			}
			sendMsg, _ := sendPayload["message"].(string)
			if tc.forbidSubstr != "" && strings.Contains(sendMsg, tc.forbidSubstr) {
				t.Errorf("harness=%q: unbound send message %q must not contain %q", tc.harness, sendMsg, tc.forbidSubstr)
			}
		})
	}
}
