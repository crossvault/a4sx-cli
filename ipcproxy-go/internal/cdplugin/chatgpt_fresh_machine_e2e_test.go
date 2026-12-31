package cdplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

// TestChatGPTFreshMachineFullLifecycleE2E simulates the complete K1 "ChatGPT for everybody"
// lifecycle on a fresh machine across Windows (shared CODEX_HOME/config.toml), macOS
// (~/Library/Application Support/com.openai.chat/mcp.json), and Linux ($XDG_CONFIG_HOME/chatgpt/mcp.json):
//
//  1. Fresh machine status -> EntryPresent=false
//  2. Install ChatGPT plugin -> writes config entry + preserves pre-existing user config
//  3. Attach ChatGPT chat cell -> bindings.json + running proxy
//  4. Full MCP stdio session (initialize -> notifications/initialized -> tools/list ->
//     a4sx_mesh_status -> a4sx_mesh_list_peers -> receive message -> a4sx_mesh_read_inbox ->
//     a4sx_mesh_send_message reply)
//  5. Uninstall ChatGPT plugin -> removes a4sx-mesh entry and restores user config cleanly
func TestChatGPTFreshMachineFullLifecycleE2E(t *testing.T) {
	cases := []struct {
		name            string
		goos            string
		wantSharedCodex bool
		seedExisting    func(t *testing.T, home, xdg string) (cfgPath, original string)
	}{
		{
			name:            "windows_shared_codex_toml",
			goos:            "windows",
			wantSharedCodex: true,
			seedExisting: func(t *testing.T, home, _ string) (string, string) {
				cfgPath := filepath.Join(home, ".codex", "config.toml")
				if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
					t.Fatal(err)
				}
				orig := "model = \"gpt-5\"\n"
				if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				return cfgPath, orig
			},
		},
		{
			name:            "macos_openai_chat_mcp_json",
			goos:            "darwin",
			wantSharedCodex: false,
			seedExisting: func(t *testing.T, home, _ string) (string, string) {
				cfgPath := filepath.Join(home, "Library", "Application Support", "com.openai.chat", "mcp.json")
				if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
					t.Fatal(err)
				}
				orig := "{\n  \"mcpServers\": {\n    \"other-tool\": {\n      \"command\": \"/usr/local/bin/other\"\n    }\n  }\n}\n"
				if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				return cfgPath, orig
			},
		},
		{
			name:            "linux_xdg_chatgpt_mcp_json",
			goos:            "linux",
			wantSharedCodex: false,
			seedExisting: func(t *testing.T, _, xdg string) (string, string) {
				cfgPath := filepath.Join(xdg, "chatgpt", "mcp.json")
				if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
					t.Fatal(err)
				}
				orig := "{\n  \"mcpServers\": {}\n}\n"
				if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				return cfgPath, orig
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			xdg := filepath.Join(root, "xdg")
			stateDir := filepath.Join(root, "state")
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("XDG_STATE_HOME", stateDir)
			t.Setenv("LOCALAPPDATA", stateDir)
			attachDir, err := ccattach.Dir()
			if err != nil {
				t.Fatalf("ccattach.Dir: %v", err)
			}
			for _, d := range []string{home, xdg, stateDir, attachDir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}

			exeName := "a4sx"
			if tc.goos == "windows" {
				exeName = "a4sx.exe"
			}
			exePath := filepath.Join(root, exeName)
			if err := os.WriteFile(exePath, []byte("stub"), 0o700); err != nil {
				t.Fatal(err)
			}

			cfgPath, origContent := tc.seedExisting(t, home, xdg)
			getenv := func(k string) string {
				switch k {
				case "XDG_CONFIG_HOME":
					return xdg
				case "CODEX_HOME":
					return ""
				case "APPDATA":
					return filepath.Join(root, "appdata")
				default:
					return ""
				}
			}

			// 1. Fresh machine: ChatGPT plugin not installed yet.
			stBefore, err := mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{
				Harness:  mcpplugin.HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exePath,
				GOOS:     tc.goos,
				Getenv:   getenv,
			})
			if err != nil {
				t.Fatalf("CheckHarnessStatus(before): %v", err)
			}
			if stBefore.EntryPresent {
				t.Fatalf("expected fresh machine EntryPresent=false, got %+v", stBefore)
			}
			if stBefore.ConfigPath != cfgPath {
				t.Fatalf("ConfigPath = %q, want %q", stBefore.ConfigPath, cfgPath)
			}

			// 2. Install ChatGPT plugin.
			instRes, err := mcpplugin.InstallHarness(mcpplugin.HarnessInstallOpts{
				Harness:  mcpplugin.HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exePath,
				GOOS:     tc.goos,
				Getenv:   getenv,
			})
			if err != nil {
				t.Fatalf("InstallHarness(chatgpt): %v", err)
			}
			if instRes.ConfigPath != cfgPath || instRes.BackupPath == "" {
				t.Fatalf("unexpected InstallResult: %+v", instRes)
			}
			if instRes.SharedWithCodex != tc.wantSharedCodex {
				t.Fatalf("InstallResult.SharedWithCodex = %v, want %v", instRes.SharedWithCodex, tc.wantSharedCodex)
			}
			stAfter, err := mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{
				Harness:  mcpplugin.HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exePath,
				GOOS:     tc.goos,
				Getenv:   getenv,
			})
			if err != nil || !stAfter.EntryPresent {
				t.Fatalf("CheckHarnessStatus(after install) = (%+v, %v), want EntryPresent=true", stAfter, err)
			}

			// 3. Attach a ChatGPT chat cell + start mock proxy.
			t.Setenv("A4SX_ATTACH_DIR", attachDir)
			const threadID = "0195a8f2-3c4d-7e12-89ab-cdef01234567"
			const iid = "ins_k1fresh00000001"
			const meshID = "msh_0123456789abcdef0123456789abcdef"
			origAlive := mcpProcLive
			mcpProcLive = func(pid int, start string) bool { return pid == 14101 && start == "start-k1-v1" }
			t.Cleanup(func() { mcpProcLive = origAlive })
			proxy := newE2EMockProxy(t, "fresh-chatgpt", iid, "chatgpt", 14101, "start-k1-v1")
			proxy.writeState(t, attachDir)
			if _, err := ccattach.Bind(threadID, ccattach.Entry{
				Name:       "fresh-chatgpt",
				InstanceID: iid,
				MeshID:     meshID,
				Harness:    "chatgpt",
				ProxyKind:  "mcp-attach",
			}, home, nil, nil); err != nil {
				t.Fatalf("ccattach.Bind: %v", err)
			}

			// 4. Full MCP stdio session: handshake -> tools/list -> status -> list_peers -> read_inbox -> send_message.
			proxy.enqueue(e2eInboxMsg{ID: "msg_k1_001", From: "peer-beta", Text: "hello fresh chatgpt"})
			opts := MCPOpts{AttachDir: attachDir, Harness: "chatgpt"}
			reqLines := []string{
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"ChatGPT","version":"1.2026"}}}`,
				`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
				`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
				`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a4sx_mesh_status","arguments":{},"_meta":{"threadId":"` + threadID + `"}}}`,
				`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a4sx_mesh_list_peers","arguments":{},"_meta":{"threadId":"` + threadID + `"}}}`,
				`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"a4sx_mesh_read_inbox","arguments":{},"_meta":{"threadId":"` + threadID + `"}}}`,
				`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"a4sx_mesh_send_message","arguments":{"to":"peer-beta","text":"reply from fresh chatgpt"},"_meta":{"threadId":"` + threadID + `"}}}`,
			}
			var out bytes.Buffer
			if err := ServeMCP(strings.NewReader(strings.Join(reqLines, "\n")+"\n"), &out, opts); err != nil {
				t.Fatalf("ServeMCP: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != 6 {
				t.Fatalf("expected 6 JSON-RPC responses (notification produces none), got %d:\n%s", len(lines), out.String())
			}

			// 4a. initialize
			var initResp map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
				t.Fatalf("unmarshal initialize: %v", err)
			}
			if initResp["error"] != nil {
				t.Fatalf("initialize error: %v", initResp["error"])
			}

			// 4b. tools/list contains all 4 required mesh tools
			var listResp map[string]any
			if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
				t.Fatalf("unmarshal tools/list: %v", err)
			}
			listJSON := string(lines[1])
			for _, wantTool := range []string{"a4sx_mesh_status", "a4sx_mesh_list_peers", "a4sx_mesh_read_inbox", "a4sx_mesh_send_message"} {
				if !strings.Contains(listJSON, `"`+wantTool+`"`) {
					t.Fatalf("tools/list missing %q: %s", wantTool, listJSON)
				}
			}

			// 4c. status
			var statusResp, peersResp, inboxResp, sendResp map[string]any
			_ = json.Unmarshal([]byte(lines[2]), &statusResp)
			_ = json.Unmarshal([]byte(lines[3]), &peersResp)
			_ = json.Unmarshal([]byte(lines[4]), &inboxResp)
			_ = json.Unmarshal([]byte(lines[5]), &sendResp)

			if r, isErr := toolCallResult(t, statusResp); isErr || r["cell"] != "fresh-chatgpt" {
				t.Fatalf("a4sx_mesh_status = (%v, err=%v), want cell=fresh-chatgpt", r, isErr)
			}
			if r, isErr := toolCallResult(t, peersResp); isErr || r["cell"] != "fresh-chatgpt" {
				t.Fatalf("a4sx_mesh_list_peers = (%v, err=%v), want cell=fresh-chatgpt", r, isErr)
			}
			inboxRes, isErr := toolCallResult(t, inboxResp)
			if isErr {
				t.Fatalf("a4sx_mesh_read_inbox returned error: %v", inboxRes)
			}
			inboxRaw, _ := json.Marshal(inboxRes)
			if !strings.Contains(string(inboxRaw), "hello fresh chatgpt") || !strings.Contains(string(inboxRaw), "peer-beta") {
				t.Fatalf("a4sx_mesh_read_inbox missing inbound message: %s", string(inboxRaw))
			}
			sendRes, isErr := toolCallResult(t, sendResp)
			if isErr || sendRes["sent"] != true {
				t.Fatalf("a4sx_mesh_send_message = (%v, err=%v), want sent=true", sendRes, isErr)
			}
			sent := proxy.sentCopy()
			if len(sent) != 1 || sent[0].To != "peer-beta" || sent[0].Text != "reply from fresh chatgpt" {
				t.Fatalf("proxy sent = %+v, want reply to peer-beta", sent)
			}

			// 5. Uninstall ChatGPT plugin -> removes a4sx-mesh and preserves original user config.
			uninstRes, err := mcpplugin.UninstallHarness(mcpplugin.HarnessUninstallOpts{
				Harness:  mcpplugin.HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exePath,
				GOOS:     tc.goos,
				Getenv:   getenv,
			})
			if err != nil {
				t.Fatalf("UninstallHarness(chatgpt): %v", err)
			}
			if !uninstRes.Removed {
				t.Fatalf("expected UninstallResult.Removed=true, got %+v", uninstRes)
			}
			afterBytes, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatalf("read config after uninstall: %v", err)
			}
			if strings.Contains(string(afterBytes), "a4sx-mesh") {
				t.Fatalf("config still contains a4sx-mesh after uninstall:\n%s", string(afterBytes))
			}
			if tc.goos == "windows" && !strings.Contains(string(afterBytes), `model = "gpt-5"`) {
				t.Fatalf("Windows config lost original user setting after uninstall:\n%s", string(afterBytes))
			}
			if tc.goos == "darwin" && !strings.Contains(string(afterBytes), `"other-tool"`) {
				t.Fatalf("macOS config lost other-tool after uninstall:\n%s", string(afterBytes))
			}
			_ = origContent

			stFinal, err := mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{
				Harness:  mcpplugin.HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exePath,
				GOOS:     tc.goos,
				Getenv:   getenv,
			})
			if err != nil || stFinal.EntryPresent {
				t.Fatalf("CheckHarnessStatus(after uninstall) = (%+v, %v), want EntryPresent=false", stFinal, err)
			}
		})
	}
}
