package cellcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

// TestDiagnoseAllFivePullHarnessesNeverMisclassifiesAsClaudeDesktop verifies Boundary 3:
//   - Running `a4sx cell diagnose --cell <name>` (--json and human text) for any of the 5
//     pull-only harnesses (cursor, codex, opencode, chatgpt, grok) NEVER emits `claude_desktop`
//     and NEVER advises `a4sx plugin install claude-desktop` — even when Claude Desktop has an
//     install record on the same host.
//   - `cell diagnose --json` emits `mcp_harness` with `harness`, `wake_mode: "pull_only"`,
//     and accurate `inbox_total` / `inbox_unread`.
//   - `ownHarnessName` maps all 5 pull-only harnesses cleanly.
func TestDiagnoseAllFivePullHarnessesNeverMisclassifiesAsClaudeDesktop(t *testing.T) {
	cases := []struct {
		harness  string
		wantName string
		iid      string
		cellName string
	}{
		{cli.CursorHarness, "Cursor", "ins_DiagPull01", "curdiag"},
		{cli.CodexHarness, "Codex", "ins_DiagPull02", "cdxdiag"},
		{cli.OpenCodeHarness, "OpenCode", "ins_DiagPull03", "ocdiag"},
		{cli.ChatGPTHarness, "ChatGPT", "ins_DiagPull04", "cgdiag"},
		{cli.GrokHarness, "Grok Build", "ins_DiagPull05", "grkdiag"},
	}

	for _, tc := range cases {
		t.Run(tc.harness, func(t *testing.T) {
			if got := ownHarnessName(tc.harness); got != tc.wantName {
				t.Fatalf("ownHarnessName(%q) = %q, want %q", tc.harness, got, tc.wantName)
			}

			tmp := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
				d := filepath.Join(tmp, strings.ToLower(k))
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv(k, d)
			}
			t.Setenv("A4SX_MESH_SESSION", "")

			const meshID = "msh_0123456789abcdef0123456789abcdef"
			keyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", tc.cellName, "mesh", meshID)
			if err := cli.EnsurePrivateDir(keyDir, cli.StateHome()); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(keyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+tc.iid+`","peers":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}

			// Even if a Claude Desktop install record exists on the machine, diagnosing a
			// Cursor/Codex/OpenCode/ChatGPT/Grok cell MUST NOT emit claude_desktop advice!
			if recPath, _, err := cdplugin.ResolveInstallRecordPath(cli.StateHome()); err == nil {
				if err := os.MkdirAll(filepath.Dir(recPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(recPath, []byte(`{"v":1}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			// Bind cell as <harness> / mcp-attach.
			if _, err := ccattach.Bind(tc.harness+"-"+tc.iid, ccattach.Entry{
				Name:       tc.cellName,
				InstanceID: tc.iid,
				MeshID:     meshID,
				Harness:    tc.harness,
				ProxyKind:  cli.MCPAttachHarness,
			}, tmp, nil, nil); err != nil {
				t.Fatalf("Bind: %v", err)
			}

			// Seed 2 messages (1 read, 1 unread) in the durable MCP inbox.
			box, err := proxy.NewMCPInbox(proxy.MCPInboxDir(cli.StateHome()), tc.iid)
			if err != nil {
				t.Fatal(err)
			}
			if err := box.Append(proxy.MCPInboxMessage{MsgID: "m1", From: "peer1", Body: "one"}); err != nil {
				t.Fatal(err)
			}
			if err := box.Append(proxy.MCPInboxMessage{MsgID: "m2", From: "peer2", Body: "two"}); err != nil {
				t.Fatal(err)
			}
			if _, err := box.Read("m1"); err != nil {
				t.Fatal(err)
			}

			oldCD := cdCheckStatusFunc
			cdCalled := false
			cdCheckStatusFunc = func(cdplugin.StatusOpts) (cdplugin.Status, error) {
				cdCalled = true
				return cdplugin.Status{Issues: []string{"config_missing"}}, nil
			}
			defer func() { cdCheckStatusFunc = oldCD }()

			oldPull := pullMCPCheckStatusFunc
			var gotHarness string
			pullMCPCheckStatusFunc = func(h, _, _ string) (mcpplugin.Status, error) {
				gotHarness = h
				return mcpplugin.Status{
					Harness:         h,
					ConfigPath:      filepath.Join(tmp, h+".json"),
					ConfigExists:    true,
					ConfigValidJSON: true,
					EntryPresent:    true,
					ArgsValid:       true,
					ZeroSecretsOK:   true,
				}, nil
			}
			defer func() { pullMCPCheckStatusFunc = oldPull }()

			// 1. JSON output: mcp_harness present with harness + pull_only + inbox depth; claude_desktop absent.
			var jOut, jErr bytes.Buffer
			rc, err := Diagnose(cli.Streams{Out: &jOut, Err: &jErr}, []string{"--cell", tc.cellName, "--json"})
			if err != nil || rc != 0 {
				t.Fatalf("Diagnose --json rc=%d err=%v stderr=%s", rc, err, jErr.String())
			}
			if cdCalled {
				t.Fatalf("cdCheckStatusFunc was called for %s cell", tc.harness)
			}
			if gotHarness != tc.harness {
				t.Fatalf("pullMCPCheckStatusFunc called with %q, want %q", gotHarness, tc.harness)
			}
			var doc map[string]any
			if err := json.Unmarshal(jOut.Bytes(), &doc); err != nil {
				t.Fatalf("unmarshal diagnose json: %v (%s)", err, jOut.String())
			}
			diag := doc["diagnosis"].(map[string]any)
			if _, hasCD := diag["claude_desktop"]; hasCD {
				t.Fatalf("%s diagnosis must NOT include claude_desktop: %v", tc.harness, diag["claude_desktop"])
			}
			mh, ok := diag["mcp_harness"].(map[string]any)
			if !ok {
				t.Fatalf("%s diagnosis missing mcp_harness: %v", tc.harness, diag)
			}
			if mh["harness"] != tc.harness || mh["wake_mode"] != "pull_only" {
				t.Fatalf("unexpected mcp_harness header for %s: %v", tc.harness, mh)
			}
			if mh["inbox_total"].(float64) != 2 || mh["inbox_unread"].(float64) != 1 {
				t.Fatalf("unexpected mcp_harness inbox stats for %s: total=%v unread=%v", tc.harness, mh["inbox_total"], mh["inbox_unread"])
			}

			// 2. Human text report: never recommends `a4sx plugin install claude-desktop`.
			var hOut, hErr bytes.Buffer
			rc, err = Diagnose(cli.Streams{Out: &hOut, Err: &hErr}, []string{"--cell", tc.cellName})
			if err != nil || rc != 0 {
				t.Fatalf("Diagnose text rc=%d err=%v stderr=%s", rc, err, hErr.String())
			}
			if strings.Contains(hOut.String(), "claude-desktop") || strings.Contains(hOut.String(), "Claude Desktop") {
				t.Fatalf("human diagnose output for %s leaked Claude Desktop advice:\n%s", tc.harness, hOut.String())
			}
		})
	}
}

func TestDiagnoseReportsCodexAndGrokTOMLSecretSubTablesWithoutValues(t *testing.T) {
	const (
		secretAPI  = "DIAG_SECRET_API_KEY_5544"
		secretAuth = "Bearer DIAG_SECRET_AUTH_3322"
	)
	for _, tc := range []struct {
		harness  string
		iid      string
		cellName string
	}{
		{mcpplugin.HarnessCodex, "ins_DiagSec01", "cdxsec"},
		{mcpplugin.HarnessGrok, "ins_DiagSec02", "grksec"},
	} {
		harness := tc.harness
		t.Run(harness, func(t *testing.T) {
			tmp := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
				d := filepath.Join(tmp, strings.ToLower(k))
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv(k, d)
			}
			t.Setenv("A4SX_MESH_SESSION", "")

			const meshID = "msh_0123456789abcdef0123456789abcdef"
			iid := tc.iid
			cellName := tc.cellName

			keyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", cellName, "mesh", meshID)
			if err := cli.EnsurePrivateDir(keyDir, cli.StateHome()); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(keyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+iid+`","peers":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ccattach.Bind(harness+"-"+iid, ccattach.Entry{
				Name:       cellName,
				InstanceID: iid,
				MeshID:     meshID,
				Harness:    harness,
				ProxyKind:  cli.MCPAttachHarness,
			}, tmp, nil, nil); err != nil {
				t.Fatalf("Bind: %v", err)
			}

			exe := filepath.Join(tmp, "a4sx")
			if err := os.WriteFile(exe, []byte("#!/bin/sh\necho a4sx\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(tmp, harness+"-config.toml")
			raw := "[mcp_servers.a4sx-mesh]\n" +
				"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
				`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
				"[mcp_servers.a4sx-mesh.env]\n" +
				`API_KEY = "` + secretAPI + `"` + "\n\n" +
				"[mcp_servers.a4sx-mesh.http_headers]\n" +
				`Authorization = "` + secretAuth + `"` + "\n"
			if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}

			oldPull := pullMCPCheckStatusFunc
			pullMCPCheckStatusFunc = func(h, stateDir, homeDir string) (mcpplugin.Status, error) {
				return mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{
					Harness:    h,
					ConfigPath: cfgPath,
					StateDir:   stateDir,
					HomeDir:    homeDir,
					ExePath:    exe,
				})
			}
			defer func() { pullMCPCheckStatusFunc = oldPull }()

			// 1. JSON diagnose output
			var jOut, jErr bytes.Buffer
			rc, err := Diagnose(cli.Streams{Out: &jOut, Err: &jErr}, []string{"--cell", cellName, "--json"})
			if err != nil || rc != 0 {
				t.Fatalf("Diagnose --json rc=%d err=%v stderr=%s", rc, err, jErr.String())
			}
			if strings.Contains(jOut.String(), secretAPI) || strings.Contains(jOut.String(), secretAuth) {
				t.Fatalf("diagnose --json leaked secret value:\n%s", jOut.String())
			}
			var doc map[string]any
			if err := json.Unmarshal(jOut.Bytes(), &doc); err != nil {
				t.Fatalf("unmarshal diagnose json: %v", err)
			}
			mh := doc["diagnosis"].(map[string]any)["mcp_harness"].(map[string]any)
			if mh["zero_secrets_ok"] != false {
				t.Fatalf("expected zero_secrets_ok=false, got %v", mh["zero_secrets_ok"])
			}
			jStr := jOut.String()
			for _, want := range []string{"unexpected_secret_fields", "mcp_servers.a4sx-mesh.env.API_KEY", "mcp_servers.a4sx-mesh.http_headers.Authorization"} {
				if !strings.Contains(jStr, want) {
					t.Fatalf("diagnose --json missing %q:\n%s", want, jStr)
				}
			}

			// 2. Human diagnose output
			var hOut, hErr bytes.Buffer
			rc, err = Diagnose(cli.Streams{Out: &hOut, Err: &hErr}, []string{"--cell", cellName})
			if err != nil || rc != 0 {
				t.Fatalf("Diagnose text rc=%d err=%v stderr=%s", rc, err, hErr.String())
			}
			hStr := hOut.String()
			if strings.Contains(hStr, secretAPI) || strings.Contains(hStr, secretAuth) {
				t.Fatalf("diagnose text leaked secret value:\n%s", hStr)
			}
			for _, want := range []string{"unexpected_secret_fields", "mcp_servers.a4sx-mesh.env.API_KEY", "mcp_servers.a4sx-mesh.http_headers.Authorization"} {
				if !strings.Contains(hStr, want) {
					t.Fatalf("diagnose text missing %q:\n%s", want, hStr)
				}
			}
		})
	}
}
