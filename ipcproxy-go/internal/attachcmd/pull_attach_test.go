package attachcmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestNormalizeMCPAttachHarness(t *testing.T) {
	good := []struct {
		in   string
		want string
	}{
		{"claude-desktop", cli.ClaudeDesktopHarness},
		{"chatgpt", cli.ChatGPTHarness},
		{"chatgpt-desktop", cli.ChatGPTHarness},
		{"ChatGPT", cli.ChatGPTHarness},
		{"codex", cli.CodexHarness},
		{"codex-cli", cli.CodexCLIHarness},
		{"codex-desktop", cli.CodexDesktopHarness},
		{"opencode", cli.OpenCodeHarness},
		{"open-code", cli.OpenCodeHarness},
		{"cursor", cli.CursorHarness},
		{"cursor-ide", cli.CursorHarness},
		{"grok", cli.GrokHarness},
		{"grok-cli", cli.GrokHarness},
		{"grok-desktop", cli.GrokHarness},
		{"grok-build", cli.GrokBuildHarness},
	}
	for _, tc := range good {
		got, ok := normalizeMCPAttachHarness(tc.in)
		if !ok || got != tc.want {
			t.Errorf("normalizeMCPAttachHarness(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"", "mcp-attach", "mcp_attach", "claude-attach", "agy-attach", "unknown", "cursor\x00", "codex\u00e9"} {
		if got, ok := normalizeMCPAttachHarness(bad); ok {
			t.Errorf("normalizeMCPAttachHarness(%q) unexpectedly accepted -> %q", bad, got)
		}
	}
}

func TestCellAttachAllFivePullHarnessesExistingCell(t *testing.T) {
	cases := []struct {
		flagVal string
		want    string
	}{
		{"chatgpt", cli.ChatGPTHarness},
		{"chatgpt-desktop", cli.ChatGPTHarness},
		{"codex", cli.CodexHarness},
		{"codex-cli", cli.CodexCLIHarness},
		{"codex-desktop", cli.CodexDesktopHarness},
		{"opencode", cli.OpenCodeHarness},
		{"open-code", cli.OpenCodeHarness},
		{"cursor", cli.CursorHarness},
		{"cursor-ide", cli.CursorHarness},
		{"grok", cli.GrokHarness},
		{"grok-build", cli.GrokBuildHarness},
	}
	for _, tc := range cases {
		t.Run(tc.flagVal, func(t *testing.T) {
			f := newStartFix(t, "{}")
			t.Setenv("GITHUB_TOKEN", "ghp_secret_must_not_leak")
			seedStoredCell(t, f)

			var out, errBuf bytes.Buffer
			rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
				"--harness", tc.flagVal,
				"--as", f.cell.Name,
				"--json",
			})
			if err != nil || rc != 0 {
				t.Fatalf("Cmd --harness %s rc=%d err=%v out=%s errBuf=%s", tc.flagVal, rc, err, out.String(), errBuf.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("decode json: %v (%s)", err, out.String())
			}
			if resp["state"] != "attached" || resp["harness"] != tc.want || resp["proxy_kind"] != cli.MCPAttachHarness {
				t.Fatalf("unexpected response: %v", resp)
			}
			if _, hasCfgFlag := resp["mcp_config_installed"]; !hasCfgFlag {
				t.Fatalf("expected mcp_config_installed field in response: %v", resp)
			}
			sayRaw, _ := json.Marshal(resp["say"])
			sayStr := string(sayRaw)
			if strings.Contains(sayStr, "Antigravity") {
				t.Fatalf("pull harness %s re-attach must not mention Antigravity in say: %s", tc.flagVal, sayStr)
			}
			if !strings.Contains(sayStr, "This chat is now attached to the a4sx cell") {
				t.Fatalf("pull harness %s re-attach must emit TextChatAttachDone in say: %s", tc.flagVal, sayStr)
			}

			b := ccattach.ReadBindings(ccattach.Root())
			bind := b.Get(mcpBindingSessionID(tc.want, f.cell.InstanceID))
			if bind == nil {
				t.Fatalf("missing binding %q", mcpBindingSessionID(tc.want, f.cell.InstanceID))
			}
			if cli.GetStr(bind, "harness") != tc.want || cli.GetStr(bind, "proxy_kind") != cli.MCPAttachHarness {
				t.Fatalf("unexpected binding fields: %v", bind)
			}

			gotKind, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
			gotDisp, _ := os.ReadFile(filepath.Join(f.out, "harness_display.txt"))
			if string(gotKind) != cli.MCPAttachHarness || string(gotDisp) != tc.want {
				t.Fatalf("spawned flags: kind=%q display=%q want=(%q, %q)", gotKind, gotDisp, cli.MCPAttachHarness, tc.want)
			}
			gotEnv, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
			if strings.Contains(string(gotEnv), "GITHUB_TOKEN") {
				t.Fatalf("GITHUB_TOKEN leaked into proxy env")
			}
		})
	}
}

func TestCellAttachPullHarnessBrowserClaimAndJobParse(t *testing.T) {
	newStartFix(t, "{}")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == claimStart {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_0123456789abcdef012345","user_code":"WXYZ-1234","ttl":300}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	t.Setenv("A4SX_BASE", strings.TrimPrefix(srv.URL, "http://"))

	var spawnedStdin []byte
	oldSpawn := targetSpawnPoller
	targetSpawnPoller = func(argv []string, stdin []byte, logPath string, env []string) (int, error) {
		spawnedStdin = append([]byte(nil), stdin...)
		return os.Getpid(), nil
	}
	defer func() { targetSpawnPoller = oldSpawn }()

	var out, errBuf bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
		"--harness", "cursor",
		"--mesh", "msh_0123456789abcdef0123456789abcdef",
		"--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("Cmd rc=%d err=%v out=%s errBuf=%s", rc, err, out.String(), errBuf.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if resp["state"] != "approve_in_browser" || resp["harness"] != "cursor" || resp["proxy_kind"] != "mcp-attach" {
		t.Fatalf("unexpected pending response: %v", resp)
	}
	job, ok := parseJob(spawnedStdin)
	if !ok || job.harness != "cursor" || job.proxyKind != "mcp-attach" {
		t.Fatalf("parseJob rejected cursor poller job: ok=%v job=%+v raw=%s", ok, job, string(spawnedStdin))
	}
}
