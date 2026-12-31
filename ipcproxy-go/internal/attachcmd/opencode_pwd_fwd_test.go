package attachcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func testSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestOpenCodeServerPasswordForwardedStrictlyOnlyForOpenCode(t *testing.T) {
	const (
		canaryPass = "oc-canary-pwd-9f8e7d6c5b4a3210-secret"
		canaryUser = "oc-canary-user-123456"
	)
	clearProxyEnvVariants(t)
	t.Setenv("OPENCODE_SERVER_PASSWORD", canaryPass)
	t.Setenv("OPENCODE_SERVER_USERNAME", canaryUser)
	t.Setenv("ANTHROPIC_API_KEY", "canary-anthropic")
	t.Setenv("OPENAI_API_KEY", "canary-openai")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "canary-csrf")
	t.Setenv(cli.EnvUITokenHandle, "999")
	t.Setenv(cli.EnvUITokenFD, "9")

	// 1. Direct env helper checks across all harnesses.
	cases := []struct {
		name     string
		kind     string
		disp     string
		wantPass bool
		wantUser bool
	}{
		{"opencode_receives_both", cli.MCPAttachHarness, cli.OpenCodeHarness, true, true},
		{"grok_blocked", cli.MCPAttachHarness, cli.GrokHarness, false, true},
		{"grok_build_blocked", cli.MCPAttachHarness, cli.GrokBuildHarness, false, true},
		{"codex_blocked", cli.MCPAttachHarness, cli.CodexHarness, false, true},
		{"codex_cli_blocked", cli.MCPAttachHarness, cli.CodexCLIHarness, false, true},
		{"codex_desktop_blocked", cli.MCPAttachHarness, cli.CodexDesktopHarness, false, true},
		{"claude_desktop_blocked", cli.MCPAttachHarness, cli.ClaudeDesktopHarness, false, true},
		{"chatgpt_blocked", cli.MCPAttachHarness, cli.ChatGPTHarness, false, true},
		{"cursor_blocked", cli.MCPAttachHarness, cli.CursorHarness, false, true},
		{"unknown_display_blocked", cli.MCPAttachHarness, "unknown-harness", false, true},
		{"empty_display_blocked", cli.MCPAttachHarness, "", false, true},
		{"claude_attach_blocked", cli.CellAttachHarness, "", false, true},
		{"agy_attach_blocked", cli.AgyAttachHarness, "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := proxyEnvForHarnessDisplay(tc.kind, tc.disp, nil)
			var gotPass, gotUser string
			for _, kv := range env {
				k, v, _ := strings.Cut(kv, "=")
				switch strings.ToUpper(k) {
				case "OPENCODE_SERVER_PASSWORD":
					gotPass = v
				case "OPENCODE_SERVER_USERNAME":
					gotUser = v
				case "ANTHROPIC_API_KEY", "OPENAI_API_KEY":
					t.Errorf("%s leaked into env for %s/%s", k, tc.kind, tc.disp)
				case "ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN":
					if tc.kind != cli.AgyAttachHarness {
						t.Errorf("%s leaked into env for %s/%s", k, tc.kind, tc.disp)
					}
				case cli.EnvUITokenHandle, cli.EnvUITokenFD, cli.EnvUITokenLegacy:
					t.Errorf("UI token env %s leaked into env for %s/%s", k, tc.kind, tc.disp)
				}
			}
			if tc.wantPass && gotPass != canaryPass {
				t.Fatalf("expected OPENCODE_SERVER_PASSWORD=%q for %s/%s, got %q", canaryPass, tc.kind, tc.disp, gotPass)
			}
			if !tc.wantPass && gotPass != "" {
				t.Fatalf("SECURITY VIOLATION: OPENCODE_SERVER_PASSWORD leaked for %s/%s", tc.kind, tc.disp)
			}
			if tc.wantUser && gotUser != canaryUser {
				t.Fatalf("expected OPENCODE_SERVER_USERNAME=%q, got %q", canaryUser, gotUser)
			}
		})
	}

	// 2. Deduplication + no synthetic username when unset.
	t.Run("dedup_and_no_synthetic_username", func(t *testing.T) {
		override := []string{
			"PATH=/usr/bin",
			"opencode_server_password=old-pass",
			"OPENCODE_SERVER_PASSWORD=" + canaryPass,
		}
		env := proxyEnvForHarnessDisplay(cli.MCPAttachHarness, cli.OpenCodeHarness, override)
		passCount := 0
		userCount := 0
		gotPass := ""
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			if strings.EqualFold(k, "OPENCODE_SERVER_PASSWORD") {
				passCount++
				gotPass = v
			}
			if strings.EqualFold(k, "OPENCODE_SERVER_USERNAME") {
				userCount++
			}
		}
		if passCount != 1 || gotPass != canaryPass {
			t.Fatalf("expected exactly 1 OPENCODE_SERVER_PASSWORD=%q, got count=%d val=%q", canaryPass, passCount, gotPass)
		}
		if userCount != 0 {
			t.Fatalf("must not synthesize OPENCODE_SERVER_USERNAME when unset, got count=%d", userCount)
		}
	})

	// 3. Real proxy spawn checks via fakeProxy (opencode gets canary; grok/codex do not; zero leak in logs/errors/argv).
	for _, tc := range []struct {
		disp     string
		wantPass bool
	}{
		{cli.OpenCodeHarness, true},
		{cli.GrokHarness, false},
		{cli.CodexHarness, false},
	} {
		t.Run("spawn_"+tc.disp, func(t *testing.T) {
			f := newStartFix(t, "{}")
			spawnUITok := cli.NewUIToken()
			tf, tfErr := cli.MakeUITokenPipe(spawnUITok)
			if tfErr != nil {
				t.Fatal(tfErr)
			}
			defer tf.Close()
			t.Setenv(cli.UITokenEnvName(), itoa(int(tf.Fd())))
			var outBuf, errBuf bytes.Buffer
			pid, ok, busy := startProxyHarnessInDirWithOpts(cli.Streams{Out: &outBuf, Err: &errBuf}, f.cell, cli.MCPAttachHarness, tc.disp, "", nil)
			if !ok || busy || pid == 0 {
				t.Fatalf("startProxyHarnessInDirWithOpts(%s) failed: pid=%d ok=%v busy=%v why=%q err=%s", tc.disp, pid, ok, busy, last.Why, errBuf.String())
			}
			if !last.UITokenApplied {
				t.Fatalf("expected last.UITokenApplied=true for %s", tc.disp)
			}
			if uiSHA, uerr := os.ReadFile(filepath.Join(f.out, "ui_tok_sha256.txt")); uerr != nil || string(uiSHA) != testSHA256(spawnUITok) {
				t.Fatalf("%s child did not receive exact UI token over real OS pipe: err=%v match=%v", tc.disp, uerr, string(uiSHA) == testSHA256(spawnUITok))
			}
			passSHA, passErr := os.ReadFile(filepath.Join(f.out, "oc_pass_sha256.txt"))
			if tc.wantPass {
				if passErr != nil || string(passSHA) != testSHA256(canaryPass) {
					t.Fatalf("opencode child did not receive OPENCODE_SERVER_PASSWORD: err=%v sha=%q", passErr, string(passSHA))
				}
				userSHA, userErr := os.ReadFile(filepath.Join(f.out, "oc_user_sha256.txt"))
				if userErr != nil || string(userSHA) != testSHA256(canaryUser) {
					t.Fatalf("opencode child did not receive OPENCODE_SERVER_USERNAME: err=%v sha=%q", userErr, string(userSHA))
				}
			} else if passErr == nil {
				t.Fatalf("SECURITY VIOLATION: %s child received OPENCODE_SERVER_PASSWORD (sha=%s)", tc.disp, string(passSHA))
			}

			// Zero canary leak in argv, logs, CLI output, or last.Why.
			if argvRaw, err := os.ReadFile(filepath.Join(f.out, "argv.txt")); err == nil && strings.Contains(string(argvRaw), canaryPass) {
				t.Fatalf("SECURITY VIOLATION: canary leaked into argv")
			}
			if last.Log != "" {
				if logRaw, err := os.ReadFile(last.Log); err == nil && strings.Contains(string(logRaw), canaryPass) {
					t.Fatalf("SECURITY VIOLATION: canary leaked into proxy.log")
				}
			}
			if strings.Contains(outBuf.String()+errBuf.String()+last.Why, canaryPass) {
				t.Fatalf("SECURITY VIOLATION: canary leaked into output/error")
			}
		})
	}
}

func TestOpenCodeFirstAttachPollerEnvAndUITokenForwarding(t *testing.T) {
	const (
		canaryPass = "oc-canary-poller-pwd-0123456789"
		canaryUser = "oc-canary-poller-user"
	)
	uiTok := cli.NewUIToken()

	// Set up isolated claim server returning approve_in_browser.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/meshes/cells/claim" {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"claim_id":    "clm_0123456789abcdef0123456789abcdef",
				"user_code":   "ABCD-EFGH",
				"poll_secret": "a4sx_mcl_0123456789abcdefghijkl",
				"expires_in":  600,
			})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/.well-known/a4sx.json" {
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": map[string]any{"version": "0.12.28"}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	base := strings.TrimPrefix(srv.URL, "http://")
	for _, tc := range []struct {
		name     string
		harness  string
		wantPass bool
	}{
		{"opencode_forwards_pwd_and_uitoken", cli.OpenCodeHarness, true},
		{"grok_blocks_pwd_forwards_uitoken", cli.GrokHarness, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
				t.Setenv(k, tmp)
			}
			clearProxyEnvVariants(t)
			t.Setenv("OPENCODE_SERVER_PASSWORD", canaryPass)
			t.Setenv("OPENCODE_SERVER_USERNAME", canaryUser)
			t.Setenv("A4SX_BASE", base)
			t.Setenv("A4SX_INSECURE_HTTP", "1")
			cfgPath := filepath.Join(tmp, "config.json")
			_ = os.WriteFile(cfgPath, []byte(`{"base":"`+base+`"}`), 0o600)
			t.Setenv("A4SX_CONFIG", cfgPath)

			var gotEnv []string
			var gotFiles int
			var gotChildTok string
			oldSpawnFiles := targetSpawnPollerWithFiles
			targetSpawnPollerWithFiles = func(argv []string, stdin []byte, logPath string, env []string, files []*os.File) (int, error) {
				gotEnv = append([]string(nil), env...)
				gotFiles = len(files)
				var val string
				for _, kv := range env {
					if strings.HasPrefix(kv, cli.UITokenEnvName()+"=") {
						_, val, _ = strings.Cut(kv, "=")
					}
				}
				if val != "" && len(files) == 1 {
					buf := make([]byte, 256)
					n, _ := files[0].Read(buf)
					gotChildTok = string(buf[:n])
				}
				return os.Getpid(), nil
			}
			defer func() { targetSpawnPollerWithFiles = oldSpawnFiles }()

			// Attach real UI token pipe into current process env for claimMCP to consume.
			tf, err := cli.MakeUITokenPipe(uiTok)
			if err != nil {
				t.Fatal(err)
			}
			defer tf.Close()
			t.Setenv(cli.UITokenEnvName(), itoa(int(tf.Fd())))

			var outBuf, errBuf bytes.Buffer
			c := &ctx{s: cli.Streams{Out: &outBuf, Err: &errBuf}, json: true}
			mesh := "msh_TestFirstAttach01"
			sid := mcpClaimSessionID(tc.harness, &mesh, nil, nil)
			rc, err := c.claimMCP(tc.harness, sid, tmp, nil, &mesh, nil, nil)
			if err != nil || rc != 0 {
				t.Fatalf("claimMCP(%s) rc=%d err=%v out=%s err=%s", tc.harness, rc, err, outBuf.String(), errBuf.String())
			}
			if gotFiles != 1 || gotChildTok != uiTok {
				t.Fatalf("expected poller to receive exact uiTok via 1 inherited pipe file: files=%d match=%v", gotFiles, gotChildTok == uiTok)
			}
			var gotPass string
			for _, kv := range gotEnv {
				k, v, _ := strings.Cut(kv, "=")
				if strings.EqualFold(k, "OPENCODE_SERVER_PASSWORD") {
					gotPass = v
				}
			}
			if tc.wantPass && gotPass != canaryPass {
				t.Fatalf("expected opencode poller env to carry OPENCODE_SERVER_PASSWORD")
			}
			if !tc.wantPass && gotPass != "" {
				t.Fatalf("SECURITY VIOLATION: %s poller env leaked OPENCODE_SERVER_PASSWORD", tc.harness)
			}
			var resp map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(outBuf.Bytes()), &resp); err != nil {
				t.Fatalf("decode claimMCP JSON: %v (%s)", err, outBuf.String())
			}
			if resp["state"] != "approve_in_browser" || resp["ui_approval_pending"] != true {
				t.Fatalf("expected approve_in_browser + ui_approval_pending=true, got %+v", resp)
			}
			// Zero secret leaks in JSON output or claim status file.
			rawOut := outBuf.String() + errBuf.String()
			if strings.Contains(rawOut, uiTok) || strings.Contains(rawOut, canaryPass) {
				t.Fatalf("SECURITY VIOLATION: secret leaked into claimMCP output")
			}
			if cs := ccattach.ReadClaimStatus(sid); cs != nil {
				csRaw := pyjson.Dumps(cs)
				if strings.Contains(csRaw, uiTok) || strings.Contains(csRaw, canaryPass) {
					t.Fatalf("SECURITY VIOLATION: secret leaked into claim status file")
				}
			}
		})
	}
}
