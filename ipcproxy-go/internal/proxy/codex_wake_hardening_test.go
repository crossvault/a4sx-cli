package proxy

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

func TestStartMCPAttachSnapshotsCodexHomeAndAPIKeyPreScrub(t *testing.T) {
	const canaryKey = "sk-CANARY-PROXY-SCRUB-CHECK-55555"
	dir := t.TempDir()
	codexHome := filepath.Join(dir, "codex-home")
	_ = os.MkdirAll(codexHome, 0o700)
	tokFile := filepath.Join(dir, "codex.tok")
	_ = os.WriteFile(tokFile, []byte("tok-val\n"), 0o600)

	t.Setenv(CodexAutoWakeEnv, "1")
	t.Setenv(CodexAppServerWSEnv, "ws://127.0.0.1:4500")
	t.Setenv(CodexAppServerTokenFileEnv, tokFile)
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("OPENAI_API_KEY", canaryKey)
	t.Setenv(CodexAuthModeEnv, "api_key")
	t.Setenv(CodexAPIKeyEnvVar, "OPENAI_API_KEY")

	stateDir := filepath.Join(dir, "state")
	_ = os.MkdirAll(stateDir, 0o700)
	p := &Proxy{
		Agent: "codex-scrub",
		State: stateDir,
		conf: map[string]any{
			"attach_dir":      filepath.Join(dir, "attach"),
			"attach_cell":     "ins_CxScrub01",
			"harness_display": "codex",
		},
		links:  map[string]*Link{},
		routes: map[string]*Route{},
		byName: map[string]string{},
	}
	p.StartMCPAttach()
	ep := p.mcpAttachEndpoint()
	t.Cleanup(func() { ep.stop() })

	// Both CODEX_HOME and OPENAI_API_KEY MUST be scrubbed from proxy process env.
	if os.Getenv("CODEX_HOME") != "" || os.Getenv("OPENAI_API_KEY") != "" {
		t.Fatal("expected ScrubCurrentProcessEnv to unset CODEX_HOME and OPENAI_API_KEY")
	}
	cfg := ep.getCodexWakeConfig()
	if cfg.codexHome != codexHome {
		t.Fatalf("snapshotted codexHome = %q, want %q", cfg.codexHome, codexHome)
	}

	// /v1/status exposes approved credit note and ZERO canary bytes.
	req, _ := http.NewRequest(http.MethodGet, "http://"+ep.lnAddr.String()+"/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+ep.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(strings.Builder)
	br := bufio.NewReader(resp.Body)
	_, _ = br.WriteTo(buf)
	statusJSON := buf.String()

	if !strings.Contains(statusJSON, harness.CodexAPIKeyCreditNote) {
		t.Fatalf("/v1/status missing approved API key credit note: %s", statusJSON)
	}
	if strings.Contains(statusJSON, canaryKey) {
		t.Fatalf("/v1/status leaked canary key: %s", statusJSON)
	}
	rawLog, _ := os.ReadFile(filepath.Join(stateDir, "proxy.log"))
	if strings.Contains(string(rawLog), canaryKey) {
		t.Fatalf("proxy.log leaked canary key: %s", string(rawLog))
	}
}

func TestCodexWakeProxyConfigReadBlockedKeepsUnreadAndSetsVerbatimStatus(t *testing.T) {
	f := newMCPFixture(t, "codex")
	home := t.TempDir()
	// Block a4sx_mesh_read_message in CODEX_HOME/config.toml on the active exec_resume path.
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\ndisabled_tools = [\""+harness.CodexReadToolName+"\"]\n"), 0o600)
	dir := t.TempDir()
	var bin string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-codex.cmd")
		_ = os.WriteFile(bin, []byte("@echo off\r\nif \"%1\"==\"--version\" (echo codex-cli 0.180.0 & exit /b 0)\r\necho should-not-run 1>&2\r\nexit /b 1\r\n"), 0o700)
	} else {
		bin = filepath.Join(dir, "fake-codex")
		_ = os.WriteFile(bin, []byte("#!/usr/bin/env sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 0.180.0'; exit 0; fi\necho should-not-run >&2\nexit 1\n"), 0o700)
	}
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_block_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:   true,
		execBin:   bin,
		codexHome: home,
		timeout:   5 * time.Second,
	})

	relayMsg := harness.RelayFirst + "\nhello\n" + harness.RelayLast
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-blk-1", deliverOpts{}) {
		t.Fatal("Deliver returned false")
	}
	deadline := time.Now().Add(5 * time.Second)
	var code int
	var st map[string]any
	for time.Now().Before(deadline) {
		code, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if code == 200 && st["codex_read_blocked"] == true {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	f.ep.codexWakeCtrl.stop()
	if code != 200 || st["codex_read_blocked"] != true || st["codex_read_status"] != harness.CodexReadBlockedText {
		t.Fatalf("status = (%d, %v), want codex_read_blocked=true and verbatim %q", code, st, harness.CodexReadBlockedText)
	}
	code, inbox, _ := f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 || inbox["unread_count"] != float64(1) {
		t.Fatalf("message must stay unread in inbox, got (%d, %v)", code, inbox)
	}
}

func TestCodexWakeProxyExecResumeNonGitExactMessageAndCanaryZeroLeak(t *testing.T) {
	const canary = "sk-CANARY-EXEC-PROXY-88888"
	f := newMCPFixture(t, "codex")
	home := t.TempDir()
	_ = os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n"), 0o600)
	dir := t.TempDir()
	var bin string
	if runtime.GOOS == "windows" {
		bin = filepath.Join(dir, "fake-codex.cmd")
		_ = os.WriteFile(bin, []byte("@echo off\r\nif \"%1\"==\"--version\" (echo codex-cli 0.180.0 & exit /b 0)\r\necho "+harness.CodexNonGitStderrNeedle+" 1>&2\r\nexit /b 1\r\n"), 0o700)
	} else {
		bin = filepath.Join(dir, "fake-codex")
		_ = os.WriteFile(bin, []byte("#!/usr/bin/env sh\nif [ \"$1\" = \"--version\" ]; then echo 'codex-cli 0.180.0'; exit 0; fi\necho '"+harness.CodexNonGitStderrNeedle+"' >&2\nexit 1\n"), 0o700)
	}
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_ng_01": map[string]any{
			"instance_id": mcpTestIID,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled:   true,
		execBin:   bin,
		codexHome: home,
		apiKeys:   harness.CaptureCodexAPIKeySnapshot(func(k string) string { return canary }),
		authMode:  harness.CodexAuthModeAPIKey,
		apiKeyEnv: "CODEX_API_KEY",
		timeout:   5 * time.Second,
	})

	relayMsg := harness.RelayFirst + "\nping non-git\n" + harness.RelayLast
	if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", relayMsg, "msg-ng-1", deliverOpts{}) {
		t.Fatal("Deliver returned false")
	}
	deadline := time.Now().Add(5 * time.Second)
	var code int
	var st map[string]any
	for time.Now().Before(deadline) {
		code, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if code == 200 && st["codex_read_status"] == harness.CodexNonGitFolderText {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	f.ep.codexWakeCtrl.stop()
	if code != 200 || st["codex_read_status"] != harness.CodexNonGitFolderText {
		t.Fatalf("status = (%d, %v), want verbatim %q", code, st, harness.CodexNonGitFolderText)
	}
	if st["codex_api_key_note"] != harness.CodexAPIKeyCreditNote {
		t.Fatalf("status missing approved credit note: %v", st)
	}
	rawSt, _ := json.Marshal(st)
	rawLog, _ := os.ReadFile(filepath.Join(f.p.State, "proxy.log"))
	if strings.Contains(string(rawSt), canary) || strings.Contains(string(rawLog), canary) {
		t.Fatalf("canary leaked into status or proxy.log")
	}
	code, inbox, _ := f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 || inbox["unread_count"] != float64(1) {
		t.Fatalf("non-git message must stay unread in inbox, got (%d, %v)", code, inbox)
	}
}
