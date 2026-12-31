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
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

func TestStartForHookHarnessMCPAttachScrubsEnvAndNoInboundHint(t *testing.T) {
	f := newStartFix(t, "{}")
	c := f.cell
	old := hookEntry
	hookEntry = func(iid string) *cli.Cell {
		if iid == testIID {
			return &c
		}
		return nil
	}
	defer func() { hookEntry = old }()

	t.Setenv("GITHUB_TOKEN", "ghp_secret_must_not_leak")
	t.Setenv("OPENAI_API_KEY", "sk-openai-secret-must-not-leak")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret-must-not-leak")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "cc-oauth-secret-must-not-leak")

	// StartForHookHarnessWithEnv must scrub credentials even if caller passes raw env.
	rawEnv := append(os.Environ(),
		"GITHUB_TOKEN=ghp_override_secret",
		"OPENAI_API_KEY=sk-override-secret",
	)
	StartForHookHarnessWithEnv("", testIID, proxy.MCPAttachHarness, rawEnv)

	st := ccattach.ProxyState(testIID)
	if st == nil {
		t.Fatalf("no mcp-attach proxy started; why=%q", last.Why)
	}
	if v, _ := st.Get("mcp_attach"); v != true {
		t.Fatalf("mcp-attach state missing mcp_attach=true: %v", st)
	}
	gotKind, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
	if string(gotKind) != cli.MCPAttachHarness {
		t.Fatalf("--harness-kind = %q, want %q", gotKind, cli.MCPAttachHarness)
	}
	gotDisp, _ := os.ReadFile(filepath.Join(f.out, "harness_display.txt"))
	if string(gotDisp) != cli.ClaudeDesktopHarness {
		t.Fatalf("--harness = %q, want %q", gotDisp, cli.ClaudeDesktopHarness)
	}
	gotArgv, _ := os.ReadFile(filepath.Join(f.out, "argv.txt"))
	if strings.Contains(string(gotArgv), "--mesh-inbound-hint") {
		t.Fatalf("mcp-attach argv must not pass --mesh-inbound-hint: %s", gotArgv)
	}
	gotEnv, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
	envLines := strings.Split(string(gotEnv), "\n")
	for _, banned := range []string{"GITHUB_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"} {
		for _, name := range envLines {
			if strings.EqualFold(strings.TrimSpace(name), banned) {
				t.Fatalf("credential %s leaked into spawned mcp-attach proxy env", banned)
			}
		}
	}
}

func TestCellAttachClaudeDesktopExistingCellDisjointBinding(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("GITHUB_TOKEN", "ghp_secret_cd_attach")
	t.Setenv("OPENAI_API_KEY", "sk-openai-cd-attach")
	seedStoredCell(t, f)

	// Pre-seed an unrelated Claude Code binding to prove disjointness.
	if _, err := ccattach.Bind("cc-session-1", ccattach.Entry{
		Name:       "other-cc",
		InstanceID: "ins_cccccccc11111111",
		MeshID:     f.cell.MeshID,
	}, t.TempDir(), nil, nil); err != nil {
		t.Fatalf("seed cc binding: %v", err)
	}

	var out, errBuf bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
		"--harness", "claude-desktop",
		"--as", f.cell.Name,
		"--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("Cmd rc=%d err=%v out=%s errBuf=%s", rc, err, out.String(), errBuf.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode json: %v (%s)", err, out.String())
	}
	if resp["state"] != "attached" || resp["harness"] != "claude-desktop" || resp["proxy_kind"] != "mcp-attach" {
		t.Fatalf("unexpected attach response: %v", resp)
	}
	if _, hasWatch := resp["day0_watch_command"]; hasWatch {
		t.Fatalf("claude-desktop attach must not emit day0_watch_command: %v", resp)
	}

	// Verify bindings.json has disjoint claude-desktop binding AND preserved Claude Code binding.
	b := ccattach.ReadBindings(ccattach.Root())
	if b.Get("cc-session-1") == nil {
		t.Fatalf("existing Claude Code binding was overwritten")
	}
	cdBind := b.Get(cdBindingSessionID(f.cell.InstanceID))
	if cdBind == nil {
		t.Fatalf("missing disjoint claude-desktop binding %q", cdBindingSessionID(f.cell.InstanceID))
	}
	if cli.GetStr(cdBind, "harness") != "claude-desktop" || cli.GetStr(cdBind, "proxy_kind") != "mcp-attach" {
		t.Fatalf("unexpected binding fields: %v", cdBind)
	}

	// Verify spawned proxy flags and scrubbed env.
	gotKind, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
	gotDisp, _ := os.ReadFile(filepath.Join(f.out, "harness_display.txt"))
	if string(gotKind) != "mcp-attach" || string(gotDisp) != "claude-desktop" {
		t.Fatalf("spawned flags: kind=%q display=%q", gotKind, gotDisp)
	}
	gotEnv, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
	for _, banned := range []string{"GITHUB_TOKEN", "OPENAI_API_KEY"} {
		if strings.Contains(string(gotEnv), banned) {
			t.Fatalf("credential %s leaked into claude-desktop proxy env", banned)
		}
	}
}

// #3502 r2 C3(d): explicit user `a4sx cell attach --harness claude-desktop --as <cell>`
// clears a previously written `stopped` sentinel and starts the mcp-attach proxy.
func TestCellAttachClaudeDesktopClearsStoppedSentinel(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	// Simulate prior `a4sx mesh cell stop` setting the `stopped` sentinel.
	ccattach.StopMark(f.cell.InstanceID, true)
	if !ccattach.Stopped(f.cell.InstanceID) {
		t.Fatalf("expected stopped sentinel set before explicit user attach")
	}

	// Automated start MUST stay blocked while `stopped` is present.
	StartForHookMCPHarness("", f.cell.InstanceID, cli.MCPAttachHarness, cli.ClaudeDesktopHarness, nil)
	if ccattach.ProxyState(f.cell.InstanceID) != nil {
		t.Fatalf("automated start must not bypass stopped sentinel")
	}

	// Explicit user `a4sx cell attach --harness claude-desktop --as <name>` clears `stopped` and starts proxy.
	var out, errBuf bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
		"--harness", cli.ClaudeDesktopHarness,
		"--as", f.cell.Name,
		"--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("Cmd rc=%d err=%v out=%s errBuf=%s", rc, err, out.String(), errBuf.String())
	}
	if ccattach.Stopped(f.cell.InstanceID) {
		t.Fatalf("explicit user claude-desktop attach did not clear stopped sentinel for %s", f.cell.InstanceID)
	}
	if st := ccattach.ProxyState(f.cell.InstanceID); st == nil {
		t.Fatalf("expected live mcp-attach proxy after explicit user claude-desktop attach")
	}
}

func TestCellAttachClaudeDesktopBrowserClaimNoTarget(t *testing.T) {
	newStartFix(t, "{}")

	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == claimStart {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"claim_id":"clm_0123456789abcdef0123456789abcdef","poll_secret":"a4sx_mcl_0123456789abcdef012345","user_code":"ABCD-EFGH","ttl":300}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	base := strings.TrimPrefix(srv.URL, "http://")
	t.Setenv("A4SX_BASE", base)

	var spawnedArgv []string
	var spawnedEnv []string
	var spawnedStdin []byte
	oldSpawn := targetSpawnPoller
	targetSpawnPoller = func(argv []string, stdin []byte, logPath string, env []string) (int, error) {
		spawnedArgv = append([]string(nil), argv...)
		spawnedStdin = append([]byte(nil), stdin...)
		spawnedEnv = append([]string(nil), env...)
		return os.Getpid(), nil
	}
	defer func() { targetSpawnPoller = oldSpawn }()

	t.Setenv("GITHUB_TOKEN", "ghp_must_be_scrubbed_from_poller")

	meshID := "msh_0123456789abcdef0123456789abcdef"
	var out, errBuf bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
		"--harness", "claude-desktop",
		"--mesh", meshID,
		"--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("Cmd rc=%d err=%v out=%s errBuf=%s", rc, err, out.String(), errBuf.String())
	}
	if _, hasTarget := gotBody["target"]; hasTarget {
		t.Fatalf("browser-only §20 claim must NOT send target field: %v", gotBody)
	}
	if gotBody["mesh_id"] != meshID {
		t.Fatalf("claim mesh_id = %v, want %s", gotBody["mesh_id"], meshID)
	}
	for _, arg := range spawnedArgv {
		if strings.Contains(arg, "a4sx_mcl_") {
			t.Fatalf("poll secret leaked into poller argv: %v", spawnedArgv)
		}
	}
	for _, kv := range spawnedEnv {
		if strings.HasPrefix(strings.ToUpper(kv), "GITHUB_TOKEN=") {
			t.Fatalf("GITHUB_TOKEN leaked into poller env")
		}
	}
	var jobDoc map[string]any
	if err := json.Unmarshal(spawnedStdin, &jobDoc); err != nil {
		t.Fatalf("unmarshal poller stdin: %v (%s)", err, string(spawnedStdin))
	}
	if jobDoc["harness"] != "claude-desktop" || jobDoc["proxy_kind"] != "mcp-attach" {
		t.Fatalf("poller stdin missing claude-desktop/mcp-attach job fields: %v", jobDoc)
	}

	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode json: %v (%s)", err, out.String())
	}
	if resp["state"] != "approve_in_browser" || resp["harness"] != "claude-desktop" || resp["proxy_kind"] != "mcp-attach" {
		t.Fatalf("unexpected pending response: %v", resp)
	}
}

func TestAttachRejectsInternalMCPAttachHarness(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	for _, bad := range []string{"mcp-attach", "mcp_attach"} {
		var out, errBuf bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
			"--harness", bad,
			"--as", "desktop-cell",
			"--json",
		})
		if err != nil {
			t.Fatalf("--harness %s unexpected err=%v", bad, err)
		}
		if rc == 0 {
			t.Fatalf("--harness %s must be rejected, got rc=0 out=%s", bad, out.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("--harness %s invalid json %q: %v", bad, out.String(), err)
		}
		if resp["state"] != "failed" {
			t.Fatalf("--harness %s state=%v, want failed", bad, resp["state"])
		}
	}
}
