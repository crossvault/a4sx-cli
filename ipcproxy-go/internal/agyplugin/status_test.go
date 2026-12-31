package agyplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCheckStatusHealthyAndIssues(t *testing.T) {
	home := t.TempDir()
	pluginRoot := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	fakeExe := filepath.Join(home, "bin", "a4sx")
	if runtime.GOOS == "windows" {
		fakeExe += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(fakeExe, []byte("fake-bin-v1"), 0o700); err != nil {
		t.Fatalf("write fakeExe: %v", err)
	}

	// 1. Missing plugin dir reports plugin_dir_missing.
	stMissing, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus missing: %v", err)
	}
	if stMissing.PluginDirExists {
		t.Fatalf("expected PluginDirExists=false")
	}
	if !slices.Contains(stMissing.Issues, "plugin_dir_missing") {
		t.Fatalf("expected plugin_dir_missing in issues, got %v", stMissing.Issues)
	}

	// 2. Fresh install reports completely healthy with zero issues.
	if _, err := InstallAntigravity(InstallOpts{
		ExePath:    fakeExe,
		HomeDir:    home,
		PluginRoot: pluginRoot,
	}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	stOK, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus healthy: %v", err)
	}
	if !stOK.PluginDirExists || !stOK.InstallRecordPresent || !stOK.ManifestValid ||
		!stOK.MCPConfigValid || !stOK.MCPEntryPresent || !stOK.CommandMatchesCurrent ||
		!stOK.MCPArgsValid || !stOK.ZeroSecretsOK || !stOK.HooksValid ||
		!stOK.HooksRegistered || !stOK.FilesDigestMatch || stOK.SymlinkDetected {
		t.Fatalf("expected healthy status, got %+v", stOK)
	}
	if len(stOK.Issues) != 0 {
		t.Fatalf("expected zero issues for healthy install, got %v", stOK.Issues)
	}

	// 3. Different exe path flags exe_mismatch.
	otherExe := filepath.Join(home, "bin", "a4sx-other")
	stExe, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: otherExe})
	if err != nil {
		t.Fatalf("CheckStatus exe mismatch: %v", err)
	}
	if stExe.CommandMatchesCurrent {
		t.Fatalf("expected CommandMatchesCurrent=false")
	}
	if !slices.Contains(stExe.Issues, "exe_mismatch") {
		t.Fatalf("expected exe_mismatch in issues, got %v", stExe.Issues)
	}

	// 4. Modifying a managed file flags files_digest_mismatch.
	rulesPath := filepath.Join(pluginRoot, "rules", "AGENTS.md")
	if err := os.WriteFile(rulesPath, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper rules: %v", err)
	}
	stMod, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus modified: %v", err)
	}
	if stMod.FilesDigestMatch {
		t.Fatalf("expected FilesDigestMatch=false")
	}
	if !slices.Contains(stMod.Issues, "files_digest_mismatch") {
		t.Fatalf("expected files_digest_mismatch in issues, got %v", stMod.Issues)
	}

	// 5. Non-empty env in mcp_config.json flags mcp_env_nonempty and ZeroSecretsOK=false.
	mcpPath := filepath.Join(pluginRoot, "mcp_config.json")
	if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{"a4sx-mesh":{"command":"`+filepath.ToSlash(fakeExe)+`","args":["agy-plugin","mcp"],"env":{"SECRET_TOKEN":"leak"}}}}`), 0o600); err != nil {
		t.Fatalf("write mcp_config.json: %v", err)
	}
	stEnv, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus env: %v", err)
	}
	if stEnv.ZeroSecretsOK {
		t.Fatalf("expected ZeroSecretsOK=false")
	}
	if !slices.Contains(stEnv.Issues, "mcp_env_nonempty") {
		t.Fatalf("expected mcp_env_nonempty in issues, got %v", stEnv.Issues)
	}

	// 6. Incomplete hooks.json flags hooks_incomplete.
	hooksPath := filepath.Join(pluginRoot, "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(`{"a4sx-mesh-guard":{"SessionStart":[]}}`), 0o600); err != nil {
		t.Fatalf("write hooks.json: %v", err)
	}
	stHooks, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus hooks: %v", err)
	}
	if stHooks.HooksRegistered {
		t.Fatalf("expected HooksRegistered=false")
	}
	if !slices.Contains(stHooks.Issues, "hooks_incomplete") {
		t.Fatalf("expected hooks_incomplete in issues, got %v", stHooks.Issues)
	}
}

func TestCheckStatusRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	home := t.TempDir()
	realDir := filepath.Join(home, "real-target")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir realDir: %v", err)
	}
	pluginParent := filepath.Join(home, ".gemini", "config", "plugins")
	if err := os.MkdirAll(pluginParent, 0o700); err != nil {
		t.Fatalf("mkdir pluginParent: %v", err)
	}
	pluginRoot := filepath.Join(pluginParent, "a4sx-mesh")
	if err := os.Symlink(realDir, pluginRoot); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	st, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: filepath.Join(home, "a4sx")})
	if err != nil {
		t.Fatalf("CheckStatus symlink: %v", err)
	}
	if !st.SymlinkDetected {
		t.Fatalf("expected SymlinkDetected=true, got %+v", st)
	}
	if !slices.Contains(st.Issues, "symlink_refused") {
		t.Fatalf("expected symlink_refused in issues, got %v", st.Issues)
	}
}

func TestRunStatusAndUnknownSubcommand(t *testing.T) {
	home := t.TempDir()
	pluginRoot := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	fakeExe := filepath.Join(home, "bin", "a4sx")
	if runtime.GOOS == "windows" {
		fakeExe += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(fakeExe, []byte("fake-bin-v1"), 0o700); err != nil {
		t.Fatalf("write fakeExe: %v", err)
	}

	// 1. Missing plugin dir: non-empty output, exit 1 (never silent exit 2).
	var out, errb bytes.Buffer
	rc := Run([]string{"status", "--plugin-root", pluginRoot, "--exe", fakeExe}, nil, &out, &errb)
	if rc != 1 {
		t.Fatalf("status missing rc=%d, want 1 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "plugin_dir_missing") {
		t.Fatalf("status missing out=%q, want plugin_dir_missing", out.String())
	}

	// 2. Installed healthy bundle: exit 0 for both text and --json.
	if _, err := InstallAntigravity(InstallOpts{
		ExePath:    fakeExe,
		HomeDir:    home,
		PluginRoot: pluginRoot,
	}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	out.Reset()
	errb.Reset()
	rc = Run([]string{"status", "--plugin-root", pluginRoot, "--exe", fakeExe}, nil, &out, &errb)
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("status healthy rc=%d err=%q out=%q", rc, errb.String(), out.String())
	}
	if !strings.Contains(out.String(), "installed: true") || !strings.Contains(out.String(), "issues: none") {
		t.Fatalf("status healthy unexpected out=%q", out.String())
	}

	out.Reset()
	errb.Reset()
	rc = Run([]string{"status", "--plugin-root", pluginRoot, "--exe", fakeExe, "--json"}, nil, &out, &errb)
	if rc != 0 || errb.Len() != 0 {
		t.Fatalf("status --json rc=%d err=%q out=%q", rc, errb.String(), out.String())
	}
	var st Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("status --json invalid JSON %q: %v", out.String(), err)
	}
	if !st.PluginDirExists || !st.HooksRegistered || len(st.Issues) != 0 {
		t.Fatalf("status --json unexpected %+v", st)
	}

	// 3. Unknown subcommand prints usage to stderr and exits 2 (never silent).
	out.Reset()
	errb.Reset()
	rc = Run([]string{"bogus"}, nil, &out, &errb)
	if rc != 2 || !strings.Contains(errb.String(), "usage: "+cli.NativeCmd()+" agy-plugin") {
		t.Fatalf("unknown subcommand rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
}
