package main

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

func TestPluginAntigravityWireUp(t *testing.T) {
	root := filepath.Join(t.TempDir(), "agy-mesh")
	for _, target := range []string{"antigravity", "agy"} {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", "--plugin-root", root, target})
		if rc != 0 {
			t.Fatalf("plugin install %s rc=%d stderr=%s", target, rc, errBuf.String())
		}
		raw, err := os.ReadFile(filepath.Join(root, "mcp_config.json"))
		if err != nil {
			t.Fatalf("read mcp_config.json: %v", err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "python") {
			t.Fatalf("mcp_config.json contains python: %s", raw)
		}

		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "uninstall", "--plugin-root", root, target})
		if rc != 0 {
			t.Fatalf("plugin uninstall %s rc=%d stderr=%s", target, rc, errBuf.String())
		}
		if _, err := os.Lstat(root); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, err=%v", root, err)
		}
	}

	// Verify updated approved unknown-harness and help lines mention antigravity (N4).
	var out, errBuf bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", "unknown-harness"}); rc != 2 || !strings.Contains(errBuf.String(), "antigravity (agy)") {
		t.Fatalf("unknown harness: rc=%d stderr=%q", rc, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", "--help"}); rc != 0 || errBuf.Len() != 0 {
		t.Fatalf("plugin install --help: rc=%d stdout=%q stderr=%q", rc, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), "[claude-code]") {
		t.Fatalf("plugin install --help must not print [claude-code]: %q", out.String())
	}
	for _, want := range []string{"usage: a4sx plugin install [-h] <harness>", "claude-code", "antigravity", "claude-desktop", "codex", "cursor", "opencode", "grok", "chatgpt"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("plugin install --help missing %q: %q", want, out.String())
		}
	}
}

func TestPluginBareAndUnknownFlagPrintUsageToStderr(t *testing.T) {
	for _, argv := range [][]string{
		{"plugin"},
		{"plugin", "--bogus-flag"},
		{"plugin", "unknown-sub"},
	} {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, argv)
		if rc != 2 {
			t.Fatalf("%v: rc=%d want 2 (out=%q err=%q)", argv, rc, out.String(), errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("%v: expected empty stdout, got %q", argv, out.String())
		}
		if !strings.Contains(errBuf.String(), "usage: a4sx plugin") {
			t.Fatalf("%v: expected usage on stderr, got %q", argv, errBuf.String())
		}
	}
}

func TestPluginSubcommandHelp(t *testing.T) {
	cases := []struct {
		argv      []string
		wantUsage string
		forbid    string
	}{
		{[]string{"plugin", "install", "--help"}, "usage: a4sx plugin install [-h] <harness>", "[claude-code]"},
		{[]string{"plugin", "install", "-h"}, "usage: a4sx plugin install [-h] <harness>", "[claude-code]"},
		{[]string{"plugin", "uninstall", "--help"}, "usage: a4sx plugin uninstall [-h] [--json] <harness>", "[claude-code]"},
		{[]string{"plugin", "status", "--help"}, "usage: a4sx plugin status [-h] [--json] (--all | <harness>)", "[claude-code]"},
	}
	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, tc.argv)
		if rc != 0 || errBuf.Len() != 0 {
			t.Fatalf("%v: rc=%d stdout=%q stderr=%q", tc.argv, rc, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), tc.wantUsage) {
			t.Fatalf("%v: missing usage %q in %q", tc.argv, tc.wantUsage, out.String())
		}
		if tc.forbid != "" && strings.Contains(out.String(), tc.forbid) {
			t.Fatalf("%v: forbidden %q found in %q", tc.argv, tc.forbid, out.String())
		}
		for _, h := range []string{"claude-code", "antigravity", "claude-desktop", "codex", "cursor", "opencode", "grok", "chatgpt"} {
			if !strings.Contains(out.String(), h) {
				t.Fatalf("%v: missing harness %q in %q", tc.argv, h, out.String())
			}
		}
	}

	// Harness-specific --help prints the subcommand usage (not parent help) and exits 0.
	parentUsage := "usage: a4sx plugin [-h]"
	for _, tc := range []struct {
		sub       string
		wantUsage string
	}{
		{"install", "usage: a4sx plugin install [-h] <harness>"},
		{"uninstall", "usage: a4sx plugin uninstall [-h] [--json] <harness>"},
		{"status", "usage: a4sx plugin status [-h] [--json] (--all | <harness>)"},
	} {
		for _, harness := range []string{"claude-code", "antigravity", "claude-desktop", "cursor", "codex"} {
			var out, errBuf bytes.Buffer
			argv := []string{"plugin", tc.sub, harness, "--help"}
			rc := run(cli.Streams{Out: &out, Err: &errBuf}, argv)
			if rc != 0 || errBuf.Len() != 0 {
				t.Fatalf("%v: rc=%d stdout=%q stderr=%q", argv, rc, out.String(), errBuf.String())
			}
			if !strings.Contains(out.String(), tc.wantUsage) {
				t.Fatalf("%v: missing usage %q in %q", argv, tc.wantUsage, out.String())
			}
			if strings.Contains(out.String(), parentUsage) {
				t.Fatalf("%v: printed parent help instead of subcommand help: %q", argv, out.String())
			}
		}
	}
}

func TestPluginStatusAntigravityDeepChecks(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "state"))
	root := filepath.Join(t.TempDir(), "agy-mesh")

	var out, errBuf bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", "--plugin-root", root, "antigravity"}); rc != 0 {
		t.Fatalf("install rc=%d stderr=%s", rc, errBuf.String())
	}

	readStatus := func() (int, pluginStatusAllItem) {
		t.Helper()
		var so, se bytes.Buffer
		rc := run(cli.Streams{Out: &so, Err: &se}, []string{"plugin", "status", "--json", "--plugin-root", root, "antigravity"})
		var item pluginStatusAllItem
		if err := json.Unmarshal(so.Bytes(), &item); err != nil {
			t.Fatalf("unmarshal status rc=%d out=%q err=%q: %v", rc, so.String(), se.String(), err)
		}
		return rc, item
	}

	// 1. Fresh install with matching exe.
	rc, item := readStatus()
	if rc != 0 || !item.Installed || item.StaleExe || item.NeedsUpdate {
		t.Fatalf("fresh install status rc=%d item=%+v", rc, item)
	}

	// 2. Tampered plugin.json -> still installed, needs_update=true, files_digest_mismatch.
	manPath := filepath.Join(root, "plugin.json")
	rawMan, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatal(err)
	}
	var man map[string]any
	if err := json.Unmarshal(rawMan, &man); err != nil {
		t.Fatal(err)
	}
	man["note"] = "edited"
	tampered, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	rc, item = readStatus()
	if rc != 0 || !item.Installed || !item.NeedsUpdate || !slices.Contains(item.Issues, "files_digest_mismatch") {
		t.Fatalf("tampered plugin.json rc=%d item=%+v", rc, item)
	}

	// 3. Missing hooks.json -> installed=false, issues contains hooks_missing.
	if err := os.Remove(filepath.Join(root, "hooks.json")); err != nil {
		t.Fatal(err)
	}
	rc, item = readStatus()
	if rc != 1 || item.Installed || !slices.Contains(item.Issues, "hooks_missing") {
		t.Fatalf("missing hooks.json rc=%d item=%+v", rc, item)
	}

	// 4. Missing a4sx-install.json -> installed=false, issues contains install_record_missing.
	if err := os.Remove(filepath.Join(root, "a4sx-install.json")); err != nil {
		t.Fatal(err)
	}
	rc, item = readStatus()
	if rc != 1 || item.Installed || !slices.Contains(item.Issues, "install_record_missing") {
		t.Fatalf("missing install record rc=%d item=%+v", rc, item)
	}
}

func TestPluginStatusPullMCPSurfacesStaleExeAndSharedCodex(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "localappdata"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("CODEX_HOME", filepath.Join(home, ".codex"))
	t.Setenv("GROK_HOME", filepath.Join(home, ".grok"))

	cursorCfg := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cursorCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	staleCfg := `{
  "mcpServers": {
    "a4sx_mesh": {
      "command": "/nonexistent/old-a4sx",
      "args": ["mcp-plugin", "mcp", "--harness", "cursor"]
    }
  }
}
`
	if err := os.WriteFile(cursorCfg, []byte(staleCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--all", "--json"}); rc != 0 {
		t.Fatalf("status --all --json rc=%d stderr=%s", rc, errBuf.String())
	}
	var report pluginStatusAllReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal report: %v (out=%q)", err, out.String())
	}
	var cursorItem, chatgptItem *pluginStatusAllItem
	for i := range report.Harnesses {
		switch report.Harnesses[i].Harness {
		case "cursor":
			cursorItem = &report.Harnesses[i]
		case "chatgpt":
			chatgptItem = &report.Harnesses[i]
		}
	}
	if cursorItem == nil {
		t.Fatalf("missing cursor row in %+v", report.Harnesses)
	}
	if !cursorItem.Installed || !cursorItem.StaleExe || !cursorItem.NeedsUpdate || !slices.Contains(cursorItem.Issues, "stale_exe_path") {
		t.Fatalf("unexpected cursor row: %+v", *cursorItem)
	}
	if chatgptItem == nil {
		t.Fatalf("missing chatgpt row in %+v", report.Harnesses)
	}
	wantShared := runtime.GOOS == "windows"
	if chatgptItem.SharedWithCodex != wantShared {
		t.Fatalf("chatgpt shared_with_codex=%t want %t (row=%+v)", chatgptItem.SharedWithCodex, wantShared, *chatgptItem)
	}
}
