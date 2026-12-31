package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestPluginUninstallClaudeCode(t *testing.T) {
	isolateMain(t)
	t.Setenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", "1")
	t.Setenv("PATH", t.TempDir())

	// Uninstall when not installed succeeds cleanly and reports not_installed.
	var out, errBuf bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "uninstall", "claude-code"})
	if rc != 0 {
		t.Fatalf("uninstall claude-code (not installed) rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "not_installed") {
		t.Fatalf("expected not_installed in stdout, got %q", out.String())
	}

	// Install claude-code plugin into isolated state dir.
	res, err := ccplugin.InstallClaudeCode(ccplugin.InstallOptions{})
	if err != nil {
		t.Fatalf("InstallClaudeCode: %v", err)
	}
	if _, err := os.Stat(res.MarketplaceDir); err != nil {
		t.Fatalf("expected marketplace dir %s to exist: %v", res.MarketplaceDir, err)
	}

	// Uninstall claude-code removes the plugin tree cleanly.
	out.Reset()
	errBuf.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "uninstall", "claude-code"})
	if rc != 0 {
		t.Fatalf("uninstall claude-code rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "removed") {
		t.Fatalf("expected removed in stdout, got %q", out.String())
	}
	if _, err := os.Lstat(res.MarketplaceDir); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed, lstat err=%v", res.MarketplaceDir, err)
	}

	// JSON output when already uninstalled.
	out.Reset()
	errBuf.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "uninstall", "claude-code", "--json"})
	if rc != 0 {
		t.Fatalf("uninstall claude-code --json rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode uninstall json: %v (%q)", err, out.String())
	}
	if payload["harness"] != "claude-code" || payload["removed"] != false {
		t.Fatalf("unexpected uninstall json: %+v", payload)
	}
}

func TestPluginStatusSingleHarnessClaudeCodeAntigravityClaudeDesktop(t *testing.T) {
	isolateMain(t)
	t.Setenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", "1")
	t.Setenv("PATH", t.TempDir())

	wantAgyWake := antigravityWakeModeForOS(runtime.GOOS)

	// 1. claude-code: not installed -> rc=1, installed -> rc=0
	t.Run("claude-code", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "claude-code", "--json"})
		if rc != 1 {
			t.Fatalf("status claude-code (uninstalled) rc=%d want 1 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		var item pluginStatusSingleReport
		if err := json.Unmarshal(out.Bytes(), &item); err != nil {
			t.Fatalf("decode json: %v (%q)", err, out.String())
		}
		if item.V != 1 {
			t.Fatalf("status claude-code json missing v=1: got %d (%q)", item.V, out.String())
		}
		if item.Harness != "claude-code" || item.Installed || item.WakeMode != "auto" || item.ConfigPath == "" {
			t.Fatalf("unexpected uninstalled status: %+v", item)
		}

		if _, err := ccplugin.InstallClaudeCode(ccplugin.InstallOptions{}); err != nil {
			t.Fatalf("InstallClaudeCode: %v", err)
		}

		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "claude-code"})
		if rc != 0 {
			t.Fatalf("status claude-code (installed text) rc=%d want 0 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "harness: claude-code") || !strings.Contains(out.String(), "installed: true") || !strings.Contains(out.String(), "wake_mode: auto") {
			t.Fatalf("unexpected text output: %q", out.String())
		}

		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "claude-code", "--json"})
		if rc != 0 {
			t.Fatalf("status claude-code (installed json) rc=%d want 0 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if err := json.Unmarshal(out.Bytes(), &item); err != nil {
			t.Fatalf("decode json: %v (%q)", err, out.String())
		}
		if !item.Installed || item.WakeMode != "auto" {
			t.Fatalf("unexpected installed status: %+v", item)
		}
	})

	// 2. antigravity (+ agy alias): not installed -> rc=1, installed -> rc=0, honest OS wake_mode
	t.Run("antigravity", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "antigravity", "--json"})
		if rc != 1 {
			t.Fatalf("status antigravity (uninstalled) rc=%d want 1 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		var item pluginStatusAllItem
		if err := json.Unmarshal(out.Bytes(), &item); err != nil {
			t.Fatalf("decode json: %v (%q)", err, out.String())
		}
		if item.Harness != "antigravity" || item.Installed || item.WakeMode != wantAgyWake || item.ConfigPath == "" {
			t.Fatalf("unexpected uninstalled antigravity status: %+v (want wake_mode=%q)", item, wantAgyWake)
		}

		out.Reset()
		errBuf.Reset()
		if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", "antigravity"}); rc != 0 {
			t.Fatalf("plugin install antigravity rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}

		for _, alias := range []string{"antigravity", "agy"} {
			out.Reset()
			errBuf.Reset()
			rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", alias, "--json"})
			if rc != 0 {
				t.Fatalf("status %s (installed) rc=%d want 0 out=%q err=%q", alias, rc, out.String(), errBuf.String())
			}
			if err := json.Unmarshal(out.Bytes(), &item); err != nil {
				t.Fatalf("decode json: %v (%q)", err, out.String())
			}
			if item.Harness != "antigravity" || !item.Installed || item.WakeMode != wantAgyWake {
				t.Fatalf("unexpected installed status for %s: %+v (want wake_mode=%q)", alias, item, wantAgyWake)
			}
		}

		// Text output check.
		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "antigravity"})
		if rc != 0 {
			t.Fatalf("status antigravity (text) rc=%d want 0 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "harness: antigravity") || !strings.Contains(out.String(), "installed: true") || !strings.Contains(out.String(), "wake_mode: "+wantAgyWake) {
			t.Fatalf("unexpected text output: %q", out.String())
		}
	})

	// 3. claude-desktop: not installed -> rc=1 (text + json), installed via --config -> rc=0
	t.Run("claude-desktop", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "claude-desktop", "--json"})
		if rc != 1 {
			t.Fatalf("status claude-desktop (uninstalled) rc=%d want 1 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		var item pluginStatusAllItem
		if err := json.Unmarshal(out.Bytes(), &item); err != nil {
			t.Fatalf("decode json: %v (%q)", err, out.String())
		}
		if item.Harness != "claude-desktop" || item.Installed || item.WakeMode != "pull_only" {
			t.Fatalf("unexpected uninstalled claude-desktop status: %+v", item)
		}

		// Text output check when uninstalled.
		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "claude-desktop"})
		if rc != 1 {
			t.Fatalf("status claude-desktop (uninstalled text) rc=%d want 1 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "harness: claude-desktop") || !strings.Contains(out.String(), "installed: false") || !strings.Contains(out.String(), "wake_mode: pull_only") {
			t.Fatalf("unexpected text output: %q", out.String())
		}

		// Installed via --config override.
		cfg := filepath.Join(t.TempDir(), "claude_desktop_config.json")
		if _, err := cdplugin.Install(cdplugin.InstallOpts{
			ConfigPath: cfg,
			Consent:    cdplugin.ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("cdplugin.Install: %v", err)
		}
		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--config", cfg, "claude-desktop", "--json"})
		if rc != 0 {
			t.Fatalf("status claude-desktop (installed) rc=%d want 0 out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if err := json.Unmarshal(out.Bytes(), &item); err != nil {
			t.Fatalf("decode json: %v (%q)", err, out.String())
		}
		if !item.Installed || item.WakeMode != "pull_only" || item.ConfigPath != cfg {
			t.Fatalf("unexpected installed claude-desktop status: %+v", item)
		}
	})
}

func TestPluginHelpListsAllHarnessesAndStatus(t *testing.T) {
	isolateMain(t)
	for _, flag := range []string{"--help", "-h"} {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", flag})
		if rc != 0 || errBuf.Len() != 0 {
			t.Fatalf("plugin %s rc=%d err=%q", flag, rc, errBuf.String())
		}
		got := out.String()
		for _, want := range []string{
			"status",
			"claude-code",
			"antigravity",
			"claude-desktop",
			"codex",
			"cursor",
			"opencode",
			"grok",
			"chatgpt",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("plugin %s missing %q in:\n%s", flag, want, got)
			}
		}
	}
}

func TestAntigravityWakeModeForOS(t *testing.T) {
	cases := []struct {
		goos string
		want string
	}{
		{"windows", "auto"},
		{"linux", "auto"},
		{"darwin", "pull_only"},
		{"freebsd", "pull_only"},
	}
	for _, tc := range cases {
		if got := antigravityWakeModeForOS(tc.goos); got != tc.want {
			t.Errorf("antigravityWakeModeForOS(%q) = %q, want %q", tc.goos, got, tc.want)
		}
	}
}
