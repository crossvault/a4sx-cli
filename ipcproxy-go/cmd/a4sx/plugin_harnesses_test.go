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
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

func TestPluginAllFivePullHarnessesCLIWireUp(t *testing.T) {
	isolateMain(t)
	cases := []struct {
		target   string
		canon    string
		fileName string
	}{
		{"cursor", "cursor", "mcp.json"},
		{"cursor-ide", "cursor", "mcp.json"},
		{"codex", "codex", "config.toml"},
		{"codex-cli", "codex", "config.toml"},
		{"codex-desktop", "codex", "config.toml"},
		{"opencode", "opencode", "opencode.json"},
		{"open-code", "opencode", "opencode.json"},
		{"chatgpt", "chatgpt", "mcp.json"},
		{"chatgpt-desktop", "chatgpt", "mcp.json"},
		{"grok", "grok", "config.toml"},
		{"grok-cli", "grok", "config.toml"},
		{"grok-desktop", "grok", "config.toml"},
		{"grok-build", "grok", "config.toml"},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), tc.fileName)
			var out, errBuf bytes.Buffer

			rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", "--config", cfg, tc.target})
			if rc != 0 {
				t.Fatalf("plugin install %s rc=%d out=%q err=%q", tc.target, rc, out.String(), errBuf.String())
			}
			if !strings.Contains(out.String(), tc.canon) {
				t.Fatalf("install output missing %s: %q", tc.canon, out.String())
			}
			if _, err := os.Stat(cfg); err != nil {
				t.Fatalf("config %s not created: %v", cfg, err)
			}

			out.Reset()
			errBuf.Reset()
			rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--config", cfg, "--json", tc.target})
			if rc != 0 {
				t.Fatalf("plugin status %s rc=%d out=%q err=%q", tc.target, rc, out.String(), errBuf.String())
			}
			var st mcpplugin.Status
			if err := json.Unmarshal(out.Bytes(), &st); err != nil {
				t.Fatalf("decode status json: %v (%q)", err, out.String())
			}
			if !st.EntryPresent || !st.ArgsValid || !st.ZeroSecretsOK || st.Harness != tc.canon {
				t.Fatalf("unexpected status: %+v", st)
			}

			// Help stays side-effect-free and prints usage.
			out.Reset()
			errBuf.Reset()
			if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", tc.target, "--help"}); rc != 0 || !strings.HasPrefix(out.String(), "usage: ") {
				t.Fatalf("plugin install %s --help rc=%d out=%q err=%q", tc.target, rc, out.String(), errBuf.String())
			}

			out.Reset()
			errBuf.Reset()
			rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "uninstall", "--config", cfg, tc.target})
			if rc != 0 {
				t.Fatalf("plugin uninstall %s rc=%d out=%q err=%q", tc.target, rc, out.String(), errBuf.String())
			}

			out.Reset()
			errBuf.Reset()
			rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--config", cfg, tc.target})
			if rc != 1 {
				t.Fatalf("plugin status after uninstall expected rc=1, got %d out=%q", rc, out.String())
			}
		})
	}
}

func TestMCPPluginCommandRegistered(t *testing.T) {
	isolateMain(t)
	var out, errBuf bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"mcp-plugin", "mcp", "--harness", "not-a-harness"}); rc != 2 {
		t.Fatalf("invalid --harness expected rc=2, got %d", rc)
	}
	out.Reset()
	errBuf.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"mcp-plugin", "--help"}); rc != 0 || !strings.HasPrefix(out.String(), "usage: ") {
		t.Fatalf("mcp-plugin --help rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
}

func TestPluginStatusAllAndBackwardCompat(t *testing.T) {
	wantOrder := []struct {
		harness  string
		wakeMode string
	}{
		{"claude-code", "auto"},
		{"antigravity", antigravityWakeModeForOS(runtime.GOOS)},
		{"claude-desktop", "pull_only"},
		{"cursor", "pull_only"},
		{"codex", "pull_only"},
		{"opencode", "pull_only"},
		{"chatgpt", "pull_only"},
		{"grok", "pull_only"},
	}

	t.Run("BarePluginStatusUsageHint", func(t *testing.T) {
		isolateMain(t)
		for _, args := range [][]string{
			{"plugin", "status"},
			{"plugin", "status", "--json"},
		} {
			var out, errBuf bytes.Buffer
			rc := run(cli.Streams{Out: &out, Err: &errBuf}, args)
			if rc != 2 {
				t.Fatalf("%v expected rc=2, got %d out=%q err=%q", args, rc, out.String(), errBuf.String())
			}
			if out.Len() != 0 {
				t.Fatalf("%v expected empty stdout, got %q", args, out.String())
			}
			errText := errBuf.String()
			if !strings.Contains(errText, "usage: a4sx plugin status [-h] [--json] (--all | <harness>)") {
				t.Fatalf("%v missing status usage line: %q", args, errText)
			}
			if !strings.Contains(errText, "--all | <harness>") || strings.Contains(errText, "unrecognized arguments: status") {
				t.Fatalf("%v expected clear required-arg hint without unrecognized status, got %q", args, errText)
			}
		}
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "bogus"})
		if rc != 2 {
			t.Fatalf("plugin status bogus expected rc=2, got %d out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "unrecognized arguments: bogus") || strings.Contains(errBuf.String(), "unrecognized arguments: status") {
			t.Fatalf("plugin status bogus expected unrecognized bogus only, got %q", errBuf.String())
		}
	})

	t.Run("ZeroHarnessesInstalled", func(t *testing.T) {
		home := isolateMain(t)
		t.Setenv("CODEX_HOME", "")
		t.Setenv("GROK_HOME", "")

		for _, args := range [][]string{
			{"plugin", "status", "--all", "--json"},
			{"plugin", "status", "--json", "--all"},
		} {
			var out, errBuf bytes.Buffer
			rc := run(cli.Streams{Out: &out, Err: &errBuf}, args)
			if rc != 0 {
				t.Fatalf("%v expected rc=0, got %d out=%q err=%q", args, rc, out.String(), errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("%v unexpected stderr: %q", args, errBuf.String())
			}
			var rep pluginStatusAllReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("decode %v json: %v (%q)", args, err, out.String())
			}
			if rep.V != 1 {
				t.Fatalf("%v json missing v=1: got %d (%q)", args, rep.V, out.String())
			}
			if len(rep.Harnesses) != len(wantOrder) {
				t.Fatalf("got %d harnesses, want %d: %+v", len(rep.Harnesses), len(wantOrder), rep.Harnesses)
			}
			for i, w := range wantOrder {
				got := rep.Harnesses[i]
				if got.Harness != w.harness || got.WakeMode != w.wakeMode || got.Installed {
					t.Fatalf("row %d: got %+v, want harness=%s wake=%s installed=false", i, got, w.harness, w.wakeMode)
				}
				if w.harness == "claude-desktop" && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
					if got.ConfigPath != "" {
						t.Fatalf("claude-desktop on %s expected empty config_path, got %q", runtime.GOOS, got.ConfigPath)
					}
				} else if got.ConfigPath == "" {
					t.Fatalf("%s expected non-empty default config_path", w.harness)
				}
			}
		}

		// Table output check.
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--all"})
		if rc != 0 || errBuf.Len() != 0 {
			t.Fatalf("table status --all rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != len(wantOrder)+1 {
			t.Fatalf("expected %d lines (header + %d harnesses), got %d:\n%s", len(wantOrder)+1, len(wantOrder), len(lines), out.String())
		}
		hdr := strings.Fields(lines[0])
		if strings.Join(hdr, " ") != "harness installed wake config" {
			t.Fatalf("unexpected header %q", lines[0])
		}
		for i, w := range wantOrder {
			cols := strings.Fields(lines[i+1])
			if len(cols) < 4 {
				t.Fatalf("row %d has fewer than 4 columns: %q", i, lines[i+1])
			}
			if cols[0] != w.harness || cols[1] != "no" || cols[2] != w.wakeMode {
				t.Fatalf("row %d mismatch: got %v, want [%s no %s ...]", i, cols, w.harness, w.wakeMode)
			}
			if w.harness == "claude-desktop" && runtime.GOOS != "windows" && runtime.GOOS != "darwin" && cols[3] != "-" {
				t.Fatalf("claude-desktop on %s expected '-' config column, got %q", runtime.GOOS, cols[3])
			}
		}

		// Read-only guarantee: isolated home remains empty.
		if ents, err := os.ReadDir(home); err != nil || len(ents) != 0 {
			t.Fatalf("plugin status --all mutated isolated home: ents=%v err=%v", ents, err)
		}
	})

	t.Run("MultipleHarnessesInstalled", func(t *testing.T) {
		isolateMain(t)
		t.Setenv("CODEX_HOME", "")
		t.Setenv("GROK_HOME", "")

		// Install claude-code (via read-only-checked local tree), antigravity, cursor, and codex.
		if _, err := ccplugin.InstallClaudeCode(ccplugin.InstallOptions{}); err != nil {
			t.Fatalf("InstallClaudeCode: %v", err)
		}
		for _, target := range []string{"antigravity", "cursor", "codex"} {
			var out, errBuf bytes.Buffer
			if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "install", target}); rc != 0 {
				t.Fatalf("plugin install %s rc=%d out=%q err=%q", target, rc, out.String(), errBuf.String())
			}
		}

		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--all", "--json"})
		if rc != 0 || errBuf.Len() != 0 {
			t.Fatalf("status --all --json rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
		var rep pluginStatusAllReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode json: %v (%q)", err, out.String())
		}
		wantInstalled := map[string]bool{
			"claude-code": true,
			"antigravity": true,
			"cursor":      true,
			"codex":       true,
			// On Windows the ChatGPT app reads Codex's config.toml.
			"chatgpt": runtime.GOOS == "windows",
		}
		for _, item := range rep.Harnesses {
			want := wantInstalled[item.Harness]
			if item.Installed != want {
				t.Fatalf("harness %s: installed=%t, want %t (config=%q)", item.Harness, item.Installed, want, item.ConfigPath)
			}
			if want && item.ConfigPath == "" {
				t.Fatalf("installed harness %s has empty config_path", item.Harness)
			}
		}

		// Table output reflects "yes" for installed and "no" for uninstalled.
		out.Reset()
		errBuf.Reset()
		rc = run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--all"})
		if rc != 0 {
			t.Fatalf("table status --all rc=%d err=%q", rc, errBuf.String())
		}
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n")[1:] {
			cols := strings.Fields(line)
			wantWord := "no"
			if wantInstalled[cols[0]] {
				wantWord = "yes"
			}
			if cols[1] != wantWord {
				t.Fatalf("table row %q: installed col=%q, want %q", line, cols[1], wantWord)
			}
		}
	})

	t.Run("FlagValidationAndHelp", func(t *testing.T) {
		isolateMain(t)
		badCases := [][]string{
			{"plugin", "status", "--all", "cursor"},
			{"plugin", "status", "--all", "--unknown"},
			{"plugin", "status", "--all", "--config", "/tmp/x"},
		}
		for _, args := range badCases {
			var out, errBuf bytes.Buffer
			if rc := run(cli.Streams{Out: &out, Err: &errBuf}, args); rc != 2 {
				t.Fatalf("%v expected rc=2, got %d out=%q err=%q", args, rc, out.String(), errBuf.String())
			}
		}
		var out, errBuf bytes.Buffer
		if rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{"plugin", "status", "--all", "--help"}); rc != 0 || !strings.HasPrefix(out.String(), "usage: ") {
			t.Fatalf("plugin status --all --help rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
	})
}
