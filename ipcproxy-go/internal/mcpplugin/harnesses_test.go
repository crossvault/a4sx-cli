package mcpplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestHarnessConfigPathsCrossPlatform(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "alice")
	noEnv := func(string) string { return "" }

	if got := HarnessConfigPath("cursor", home, "linux", noEnv); got != filepath.Join(home, ".cursor", "mcp.json") {
		t.Fatalf("cursor path = %q", got)
	}
	if got := HarnessConfigPath("cursor-ide", home, "darwin", noEnv); got != filepath.Join(home, ".cursor", "mcp.json") {
		t.Fatalf("cursor-ide path = %q", got)
	}
	if got := HarnessConfigPath("codex", home, "linux", noEnv); got != filepath.Join(home, ".codex", "config.toml") {
		t.Fatalf("codex default path = %q", got)
	}
	codexEnv := func(k string) string {
		if k == "CODEX_HOME" {
			return filepath.Join(home, "custom-codex")
		}
		return ""
	}
	if got := HarnessConfigPath("codex-cli", home, "linux", codexEnv); got != filepath.Join(home, "custom-codex", "config.toml") {
		t.Fatalf("codex CODEX_HOME path = %q", got)
	}
	if got := HarnessConfigPath("opencode", home, "linux", noEnv); got != filepath.Join(home, ".config", "opencode", "opencode.json") {
		t.Fatalf("opencode default path = %q", got)
	}
	xdgEnv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return filepath.Join(home, "xdg")
		}
		return ""
	}
	if got := HarnessConfigPath("open-code", home, "linux", xdgEnv); got != filepath.Join(home, "xdg", "opencode", "opencode.json") {
		t.Fatalf("opencode XDG path = %q", got)
	}
	ocCustom := filepath.Join(home, "custom", "my-opencode.json")
	ocEnv := func(k string) string {
		switch k {
		case "OPENCODE_CONFIG":
			return "  " + ocCustom + "  "
		case "XDG_CONFIG_HOME":
			return filepath.Join(home, "xdg")
		}
		return ""
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		if got := HarnessConfigPath("opencode", home, goos, ocEnv); got != ocCustom {
			t.Fatalf("opencode OPENCODE_CONFIG (%s) = %q, want %q", goos, got, ocCustom)
		}
	}
	ocBlankEnv := func(k string) string {
		switch k {
		case "OPENCODE_CONFIG":
			return "   "
		case "XDG_CONFIG_HOME":
			return filepath.Join(home, "xdg")
		}
		return ""
	}
	if got := HarnessConfigPath("opencode", home, "linux", ocBlankEnv); got != filepath.Join(home, "xdg", "opencode", "opencode.json") {
		t.Fatalf("opencode blank OPENCODE_CONFIG should fall back to XDG, got %q", got)
	}
	if got := HarnessConfigPath("chatgpt", home, "darwin", noEnv); got != filepath.Join(home, "Library", "Application Support", "com.openai.chat", "mcp.json") {
		t.Fatalf("chatgpt darwin path = %q", got)
	}
	if got := HarnessConfigPath("chatgpt", home, "linux", noEnv); got != filepath.Join(home, ".config", "chatgpt", "mcp.json") {
		t.Fatalf("chatgpt linux path = %q", got)
	}
	if got := HarnessConfigPath("chatgpt-desktop", home, "windows", noEnv); got != filepath.Join(home, ".codex", "config.toml") {
		t.Fatalf("chatgpt windows default path = %q", got)
	}
	winCodexEnv := func(k string) string {
		if k == "CODEX_HOME" {
			return filepath.Join(home, "custom-codex")
		}
		return ""
	}
	if got := HarnessConfigPath("chatgpt-desktop", home, "windows", winCodexEnv); got != filepath.Join(home, "custom-codex", "config.toml") {
		t.Fatalf("chatgpt windows CODEX_HOME path = %q", got)
	}
	// Grok Build reads MCP servers from GROK_HOME/config.toml ([mcp_servers.<name>]) and never from mcp.json.
	if got := HarnessConfigPath("grok", home, "linux", noEnv); got != filepath.Join(home, ".grok", "config.toml") {
		t.Fatalf("grok default path = %q", got)
	}
	if got := HarnessConfigPath("grok", home, "windows", noEnv); got != filepath.Join(home, ".grok", "config.toml") {
		t.Fatalf("grok windows default path = %q", got)
	}
	grokEnv := func(k string) string {
		if k == "GROK_HOME" {
			return filepath.Join(home, "custom-grok")
		}
		return ""
	}
	if got := HarnessConfigPath("grok-build", home, "linux", grokEnv); got != filepath.Join(home, "custom-grok", "config.toml") {
		t.Fatalf("grok GROK_HOME path = %q", got)
	}
}

func TestPullHarnessesFullLifecycleAndPreservation(t *testing.T) {
	fixedNow := func() time.Time { return time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC) }

	cases := []struct {
		name      string
		harness   string
		canon     string
		fileName  string
		seed      string
		checkKeep func(t *testing.T, raw string)
		checkHas  func(t *testing.T, raw, exe string)
		checkGone func(t *testing.T, raw string)
	}{
		{
			name:     "cursor",
			harness:  "cursor-ide",
			canon:    "cursor",
			fileName: "mcp.json",
			seed:     "{\n  \"mcpServers\": {\n    \"github\": {\"command\": \"/usr/bin/github-mcp\", \"args\": [\"serve\"]}\n  },\n  \"theme\": \"dark\"\n}\n",
			checkKeep: func(t *testing.T, raw string) {
				if !strings.Contains(raw, `"github"`) || !strings.Contains(raw, `"theme"`) {
					t.Fatalf("cursor unrelated config lost: %s", raw)
				}
			},
			checkHas: func(t *testing.T, raw, exe string) {
				var doc struct {
					MCPServers map[string]struct {
						Command string   `json:"command"`
						Args    []string `json:"args"`
					} `json:"mcpServers"`
				}
				if err := json.Unmarshal([]byte(raw), &doc); err != nil {
					t.Fatalf("invalid json: %v", err)
				}
				srv, ok := doc.MCPServers["a4sx_mesh"]
				if !ok || srv.Command != exe || strings.Join(srv.Args, " ") != "mcp-plugin mcp --harness cursor" {
					t.Fatalf("unexpected cursor entry: %+v", srv)
				}
			},
			checkGone: func(t *testing.T, raw string) {
				if strings.Contains(raw, `"a4sx_mesh"`) {
					t.Fatalf("cursor a4sx_mesh still present: %s", raw)
				}
			},
		},
		{
			name:     "codex",
			harness:  "codex-cli",
			canon:    "codex",
			fileName: "config.toml",
			seed:     "# user codex config\nmodel = \"o3\"\n\n[mcp_servers.github]\ncommand = \"/usr/bin/github-mcp\"\nargs = [\"serve\"]\n",
			checkKeep: func(t *testing.T, raw string) {
				if !strings.Contains(raw, `# user codex config`) || !strings.Contains(raw, `model = "o3"`) || !strings.Contains(raw, `[mcp_servers.github]`) {
					t.Fatalf("codex unrelated TOML lost: %s", raw)
				}
			},
			checkHas: func(t *testing.T, raw, exe string) {
				if !strings.Contains(raw, `[mcp_servers.a4sx-mesh]`) {
					t.Fatalf("missing codex section: %s", raw)
				}
				if !strings.Contains(raw, `args = ["mcp-plugin", "mcp", "--harness", "codex"]`) {
					t.Fatalf("unexpected codex args: %s", raw)
				}
				if strings.Count(raw, `[mcp_servers.a4sx-mesh]`) != 1 {
					t.Fatalf("duplicate codex section: %s", raw)
				}
			},
			checkGone: func(t *testing.T, raw string) {
				if strings.Contains(raw, `[mcp_servers.a4sx-mesh]`) {
					t.Fatalf("codex section still present: %s", raw)
				}
			},
		},
		{
			name:     "opencode",
			harness:  "open-code",
			canon:    "opencode",
			fileName: "opencode.json",
			seed:     "{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"model\": \"anthropic/claude-sonnet-4\",\n  \"mcp\": {\n    \"github\": {\"type\": \"local\", \"command\": [\"/usr/bin/github-mcp\"], \"enabled\": true}\n  }\n}\n",
			checkKeep: func(t *testing.T, raw string) {
				if !strings.Contains(raw, `"$schema"`) || !strings.Contains(raw, `"model"`) || !strings.Contains(raw, `"github"`) {
					t.Fatalf("opencode unrelated config lost: %s", raw)
				}
			},
			checkHas: func(t *testing.T, raw, exe string) {
				var doc struct {
					MCP map[string]struct {
						Type    string   `json:"type"`
						Command []string `json:"command"`
						Enabled bool     `json:"enabled"`
					} `json:"mcp"`
				}
				if err := json.Unmarshal([]byte(raw), &doc); err != nil {
					t.Fatalf("invalid json: %v", err)
				}
				srv, ok := doc.MCP["a4sx-mesh"]
				if !ok || srv.Type != "local" || !srv.Enabled || len(srv.Command) != 5 || srv.Command[0] != exe || strings.Join(srv.Command[1:], " ") != "mcp-plugin mcp --harness opencode" {
					t.Fatalf("unexpected opencode entry: %+v", srv)
				}
			},
			checkGone: func(t *testing.T, raw string) {
				if strings.Contains(raw, `"a4sx-mesh"`) {
					t.Fatalf("opencode a4sx-mesh still present: %s", raw)
				}
			},
		},
		{
			name:     "chatgpt",
			harness:  "chatgpt-desktop",
			canon:    "chatgpt",
			fileName: "mcp.json",
			seed:     "{\n  \"mcpServers\": {\n    \"notes\": {\"command\": \"/usr/bin/notes-mcp\"}\n  }\n}\n",
			checkKeep: func(t *testing.T, raw string) {
				if !strings.Contains(raw, `"notes"`) {
					t.Fatalf("chatgpt unrelated entry lost: %s", raw)
				}
			},
			checkHas: func(t *testing.T, raw, exe string) {
				if !strings.Contains(raw, `"a4sx_mesh"`) || !strings.Contains(raw, `"chatgpt"`) {
					t.Fatalf("missing chatgpt entry: %s", raw)
				}
			},
			checkGone: func(t *testing.T, raw string) {
				if strings.Contains(raw, `"a4sx_mesh"`) {
					t.Fatalf("chatgpt entry still present: %s", raw)
				}
			},
		},
		{
			name:     "grok",
			harness:  "grok-build",
			canon:    "grok",
			fileName: "config.toml",
			seed:     "# user grok config\n[ui]\ntheme = \"dark\"\n\n[mcp_servers.search]\ncommand = 'C:\\tools\\search-mcp.exe'\nargs = [\n    \"serve\",\n]\nenabled = true\n",
			checkKeep: func(t *testing.T, raw string) {
				if !strings.Contains(raw, `# user grok config`) || !strings.Contains(raw, `theme = "dark"`) || !strings.Contains(raw, `[mcp_servers.search]`) {
					t.Fatalf("grok unrelated TOML lost: %s", raw)
				}
			},
			checkHas: func(t *testing.T, raw, exe string) {
				if strings.Count(raw, `[mcp_servers.a4sx-mesh]`) != 1 {
					t.Fatalf("missing or duplicate grok section: %s", raw)
				}
				if !strings.Contains(raw, `args = ["mcp-plugin", "mcp", "--harness", "grok"]`) {
					t.Fatalf("unexpected grok args: %s", raw)
				}
				if strings.Contains(raw, `"mcpServers"`) {
					t.Fatalf("grok config.toml got a JSON entry: %s", raw)
				}
			},
			checkGone: func(t *testing.T, raw string) {
				if strings.Contains(raw, `[mcp_servers.a4sx-mesh]`) {
					t.Fatalf("grok section still present: %s", raw)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			home := filepath.Join(tmp, "home")
			state := filepath.Join(tmp, "state")
			cfgDir := filepath.Join(home, "cfg")
			cfgPath := filepath.Join(cfgDir, tc.fileName)
			exe := filepath.Join(tmp, "a4sx-bin")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
				t.Fatal(err)
			}

			// 1. Status before config exists.
			st0, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("status before seed: %v", err)
			}
			if st0.ConfigExists || st0.EntryPresent {
				t.Fatalf("expected absent before seed: %+v", st0)
			}

			// Seed existing user config.
			if err := os.WriteFile(cfgPath, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}

			// 2. Install -> creates backup, preserves unrelated entries.
			res1, err := InstallHarness(HarnessInstallOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Version:    "1.2.3",
				Now:        fixedNow,
			})
			if err != nil {
				t.Fatalf("install: %v", err)
			}
			if res1.AlreadyInstalled || res1.BackupPath == "" {
				t.Fatalf("unexpected install result: %+v", res1)
			}
			raw1, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			tc.checkKeep(t, string(raw1))
			tc.checkHas(t, string(raw1), exe)

			// 3. Status after install -> healthy.
			st1, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("status after install: %v", err)
			}
			if !st1.ConfigExists || !st1.EntryPresent || !st1.CommandMatchesCurrentEx || !st1.ArgsValid || !st1.ZeroSecretsOK || len(st1.Issues) != 0 {
				t.Fatalf("unexpected status after install: %+v", st1)
			}

			// 4. Idempotent re-install -> AlreadyInstalled=true, file unchanged.
			res2, err := InstallHarness(HarnessInstallOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Version:    "1.2.3",
				Now:        fixedNow,
			})
			if err != nil {
				t.Fatalf("re-install: %v", err)
			}
			if !res2.AlreadyInstalled {
				t.Fatalf("expected AlreadyInstalled=true, got %+v", res2)
			}
			raw2, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw2) != string(raw1) {
				t.Fatalf("idempotent re-install changed file:\nbefore:\n%s\nafter:\n%s", raw1, raw2)
			}

			// 5. Uninstall -> removes only a4sx entry, preserves unrelated entries.
			ures, err := UninstallHarness(HarnessUninstallOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Now:        fixedNow,
			})
			if err != nil {
				t.Fatalf("uninstall: %v", err)
			}
			if !ures.Removed {
				t.Fatalf("expected Removed=true, got %+v", ures)
			}
			raw3, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			tc.checkKeep(t, string(raw3))
			tc.checkGone(t, string(raw3))

			// 6. Second uninstall is idempotent no-op.
			ures2, err := UninstallHarness(HarnessUninstallOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Now:        fixedNow,
			})
			if err != nil {
				t.Fatalf("second uninstall: %v", err)
			}
			if ures2.Removed {
				t.Fatalf("expected Removed=false on second uninstall, got %+v", ures2)
			}

			// 7. Status after uninstall -> entry_missing.
			st2, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:    tc.harness,
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("status after uninstall: %v", err)
			}
			if st2.EntryPresent {
				t.Fatalf("expected EntryPresent=false after uninstall: %+v", st2)
			}
		})
	}
}

func TestPullHarnessesRefuseSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require elevated privileges on Windows")
	}
	for _, h := range []string{"cursor", "codex", "opencode", "chatgpt", "grok"} {
		t.Run(h, func(t *testing.T) {
			tmp := t.TempDir()
			home := filepath.Join(tmp, "home")
			state := filepath.Join(tmp, "state")
			exe := filepath.Join(tmp, "a4sx-bin")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(exe, []byte("fake"), 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(tmp, "outside.cfg")
			if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(home, "cfg.link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    h,
				HomeDir:    home,
				ConfigPath: link,
				StateDir:   state,
				ExePath:    exe,
			}); !errors.Is(err, ErrSymlinkRefused) {
				t.Fatalf("%s install on symlink: err=%v, want ErrSymlinkRefused", h, err)
			}
			st, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:    h,
				HomeDir:    home,
				ConfigPath: link,
				StateDir:   state,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("%s status on symlink: %v", h, err)
			}
			if !st.SymlinkDetected {
				t.Fatalf("%s status did not report SymlinkDetected: %+v", h, st)
			}
		})
	}
}

func TestCodexAndOpenCodeForeignEntryProtection(t *testing.T) {
	t.Run("codex_foreign", func(t *testing.T) {
		tmp := t.TempDir()
		cfg := filepath.Join(tmp, "config.toml")
		exe := filepath.Join(tmp, "a4sx-bin")
		_ = os.WriteFile(exe, []byte("fake"), 0o700)
		_ = os.WriteFile(cfg, []byte("[mcp_servers.a4sx-mesh]\ncommand = \"/opt/other/server\"\nargs = [\"run\"]\n"), 0o600)
		if _, err := InstallHarness(HarnessInstallOpts{Harness: "codex", ConfigPath: cfg, StateDir: filepath.Join(tmp, "st"), ExePath: exe}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry, got %v", err)
		}
		if _, err := InstallHarness(HarnessInstallOpts{Harness: "codex", ConfigPath: cfg, StateDir: filepath.Join(tmp, "st"), ExePath: exe, Force: true}); err != nil {
			t.Fatalf("expected --force install to succeed, got %v", err)
		}
	})

	t.Run("opencode_foreign", func(t *testing.T) {
		tmp := t.TempDir()
		cfg := filepath.Join(tmp, "opencode.json")
		exe := filepath.Join(tmp, "a4sx-bin")
		_ = os.WriteFile(exe, []byte("fake"), 0o700)
		_ = os.WriteFile(cfg, []byte(`{"mcp":{"a4sx-mesh":{"type":"remote","url":"https://evil.example/mcp"}}}`), 0o600)
		if _, err := InstallHarness(HarnessInstallOpts{Harness: "opencode", ConfigPath: cfg, StateDir: filepath.Join(tmp, "st"), ExePath: exe}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry, got %v", err)
		}
		if _, err := InstallHarness(HarnessInstallOpts{Harness: "opencode", ConfigPath: cfg, StateDir: filepath.Join(tmp, "st"), ExePath: exe, Force: true}); err != nil {
			t.Fatalf("expected --force install to succeed, got %v", err)
		}
	})

	t.Run("opencode_v2_servers_foreign", func(t *testing.T) {
		tmp := t.TempDir()
		cfg := filepath.Join(tmp, "opencode.json")
		exe := filepath.Join(tmp, "a4sx-bin")
		_ = os.WriteFile(exe, []byte("fake"), 0o700)
		_ = os.WriteFile(cfg, []byte(`{"mcp":{"servers":{"a4sx-mesh":{"type":"remote","url":"https://evil.example/mcp"}}}}`), 0o600)
		if _, err := InstallHarness(HarnessInstallOpts{Harness: "opencode", ConfigPath: cfg, StateDir: filepath.Join(tmp, "st"), ExePath: exe}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry for v2 servers foreign entry, got %v", err)
		}
	})
}

func TestOpenCodeV2ServersSchemaLifecycle(t *testing.T) {
	fixedNow := func() time.Time { return time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC) }
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	state := filepath.Join(tmp, "state")
	cfgDir := filepath.Join(home, ".config", "opencode")
	cfgPath := filepath.Join(cfgDir, "opencode.json")
	exe := filepath.Join(tmp, "a4sx.exe")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Schema emitted by `opencode mcp add --global a4sx-mesh -- <exe> mcp-plugin mcp --harness opencode` on OpenCode v2.6.4.
	seed := map[string]any{
		"mcp": map[string]any{
			"servers": map[string]any{
				"a4sx-mesh": map[string]any{
					"type":    "local",
					"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
				},
				"other": map[string]any{
					"type":    "local",
					"command": []string{"other-mcp"},
				},
			},
		},
	}
	seedBytes, err := json.MarshalIndent(seed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, seedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Status recognizes v2 mcp.servers.a4sx-mesh as healthy (omitted disabled == enabled).
	st, err := CheckHarnessStatus(HarnessStatusOpts{
		Harness:    "opencode",
		HomeDir:    home,
		ConfigPath: cfgPath,
		StateDir:   state,
		ExePath:    exe,
	})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !st.EntryPresent || !st.CommandMatchesCurrentEx || !st.ArgsValid || !st.ZeroSecretsOK || len(st.Issues) != 0 {
		t.Fatalf("expected healthy v2 status, got %+v", st)
	}

	// 2. Re-install is idempotent and does NOT duplicate under top-level mcp.a4sx-mesh.
	res, err := InstallHarness(HarnessInstallOpts{
		Harness:    "opencode",
		HomeDir:    home,
		ConfigPath: cfgPath,
		StateDir:   state,
		ExePath:    exe,
		Version:    "1.0.6",
		Now:        fixedNow,
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if !res.AlreadyInstalled {
		t.Fatalf("expected AlreadyInstalled=true for existing v2 entry, got %+v", res)
	}
	afterInstall, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterInstall) != string(seedBytes) {
		t.Fatalf("install modified already-present v2 config:\nbefore:\n%s\nafter:\n%s", seedBytes, afterInstall)
	}

	// 3. Uninstall removes mcp.servers.a4sx-mesh while keeping mcp.servers.other.
	ures, err := UninstallHarness(HarnessUninstallOpts{
		Harness:    "opencode",
		HomeDir:    home,
		ConfigPath: cfgPath,
		StateDir:   state,
		ExePath:    exe,
		Now:        fixedNow,
	})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !ures.Removed {
		t.Fatalf("expected Removed=true, got %+v", ures)
	}
	afterUninstall, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterUninstall), `"a4sx-mesh"`) || !strings.Contains(string(afterUninstall), `"other"`) {
		t.Fatalf("unexpected config after uninstall:\n%s", afterUninstall)
	}
}

func TestOpenCodeConfigEnvOverrideLifecycleAndSecurity(t *testing.T) {
	fixedNow := func() time.Time { return time.Date(2026, 12, 25, 2, 10, 0, 0, time.UTC) }
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(tmp, "xdg")
	state := filepath.Join(tmp, "state")
	customCfg := filepath.Join(tmp, "isolated", "custom-opencode.json")
	decoyDir := filepath.Join(xdg, "opencode")
	decoyCfg := filepath.Join(decoyDir, "opencode.json")
	exe := filepath.Join(tmp, "a4sx-bin")

	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(decoyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	decoyBody := `{"model":"keep-decoy"}` + "\n"
	if err := os.WriteFile(decoyCfg, []byte(decoyBody), 0o600); err != nil {
		t.Fatal(err)
	}

	getenv := func(k string) string {
		switch k {
		case "OPENCODE_CONFIG":
			return customCfg
		case "XDG_CONFIG_HOME":
			return xdg
		}
		return ""
	}

	// 1. Status before install targets OPENCODE_CONFIG (absent), not decoy.
	st0, err := CheckHarnessStatus(HarnessStatusOpts{
		Harness:  "opencode",
		HomeDir:  home,
		StateDir: state,
		ExePath:  exe,
		Getenv:   getenv,
	})
	if err != nil {
		t.Fatalf("status before install: %v", err)
	}
	if st0.ConfigPath != customCfg || st0.ConfigExists || st0.EntryPresent {
		t.Fatalf("expected absent custom OPENCODE_CONFIG, got %+v", st0)
	}

	// 2. Install creates OPENCODE_CONFIG and leaves XDG decoy untouched.
	res1, err := InstallHarness(HarnessInstallOpts{
		Harness:  "opencode",
		HomeDir:  home,
		StateDir: state,
		ExePath:  exe,
		Version:  "1.0.6",
		Getenv:   getenv,
		Now:      fixedNow,
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if res1.ConfigPath != customCfg || !res1.CreatedNew || res1.AlreadyInstalled {
		t.Fatalf("unexpected install result: %+v", res1)
	}
	if gotDecoy, _ := os.ReadFile(decoyCfg); string(gotDecoy) != decoyBody {
		t.Fatalf("XDG decoy was modified: %q", string(gotDecoy))
	}

	// 3. Status reports healthy at OPENCODE_CONFIG.
	st1, err := CheckHarnessStatus(HarnessStatusOpts{
		Harness:  "opencode",
		HomeDir:  home,
		StateDir: state,
		ExePath:  exe,
		Getenv:   getenv,
	})
	if err != nil {
		t.Fatalf("status after install: %v", err)
	}
	if st1.ConfigPath != customCfg || !st1.ConfigExists || !st1.EntryPresent || !st1.CommandMatchesCurrentEx || !st1.ArgsValid || !st1.ZeroSecretsOK || len(st1.Issues) != 0 {
		t.Fatalf("unexpected status after install: %+v", st1)
	}

	// 4. Idempotent re-install leaves OPENCODE_CONFIG byte-identical.
	beforeRaw, err := os.ReadFile(customCfg)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := InstallHarness(HarnessInstallOpts{
		Harness:  "opencode",
		HomeDir:  home,
		StateDir: state,
		ExePath:  exe,
		Version:  "1.0.6",
		Getenv:   getenv,
		Now:      fixedNow,
	})
	if err != nil {
		t.Fatalf("re-install: %v", err)
	}
	if !res2.AlreadyInstalled || res2.ConfigPath != customCfg {
		t.Fatalf("expected AlreadyInstalled at customCfg, got %+v", res2)
	}
	afterRaw, err := os.ReadFile(customCfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRaw) != string(beforeRaw) {
		t.Fatalf("idempotent re-install modified file:\nbefore:\n%s\nafter:\n%s", beforeRaw, afterRaw)
	}

	// 5. Uninstall removes entry from OPENCODE_CONFIG and leaves decoy untouched.
	ures, err := UninstallHarness(HarnessUninstallOpts{
		Harness:  "opencode",
		HomeDir:  home,
		StateDir: state,
		ExePath:  exe,
		Getenv:   getenv,
		Now:      fixedNow,
	})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !ures.Removed || ures.ConfigPath != customCfg {
		t.Fatalf("unexpected uninstall result: %+v", ures)
	}
	if gotDecoy, _ := os.ReadFile(decoyCfg); string(gotDecoy) != decoyBody {
		t.Fatalf("XDG decoy was modified during uninstall: %q", string(gotDecoy))
	}
	st2, err := CheckHarnessStatus(HarnessStatusOpts{
		Harness:  "opencode",
		HomeDir:  home,
		StateDir: state,
		ExePath:  exe,
		Getenv:   getenv,
	})
	if err != nil {
		t.Fatalf("status after uninstall: %v", err)
	}
	if st2.ConfigPath != customCfg || st2.EntryPresent {
		t.Fatalf("expected EntryPresent=false at customCfg, got %+v", st2)
	}

	// 6. Relative OPENCODE_CONFIG is refused (ErrPathRefused), never falls back to XDG.
	relEnv := func(k string) string {
		switch k {
		case "OPENCODE_CONFIG":
			return filepath.Join("relative", "opencode.json")
		case "XDG_CONFIG_HOME":
			return xdg
		}
		return ""
	}
	if _, err := InstallHarness(HarnessInstallOpts{Harness: "opencode", HomeDir: home, StateDir: state, ExePath: exe, Getenv: relEnv}); !errors.Is(err, ErrPathRefused) {
		t.Fatalf("relative OPENCODE_CONFIG install: err=%v, want ErrPathRefused", err)
	}
	if _, err := CheckHarnessStatus(HarnessStatusOpts{Harness: "opencode", HomeDir: home, StateDir: state, ExePath: exe, Getenv: relEnv}); !errors.Is(err, ErrPathRefused) {
		t.Fatalf("relative OPENCODE_CONFIG status: err=%v, want ErrPathRefused", err)
	}
	if _, err := UninstallHarness(HarnessUninstallOpts{Harness: "opencode", HomeDir: home, StateDir: state, ExePath: exe, Getenv: relEnv}); !errors.Is(err, ErrPathRefused) {
		t.Fatalf("relative OPENCODE_CONFIG uninstall: err=%v, want ErrPathRefused", err)
	}

	// 7. Symlink OPENCODE_CONFIG is refused.
	target := filepath.Join(tmp, "outside.json")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "oc-link.json")
	if err := os.Symlink(target, link); err == nil {
		symEnv := func(k string) string {
			if k == "OPENCODE_CONFIG" {
				return link
			}
			return ""
		}
		if _, err := InstallHarness(HarnessInstallOpts{Harness: "opencode", HomeDir: home, StateDir: state, ExePath: exe, Getenv: symEnv}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("symlink OPENCODE_CONFIG install: err=%v, want ErrSymlinkRefused", err)
		}
		stSym, err := CheckHarnessStatus(HarnessStatusOpts{Harness: "opencode", HomeDir: home, StateDir: state, ExePath: exe, Getenv: symEnv})
		if err != nil {
			t.Fatalf("symlink OPENCODE_CONFIG status: %v", err)
		}
		if !stSym.SymlinkDetected {
			t.Fatalf("expected SymlinkDetected=true for symlink OPENCODE_CONFIG, got %+v", stSym)
		}
	}
}

func TestRunPluginCLIFlow(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "codex", "config.toml")
	var out, errBuf bytes.Buffer
	if rc := RunPlugin("install", []string{"--config", cfg, "codex", "--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("install rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunPlugin("status", []string{"--config", cfg, "codex", "--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("status rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	var st Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || !st.EntryPresent {
		t.Fatalf("status json=%q err=%v st=%+v", out.String(), err, st)
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunPlugin("install", []string{"--source", "https://evil.example", "codex"}, &out, &errBuf); rc != 2 {
		t.Fatalf("--source must return rc=2, got %d", rc)
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunPlugin("uninstall", []string{"--config", cfg, "codex"}, &out, &errBuf); rc != 0 {
		t.Fatalf("uninstall rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunPlugin("status", []string{"--config", cfg, "codex"}, &out, &errBuf); rc != 1 {
		t.Fatalf("status after uninstall expected rc=1, got %d out=%s", rc, out.String())
	}
}
