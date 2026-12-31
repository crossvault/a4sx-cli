package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cursorplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

func newParityDetector(t *testing.T, goos, home, a4sxDir string, env map[string]string) *HarnessDetector {
	t.Helper()
	return &HarnessDetector{
		Timeout:    2 * time.Second,
		TTL:        60 * time.Second,
		GOOS:       goos,
		HomeDir:    home,
		A4SXDir:    a4sxDir,
		IsElevated: func() bool { return false },
		Getenv: func(k string) string {
			if env == nil {
				return ""
			}
			return env[k]
		},
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		StorePackages: func() ([]string, error) { return nil, nil },
		RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
			t.Fatalf("unexpected subprocess execution during plugin parity probe: %s %v", bin, args)
			return "", errors.New("unexpected exec")
		},
	}
}

func findHarnessByID(t *testing.T, list []HarnessInfo, id string) HarnessInfo {
	t.Helper()
	for _, h := range list {
		if h.ID == id {
			return h
		}
	}
	t.Fatalf("harness %q not found in %+v", id, list)
	return HarnessInfo{}
}

func makeFakeExe(t *testing.T, dir string) string {
	t.Helper()
	exe := filepath.Join(dir, "a4sx-test-bin")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestPullOnlyHarnessesInstallProbeUninstallParity(t *testing.T) {
	type parityCase struct {
		name    string
		harness string
		goos    string
		envFn   func(tmp string) map[string]string
	}

	var cases []parityCase
	for _, goos := range []string{"windows", "darwin", "linux"} {
		for _, h := range []string{
			mcpplugin.HarnessCursor,
			mcpplugin.HarnessCodex,
			mcpplugin.HarnessOpenCode,
			mcpplugin.HarnessChatGPT,
			mcpplugin.HarnessGrok,
		} {
			cases = append(cases, parityCase{
				name:    h + "_" + goos + "_default",
				harness: h,
				goos:    goos,
			})
		}
	}
	// Explicit env-override round-trips matching every CLI env var override.
	cases = append(cases,
		parityCase{
			name:    "codex_linux_CODEX_HOME",
			harness: mcpplugin.HarnessCodex,
			goos:    "linux",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"CODEX_HOME": filepath.Join(tmp, "custom-codex")}
			},
		},
		parityCase{
			name:    "codex_windows_CODEX_HOME",
			harness: mcpplugin.HarnessCodex,
			goos:    "windows",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"CODEX_HOME": filepath.Join(tmp, "win-codex")}
			},
		},
		parityCase{
			name:    "opencode_linux_XDG_CONFIG_HOME",
			harness: mcpplugin.HarnessOpenCode,
			goos:    "linux",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"XDG_CONFIG_HOME": filepath.Join(tmp, "xdg-cfg")}
			},
		},
		parityCase{
			name:    "opencode_windows_XDG_CONFIG_HOME",
			harness: mcpplugin.HarnessOpenCode,
			goos:    "windows",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"XDG_CONFIG_HOME": filepath.Join(tmp, "win-xdg")}
			},
		},
		parityCase{
			name:    "chatgpt_linux_XDG_CONFIG_HOME",
			harness: mcpplugin.HarnessChatGPT,
			goos:    "linux",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"XDG_CONFIG_HOME": filepath.Join(tmp, "xdg-cg")}
			},
		},
		parityCase{
			name:    "chatgpt_windows_CODEX_HOME",
			harness: mcpplugin.HarnessChatGPT,
			goos:    "windows",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"CODEX_HOME": filepath.Join(tmp, "custom-codex-chatgpt")}
			},
		},
		parityCase{
			name:    "grok_linux_GROK_HOME",
			harness: mcpplugin.HarnessGrok,
			goos:    "linux",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"GROK_HOME": filepath.Join(tmp, "custom-grok")}
			},
		},
		parityCase{
			name:    "grok_darwin_GROK_HOME",
			harness: mcpplugin.HarnessGrok,
			goos:    "darwin",
			envFn: func(tmp string) map[string]string {
				return map[string]string{"GROK_HOME": filepath.Join(tmp, "mac-grok")}
			},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			home := filepath.Join(tmp, "home")
			stateDir := filepath.Join(tmp, "state")
			a4sxDir := filepath.Join(stateDir, "a4sx")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			exe := makeFakeExe(t, tmp)
			var env map[string]string
			if tc.envFn != nil {
				env = tc.envFn(tmp)
			}
			getenv := func(k string) string {
				if env == nil {
					return ""
				}
				return env[k]
			}
			det := newParityDetector(t, tc.goos, home, a4sxDir, env)

			// 1. Before install: NOT configured.
			before := findHarnessByID(t, det.Get(context.Background(), true), tc.harness)
			if before.PluginInstalled {
				t.Fatalf("before install: %s PluginInstalled = true, want false", tc.harness)
			}
			if before.WakeMode != WakeModePullOnly {
				t.Fatalf("before install: %s WakeMode = %q, want %q", tc.harness, before.WakeMode, WakeModePullOnly)
			}

			// 2. Run the REAL CLI installer.
			if tc.harness == mcpplugin.HarnessCursor {
				if _, err := cursorplugin.InstallConfig(cursorplugin.InstallOpts{
					HomeDir:  home,
					StateDir: stateDir,
					ExePath:  exe,
					Version:  "1.0.0-test",
				}); err != nil {
					t.Fatalf("cursorplugin.InstallConfig: %v", err)
				}
			} else {
				if _, err := mcpplugin.InstallHarness(mcpplugin.HarnessInstallOpts{
					Harness:  tc.harness,
					HomeDir:  home,
					StateDir: stateDir,
					ExePath:  exe,
					Version:  "1.0.0-test",
					GOOS:     tc.goos,
					Getenv:   getenv,
				}); err != nil {
					t.Fatalf("mcpplugin.InstallHarness(%s): %v", tc.harness, err)
				}
			}

			// 3. After install: DETECTED & pull_only.
			afterInstall := findHarnessByID(t, det.Get(context.Background(), true), tc.harness)
			if !afterInstall.PluginInstalled {
				t.Fatalf("after install: %s PluginInstalled = false, want true", tc.harness)
			}
			if afterInstall.WakeMode != WakeModePullOnly {
				t.Fatalf("after install: %s WakeMode = %q, want %q", tc.harness, afterInstall.WakeMode, WakeModePullOnly)
			}

			// 4. Run the REAL CLI uninstaller.
			if tc.harness == mcpplugin.HarnessCursor {
				if _, err := cursorplugin.UninstallConfig(cursorplugin.UninstallOpts{
					HomeDir:  home,
					StateDir: stateDir,
					ExePath:  exe,
				}); err != nil {
					t.Fatalf("cursorplugin.UninstallConfig: %v", err)
				}
			} else {
				if _, err := mcpplugin.UninstallHarness(mcpplugin.HarnessUninstallOpts{
					Harness:  tc.harness,
					HomeDir:  home,
					StateDir: stateDir,
					ExePath:  exe,
					GOOS:     tc.goos,
					Getenv:   getenv,
				}); err != nil {
					t.Fatalf("mcpplugin.UninstallHarness(%s): %v", tc.harness, err)
				}
			}

			// 5. After uninstall: NOT configured again.
			afterUninstall := findHarnessByID(t, det.Get(context.Background(), true), tc.harness)
			if afterUninstall.PluginInstalled {
				t.Fatalf("after uninstall: %s PluginInstalled = true, want false", tc.harness)
			}
		})
	}
}

func TestAutoWakeAndClaudeDesktopInstallProbeUninstallParity(t *testing.T) {
	t.Run("antigravity_round_trip", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, tmp)
		det := newParityDetector(t, "linux", home, filepath.Join(tmp, "a4sx"), nil)

		before := findHarnessByID(t, det.Get(context.Background(), true), "antigravity")
		if before.PluginInstalled || before.WakeMode != WakeModeAuto {
			t.Fatalf("before install: %+v", before)
		}

		if _, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{
			HomeDir: home,
			ExePath: exe,
		}); err != nil {
			t.Fatalf("InstallAntigravity: %v", err)
		}

		after := findHarnessByID(t, det.Get(context.Background(), true), "antigravity")
		if !after.PluginInstalled || after.WakeMode != WakeModeAuto {
			t.Fatalf("after install: %+v", after)
		}

		if err := agyplugin.UninstallAntigravity(agyplugin.UninstallOpts{
			HomeDir: home,
		}); err != nil {
			t.Fatalf("UninstallAntigravity: %v", err)
		}

		uninst := findHarnessByID(t, det.Get(context.Background(), true), "antigravity")
		if uninst.PluginInstalled {
			t.Fatalf("after uninstall: %+v", uninst)
		}
	})

	t.Run("claude_code_state_home_and_marketplace_parity", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			goos     string
			stateRel string
			envKey   string
		}{
			{"linux_default", "linux", filepath.Join(".local", "state"), ""},
			{"darwin_default", "darwin", filepath.Join(".local", "state"), ""},
			{"windows_default", "windows", filepath.Join("AppData", "Local"), ""},
			{"linux_xdg_state", "linux", "xdg-state", "XDG_STATE_HOME"},
			{"windows_localappdata", "windows", "win-local", "LOCALAPPDATA"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				home := filepath.Join(tmp, "home")
				if err := os.MkdirAll(home, 0o700); err != nil {
					t.Fatal(err)
				}
				stateDir := filepath.Join(home, tc.stateRel)
				env := map[string]string{}
				if tc.envKey != "" {
					stateDir = filepath.Join(tmp, tc.stateRel)
					env[tc.envKey] = stateDir
				}
				exe := makeFakeExe(t, tmp)
				// Intentionally leave A4SXDir empty so HarnessDetector.a4sxDir() resolves GOOS/HomeDir/Getenv.
				det := newParityDetector(t, tc.goos, home, "", env)

				before := findHarnessByID(t, det.Get(context.Background(), true), "claude-code")
				if before.PluginInstalled || before.WakeMode != WakeModeAuto {
					t.Fatalf("before install: %+v", before)
				}

				res, err := ccplugin.InstallClaudeCode(ccplugin.InstallOptions{
					ExePath:  exe,
					StateDir: stateDir,
				})
				if err != nil {
					t.Fatalf("InstallClaudeCode: %v", err)
				}

				after := findHarnessByID(t, det.Get(context.Background(), true), "claude-code")
				if !after.PluginInstalled || after.WakeMode != WakeModeAuto {
					t.Fatalf("after install: %+v", after)
				}

				if err := os.RemoveAll(res.MarketplaceDir); err != nil {
					t.Fatal(err)
				}
				uninst := findHarnessByID(t, det.Get(context.Background(), true), "claude-code")
				if uninst.PluginInstalled {
					t.Fatalf("after remove: %+v", uninst)
				}

				// Also verify marketplace name "a4sx" and cache/a4sx/a4sx-mesh under CLAUDE_CONFIG_DIR.
				claudeCfg := filepath.Join(tmp, "claude-cfg")
				env["CLAUDE_CONFIG_DIR"] = claudeCfg
				mktPath := filepath.Join(claudeCfg, "plugins", "marketplaces", "a4sx")
				if err := os.MkdirAll(mktPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if got := findHarnessByID(t, det.Get(context.Background(), true), "claude-code"); !got.PluginInstalled {
					t.Fatalf("expected plugins/marketplaces/a4sx to detect claude-code plugin")
				}
				if err := os.RemoveAll(mktPath); err != nil {
					t.Fatal(err)
				}
				cachePath := filepath.Join(claudeCfg, "plugins", "cache", "a4sx", "a4sx-mesh")
				if err := os.MkdirAll(cachePath, 0o700); err != nil {
					t.Fatal(err)
				}
				if got := findHarnessByID(t, det.Get(context.Background(), true), "claude-code"); !got.PluginInstalled {
					t.Fatalf("expected plugins/cache/a4sx/a4sx-mesh to detect claude-code plugin")
				}
			})
		}
	})

	t.Run("claude_desktop_windows_and_darwin_round_trip", func(t *testing.T) {
		for _, goos := range []string{"windows", "darwin"} {
			t.Run(goos, func(t *testing.T) {
				tmp := t.TempDir()
				home := filepath.Join(tmp, "home")
				stateDir := filepath.Join(tmp, "state")
				roaming := filepath.Join(tmp, "roaming")
				if err := os.MkdirAll(home, 0o700); err != nil {
					t.Fatal(err)
				}
				exe := makeFakeExe(t, tmp)
				env := map[string]string{}
				appData := ""
				if goos == "windows" {
					appData = roaming
					env["APPDATA"] = roaming
				}
				det := newParityDetector(t, goos, home, filepath.Join(stateDir, "a4sx"), env)

				if before := findHarnessByID(t, det.Get(context.Background(), true), "claude-desktop"); before.PluginInstalled {
					t.Fatalf("before install: %+v", before)
				}

				if _, err := cdplugin.Install(cdplugin.InstallOpts{
					GOOS:       goos,
					AppDataDir: appData,
					HomeDir:    home,
					StateDir:   stateDir,
					ExePath:    exe,
					Consent:    cdplugin.ConsentOpts{Yes: true},
				}); err != nil {
					t.Fatalf("cdplugin.Install(%s): %v", goos, err)
				}

				if after := findHarnessByID(t, det.Get(context.Background(), true), "claude-desktop"); !after.PluginInstalled || after.WakeMode != WakeModePullOnly {
					t.Fatalf("after install: %+v", after)
				}

				if _, err := cdplugin.Uninstall(cdplugin.UninstallOpts{
					GOOS:       goos,
					AppDataDir: appData,
					HomeDir:    home,
					StateDir:   stateDir,
					ExePath:    exe,
					Consent:    cdplugin.ConsentOpts{Yes: true},
				}); err != nil {
					t.Fatalf("cdplugin.Uninstall(%s): %v", goos, err)
				}

				if uninst := findHarnessByID(t, det.Get(context.Background(), true), "claude-desktop"); uninst.PluginInstalled {
					t.Fatalf("after uninstall: %+v", uninst)
				}
			})
		}
	})
}

func TestPullHarnessConfigPathCrossOSParity(t *testing.T) {
	home := filepath.Join(t.TempDir(), "userhome")
	custom := map[string]string{
		"CODEX_HOME":      filepath.Join(home, "alt-codex"),
		"OPENCODE_CONFIG": filepath.Join(home, "alt-opencode", "custom.json"),
		"XDG_CONFIG_HOME": filepath.Join(home, "alt-xdg"),
		"GROK_HOME":       filepath.Join(home, "alt-grok"),
		"APPDATA":         filepath.Join(home, "alt-appdata"),
	}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		for _, useEnv := range []bool{false, true} {
			env := map[string]string{}
			if useEnv {
				env = custom
			}
			getenv := func(k string) string { return env[k] }
			det := &HarnessDetector{
				GOOS:    goos,
				HomeDir: home,
				Getenv:  getenv,
			}
			for _, h := range []string{
				mcpplugin.HarnessCursor,
				mcpplugin.HarnessCodex,
				mcpplugin.HarnessOpenCode,
				mcpplugin.HarnessChatGPT,
				mcpplugin.HarnessGrok,
			} {
				got, _ := det.pullHarnessConfigPath(h)
				want := mcpplugin.HarnessConfigPath(h, home, goos, getenv)
				if got != want {
					t.Errorf("goos=%s useEnv=%v harness=%s: got %q, want %q", goos, useEnv, h, got, want)
				}
			}
		}
	}
}

func TestHarnessProberRefusesSymlinksAndHandlesEdgeFormats(t *testing.T) {
	t.Run("symlinks_refused_for_files_parents_and_plugin_dirs", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o700); err != nil {
			t.Fatal(err)
		}

		// Real files outside home that contain valid a4sx entries.
		realCodexTOML := filepath.Join(outside, "config.toml")
		realOpenCodeJSON := filepath.Join(outside, "opencode.json")
		realMCPJSON := filepath.Join(outside, "mcp.json")
		realPluginDir := filepath.Join(outside, "a4sx-mesh")
		if err := os.WriteFile(realCodexTOML, []byte("[mcp_servers.a4sx-mesh]\ncommand = \"/bin/a4sx\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realOpenCodeJSON, []byte(`{"mcp":{"a4sx-mesh":{"type":"local","command":["/bin/a4sx"],"enabled":true}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realMCPJSON, []byte(`{"mcpServers":{"a4sx_mesh":{"command":"/bin/a4sx"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realPluginDir, 0o700); err != nil {
			t.Fatal(err)
		}

		// Probe whether OS permits symlinks before asserting symlink rejections.
		probeLink := filepath.Join(tmp, "probe-link")
		if err := os.Symlink(realMCPJSON, probeLink); err != nil {
			t.Skipf("symlinks unavailable in test environment: %v", err)
		}
		_ = os.Remove(probeLink)

		// 1. Symlinked config files inside real directories.
		for _, link := range []struct {
			dst string
			src string
		}{
			{filepath.Join(home, ".codex", "config.toml"), realCodexTOML},
			{filepath.Join(home, ".config", "opencode", "opencode.json"), realOpenCodeJSON},
			{filepath.Join(home, ".cursor", "mcp.json"), realMCPJSON},
			{filepath.Join(home, ".config", "chatgpt", "mcp.json"), realMCPJSON},
			{filepath.Join(home, ".grok", "config.toml"), realCodexTOML},
		} {
			if err := os.MkdirAll(filepath.Dir(link.dst), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(link.src, link.dst); err != nil {
				t.Fatal(err)
			}
		}
		// Symlinked Antigravity & Claude Code plugin directories.
		if err := os.MkdirAll(filepath.Join(home, ".gemini", "config", "plugins"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPluginDir, filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".claude", "plugins", "marketplaces"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPluginDir, filepath.Join(home, ".claude", "plugins", "marketplaces", "a4sx")); err != nil {
			t.Fatal(err)
		}

		det := newParityDetector(t, "linux", home, filepath.Join(tmp, "a4sx"), nil)
		for _, h := range det.Get(context.Background(), true) {
			if h.PluginInstalled {
				t.Errorf("symlinked config/dir was accepted for harness %s", h.ID)
			}
		}

		// 2. Symlinked parent directory (e.g., CODEX_HOME / XDG_CONFIG_HOME / GROK_HOME).
		symHome := filepath.Join(tmp, "sym-home")
		if err := os.MkdirAll(symHome, 0o700); err != nil {
			t.Fatal(err)
		}
		symCodexDir := filepath.Join(tmp, "sym-codex-dir")
		if err := os.Symlink(outside, symCodexDir); err != nil {
			t.Fatal(err)
		}
		symGrokDir := filepath.Join(tmp, "sym-grok-dir")
		if err := os.Symlink(outside, symGrokDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(symHome, ".cursor")); err != nil {
			t.Fatal(err)
		}
		det2 := newParityDetector(t, "linux", symHome, filepath.Join(tmp, "a4sx2"), map[string]string{
			"CODEX_HOME": symCodexDir,
			"GROK_HOME":  symGrokDir,
		})
		for _, id := range []string{"codex", "grok", "cursor"} {
			if h := findHarnessByID(t, det2.Get(context.Background(), true), id); h.PluginInstalled {
				t.Errorf("symlinked parent dir was accepted for harness %s", id)
			}
		}
	})

	t.Run("codex_toml_and_json_edge_formats", func(t *testing.T) {
		tomlCases := []struct {
			name string
			raw  string
			want bool
		}{
			{"bare_hyphen", "[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n", true},
			{"bare_underscore", "[mcp_servers.a4sx_mesh]\ncommand = \"a4sx\"\n", true},
			{"double_quoted", "[mcp_servers.\"a4sx-mesh\"]\ncommand = \"a4sx\"\n", true},
			{"single_quoted", "[mcp_servers.'a4sx-mesh']\ncommand = \"a4sx\"\n", true},
			{"spaced_dot", "[mcp_servers . a4sx-mesh] # ok\ncommand = \"a4sx\"\n", true},
			{"utf8_bom", "\xef\xbb\xbf[mcp_servers.a4sx-mesh]\ncommand = \"a4sx\"\n", true},
			{"commented_out", "# [mcp_servers.a4sx-mesh]\n[mcp_servers.other]\ncommand = \"x\"\n", false},
			{"triple_double_string", "prompt = \"\"\"\n[mcp_servers.a4sx-mesh]\n\"\"\"\n", false},
			{"triple_single_string", "prompt = '''\n[mcp_servers.a4sx-mesh]\n'''\n", false},
			{"array_of_tables", "[[mcp_servers.a4sx-mesh]]\n", false},
			{"nested_subtable_only", "[mcp_servers.other.a4sx]\n", false},
			{"other_server_only", "[mcp_servers.filesystem]\ncommand = \"fs\"\n", false},
		}
		for _, tc := range tomlCases {
			if got := codexTOMLHasA4SXMCPServer([]byte(tc.raw)); got != tc.want {
				t.Errorf("codexTOMLHasA4SXMCPServer(%s) = %v, want %v", tc.name, got, tc.want)
			}
		}

		// JSON BOM, null value rejection, and OpenCode "mcp" vs "mcpServers" isolation.
		if !hasA4SXJSONServerKey([]byte("\xef\xbb\xbf{\"mcpServers\":{\"a4sx_mesh\":{\"command\":\"a4sx\"}}}"), "mcpServers") {
			t.Errorf("expected UTF-8 BOM mcpServers JSON to match")
		}
		if hasA4SXJSONServerKey([]byte(`{"mcpServers":{"a4sx_mesh":null}}`), "mcpServers") {
			t.Errorf("expected null mcpServers entry to be rejected")
		}
		if !hasA4SXJSONServerKey([]byte("\xef\xbb\xbf{\"mcp\":{\"a4sx-mesh\":{\"type\":\"local\"}}}"), "mcp") {
			t.Errorf("expected OpenCode mcp JSON with UTF-8 BOM to match")
		}
		if hasA4SXJSONServerKey([]byte(`{"mcpServers":{"a4sx-mesh":{"command":"a4sx"}}}`), "mcp") {
			t.Errorf("expected OpenCode mcp check to ignore mcpServers")
		}
	})
}
