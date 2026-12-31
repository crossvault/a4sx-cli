package mcpplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsChatGPTSharesCodexTOMLAndMessages(t *testing.T) {
	const (
		msgFresh        = "The ChatGPT app for Windows and Codex use the same settings, so a4sx is now set up in both. Open a new chat to use it."
		msgAlready      = "The ChatGPT app for Windows and Codex use the same settings."
		msgDisconnect   = "The ChatGPT app for Windows and Codex use the same settings, so a4sx is now removed from both."
		codexSeedPrefix = "# top comment preserved byte-for-byte\nmodel = \"gpt-5\"\n\n# keep other server\n[mcp_servers.other]\ncommand = \"/usr/local/bin/other-mcp\"\nargs = [\"--flag\", \"1\"]\n"
	)

	makeFakeExe := func(t *testing.T, dir string) string {
		t.Helper()
		exe := filepath.Join(dir, "a4sx.exe")
		if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
			t.Fatal(err)
		}
		return exe
	}

	t.Run("install_codex_then_chatgpt_gives_one_entry_and_already_installed_sentence", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		stateDir := filepath.Join(tmp, "state")
		exe := makeFakeExe(t, tmp)
		cfgPath := filepath.Join(home, ".codex", "config.toml")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(codexSeedPrefix), 0o600); err != nil {
			t.Fatal(err)
		}
		noEnv := func(string) string { return "" }

		codexRes, err := InstallHarness(HarnessInstallOpts{
			Harness:  HarnessCodex,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			Version:  "1.0.6",
			GOOS:     "windows",
			Getenv:   noEnv,
		})
		if err != nil {
			t.Fatalf("install codex: %v", err)
		}
		if codexRes.AlreadyInstalled {
			t.Fatalf("expected fresh codex install, got AlreadyInstalled=true")
		}
		afterCodex, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(afterCodex, []byte(codexSeedPrefix)) {
			t.Fatalf("codex install altered seed prefix:\ngot:\n%s\nwant prefix:\n%s", string(afterCodex), codexSeedPrefix)
		}

		cgRes, err := InstallHarness(HarnessInstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			Version:  "1.0.6",
			GOOS:     "windows",
			Getenv:   noEnv,
		})
		if err != nil {
			t.Fatalf("install chatgpt after codex: %v", err)
		}
		if !cgRes.AlreadyInstalled {
			t.Fatalf("expected chatgpt install after codex to report AlreadyInstalled=true, got %+v", cgRes)
		}
		if cgRes.ConfigPath != cfgPath {
			t.Fatalf("chatgpt ConfigPath = %q, want %q", cgRes.ConfigPath, cfgPath)
		}
		afterChatGPT, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterCodex, afterChatGPT) {
			t.Fatalf("chatgpt already_installed modified config.toml:\nbefore:\n%s\nafter:\n%s", string(afterCodex), string(afterChatGPT))
		}
		if count := strings.Count(string(afterChatGPT), "[mcp_servers.a4sx-mesh]"); count != 1 {
			t.Fatalf("expected exactly 1 [mcp_servers.a4sx-mesh] entry, got %d:\n%s", count, string(afterChatGPT))
		}

		var out bytes.Buffer
		FormatInstallOutput(HarnessChatGPT, cgRes, false, &out)
		if !strings.Contains(out.String(), "already_installed") || !strings.Contains(out.String(), msgAlready) {
			t.Fatalf("unexpected chatgpt already_installed output:\n%s", out.String())
		}
		if strings.Contains(out.String(), msgFresh) {
			t.Fatalf("already_installed output must not contain fresh-install sentence:\n%s", out.String())
		}

		// status chatgpt and status codex must agree on Windows.
		stCodex, err := CheckHarnessStatus(HarnessStatusOpts{
			Harness:  HarnessCodex,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   noEnv,
		})
		if err != nil {
			t.Fatalf("status codex: %v", err)
		}
		stChatGPT, err := CheckHarnessStatus(HarnessStatusOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   noEnv,
		})
		if err != nil {
			t.Fatalf("status chatgpt: %v", err)
		}
		if stChatGPT.Harness != HarnessChatGPT {
			t.Fatalf("status chatgpt Harness = %q, want %q", stChatGPT.Harness, HarnessChatGPT)
		}
		if !stChatGPT.SharedWithCodex || stCodex.SharedWithCodex {
			t.Fatalf("status SharedWithCodex mismatch: chatgpt=%t (want true), codex=%t (want false)", stChatGPT.SharedWithCodex, stCodex.SharedWithCodex)
		}
		var statusBuf bytes.Buffer
		FormatStatusOutput(stChatGPT, true, &statusBuf)
		var decoded map[string]any
		if err := json.Unmarshal(statusBuf.Bytes(), &decoded); err != nil {
			t.Fatalf("decode FormatStatusOutput json: %v (%q)", err, statusBuf.String())
		}
		if decoded["shared_with_codex"] != true {
			t.Fatalf("status chatgpt --json missing shared_with_codex=true: %s", statusBuf.String())
		}
		if stChatGPT.ConfigPath != stCodex.ConfigPath ||
			stChatGPT.EntryPresent != stCodex.EntryPresent ||
			stChatGPT.ArgsValid != stCodex.ArgsValid ||
			stChatGPT.ZeroSecretsOK != stCodex.ZeroSecretsOK ||
			!stChatGPT.EntryPresent || !stChatGPT.ArgsValid || !stChatGPT.ZeroSecretsOK {
			t.Fatalf("status mismatch:\ncodex:   %+v\nchatgpt: %+v", stCodex, stChatGPT)
		}
	})

	t.Run("install_chatgpt_first_then_codex_and_uninstall_with_legacy_cleanup", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		stateDir := filepath.Join(tmp, "state")
		codexHome := filepath.Join(tmp, "custom-codex")
		appData := filepath.Join(tmp, "roaming")
		exe := makeFakeExe(t, tmp)

		cfgPath := filepath.Join(codexHome, "config.toml")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(codexSeedPrefix), 0o600); err != nil {
			t.Fatal(err)
		}

		// Seed an old legacy %APPDATA%\ChatGPT\mcp.json with an unrelated entry and an old a4sx_mesh entry.
		legacyPath := filepath.Join(appData, "ChatGPT", "mcp.json")
		if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
			t.Fatal(err)
		}
		legacyJSON := "{\n  \"mcpServers\": {\n    \"notes\": {\"command\": \"/usr/bin/notes\"},\n    \"a4sx_mesh\": {\"command\": " + "\"" + strings.ReplaceAll(exe, `\`, `\\`) + "\"" + ", \"args\": [\"mcp-plugin\", \"mcp\", \"--harness\", \"chatgpt\"]}\n  }\n}\n"
		if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		winEnv := func(k string) string {
			switch k {
			case "CODEX_HOME":
				return codexHome
			case "APPDATA":
				return appData
			default:
				return ""
			}
		}

		cgRes, err := InstallHarness(HarnessInstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			Version:  "1.0.6",
			GOOS:     "windows",
			Getenv:   winEnv,
		})
		if err != nil {
			t.Fatalf("install chatgpt: %v", err)
		}
		if cgRes.AlreadyInstalled {
			t.Fatalf("expected fresh chatgpt install, got AlreadyInstalled=true")
		}
		if cgRes.ConfigPath != cfgPath {
			t.Fatalf("chatgpt ConfigPath = %q, want %q", cgRes.ConfigPath, cfgPath)
		}
		var out bytes.Buffer
		FormatInstallOutput(HarnessChatGPT, cgRes, false, &out)
		if !strings.Contains(out.String(), msgFresh) {
			t.Fatalf("fresh chatgpt install missing expected sentence:\n%s", out.String())
		}

		afterChatGPT, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(afterChatGPT, []byte(codexSeedPrefix)) {
			t.Fatalf("chatgpt install altered seed prefix:\n%s", string(afterChatGPT))
		}
		if !strings.Contains(string(afterChatGPT), `"--harness", "codex"`) {
			t.Fatalf("chatgpt Windows entry should use --harness codex:\n%s", string(afterChatGPT))
		}

		// Installing codex next must see the exact same entry and change nothing.
		codexRes, err := InstallHarness(HarnessInstallOpts{
			Harness:  HarnessCodex,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			Version:  "1.0.6",
			GOOS:     "windows",
			Getenv:   winEnv,
		})
		if err != nil {
			t.Fatalf("install codex after chatgpt: %v", err)
		}
		if !codexRes.AlreadyInstalled {
			t.Fatalf("expected codex install after chatgpt to report AlreadyInstalled=true")
		}
		afterCodex, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterChatGPT, afterCodex) {
			t.Fatalf("codex install after chatgpt changed config.toml")
		}
		if count := strings.Count(string(afterCodex), "[mcp_servers.a4sx-mesh]"); count != 1 {
			t.Fatalf("expected exactly 1 entry, got %d", count)
		}

		// Uninstall chatgpt: removes config.toml entry, prints disconnected sentence, AND cleans legacy mcp.json.
		unRes, err := UninstallHarness(HarnessUninstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   winEnv,
		})
		if err != nil {
			t.Fatalf("uninstall chatgpt: %v", err)
		}
		if !unRes.Removed {
			t.Fatalf("expected chatgpt uninstall Removed=true, got %+v", unRes)
		}
		out.Reset()
		FormatUninstallOutput(HarnessChatGPT, unRes, false, &out)
		if !strings.Contains(out.String(), msgDisconnect) {
			t.Fatalf("uninstall chatgpt missing expected sentence:\n%s", out.String())
		}

		afterUninstall, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterUninstall) != codexSeedPrefix {
			t.Fatalf("config.toml after uninstall not byte-for-byte equal to seed:\ngot:\n%q\nwant:\n%q", string(afterUninstall), codexSeedPrefix)
		}

		legacyAfter, err := os.ReadFile(legacyPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(legacyAfter), `"a4sx_mesh"`) {
			t.Fatalf("legacy mcp.json still contains a4sx_mesh after uninstall:\n%s", string(legacyAfter))
		}
		if !strings.Contains(string(legacyAfter), `"notes"`) {
			t.Fatalf("legacy mcp.json lost unrelated entry:\n%s", string(legacyAfter))
		}

		// Both statuses now report not installed.
		for _, h := range []string{HarnessChatGPT, HarnessCodex} {
			st, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:  h,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exe,
				GOOS:     "windows",
				Getenv:   winEnv,
			})
			if err != nil {
				t.Fatalf("status %s after uninstall: %v", h, err)
			}
			if st.EntryPresent {
				t.Fatalf("status %s should be not installed after uninstall: %+v", h, st)
			}
		}

		// Uninstall again when legacy mcp.json does not exist must succeed without error.
		if err := os.Remove(legacyPath); err != nil {
			t.Fatal(err)
		}
		unAgain, err := UninstallHarness(HarnessUninstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   winEnv,
		})
		if err != nil {
			t.Fatalf("second uninstall without legacy file failed: %v", err)
		}
		if unAgain.Removed {
			t.Fatalf("second uninstall should report Removed=false")
		}
	})

	t.Run("macos_and_linux_chatgpt_stay_separate_json_without_windows_sentence", func(t *testing.T) {
		for _, tc := range []struct {
			goos     string
			wantTail string
		}{
			{"darwin", filepath.Join("Library", "Application Support", "com.openai.chat", "mcp.json")},
			{"linux", filepath.Join(".config", "chatgpt", "mcp.json")},
		} {
			t.Run(tc.goos, func(t *testing.T) {
				tmp := t.TempDir()
				home := filepath.Join(tmp, "home")
				stateDir := filepath.Join(tmp, "state")
				exe := makeFakeExe(t, tmp)
				noEnv := func(string) string { return "" }

				res, err := InstallHarness(HarnessInstallOpts{
					Harness:  HarnessChatGPT,
					HomeDir:  home,
					StateDir: stateDir,
					ExePath:  exe,
					Version:  "1.0.6",
					GOOS:     tc.goos,
					Getenv:   noEnv,
				})
				if err != nil {
					t.Fatalf("%s install chatgpt: %v", tc.goos, err)
				}
				wantPath := filepath.Join(home, tc.wantTail)
				if res.ConfigPath != wantPath {
					t.Fatalf("%s ConfigPath = %q, want %q", tc.goos, res.ConfigPath, wantPath)
				}
				var out bytes.Buffer
				FormatInstallOutput(HarnessChatGPT, res, false, &out)
				if strings.Contains(out.String(), "ChatGPT app for Windows") {
					t.Fatalf("%s install must not print Windows shared sentence:\n%s", tc.goos, out.String())
				}
				raw, err := os.ReadFile(wantPath)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(raw), `"a4sx_mesh"`) || !strings.Contains(string(raw), `"chatgpt"`) {
					t.Fatalf("%s chatgpt mcp.json missing expected JSON entry:\n%s", tc.goos, string(raw))
				}

				unRes, err := UninstallHarness(HarnessUninstallOpts{
					Harness:  HarnessChatGPT,
					HomeDir:  home,
					StateDir: stateDir,
					ExePath:  exe,
					GOOS:     tc.goos,
					Getenv:   noEnv,
				})
				if err != nil {
					t.Fatalf("%s uninstall chatgpt: %v", tc.goos, err)
				}
				out.Reset()
				FormatUninstallOutput(HarnessChatGPT, unRes, false, &out)
				if strings.Contains(out.String(), "ChatGPT app for Windows") {
					t.Fatalf("%s uninstall must not print Windows shared sentence:\n%s", tc.goos, out.String())
				}
			})
		}
	})
}

// A .json file named by hand must never get TOML lines.
func TestWindowsChatGPTExplicitJSONConfigStaysJSON(t *testing.T) {
	tmp := t.TempDir()
	exe := filepath.Join(tmp, "a4sx.exe")
	if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(tmp, "home", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("{\"mcpServers\": {\"notes\": {\"command\": \"notes\"}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noEnv := func(string) string { return "" }
	home, state := filepath.Join(tmp, "home"), filepath.Join(tmp, "state")
	res, err := InstallHarness(HarnessInstallOpts{Harness: HarnessChatGPT, HomeDir: home, ConfigPath: cfg, StateDir: state, ExePath: exe, Version: "1.0.6", GOOS: "windows", Getenv: noEnv})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || !strings.Contains(string(raw), `"a4sx_mesh"`) || !strings.Contains(string(raw), `"notes"`) || res.SharedWithCodex {
		t.Fatalf("shared=%t, config:\n%s", res.SharedWithCodex, raw)
	}
	if _, err := UninstallHarness(HarnessUninstallOpts{Harness: HarnessChatGPT, HomeDir: home, ConfigPath: cfg, StateDir: state, ExePath: exe, GOOS: "windows", Getenv: noEnv}); err != nil {
		t.Fatal(err)
	}
	if raw, err = os.ReadFile(cfg); err != nil || !json.Valid(raw) || strings.Contains(string(raw), "a4sx_mesh") || !strings.Contains(string(raw), `"notes"`) {
		t.Fatalf("after uninstall: err=%v config:\n%s", err, raw)
	}
}

func TestFormatOutputSharedWithCodexJSON(t *testing.T) {
	t.Run("install_shared_true", func(t *testing.T) {
		var buf bytes.Buffer
		FormatInstallOutput(HarnessChatGPT, InstallResult{ConfigPath: `C:\codex\config.toml`, SharedWithCodex: true}, true, &buf)
		var doc map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal: %v (%q)", err, buf.String())
		}
		if v, ok := doc["shared_with_codex"].(bool); !ok || !v {
			t.Fatalf("expected shared_with_codex=true, got %v", doc)
		}
	})
	t.Run("install_shared_false_omitted", func(t *testing.T) {
		var buf bytes.Buffer
		FormatInstallOutput(HarnessChatGPT, InstallResult{ConfigPath: `/tmp/mcp.json`, SharedWithCodex: false}, true, &buf)
		var doc map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal: %v (%q)", err, buf.String())
		}
		if _, exists := doc["shared_with_codex"]; exists {
			t.Fatalf("expected shared_with_codex omitted, got %v", doc)
		}
	})
	t.Run("uninstall_shared_true", func(t *testing.T) {
		var buf bytes.Buffer
		FormatUninstallOutput(HarnessChatGPT, UninstallResult{ConfigPath: `C:\codex\config.toml`, Removed: true, SharedWithCodex: true}, true, &buf)
		var doc map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal: %v (%q)", err, buf.String())
		}
		if v, ok := doc["shared_with_codex"].(bool); !ok || !v {
			t.Fatalf("expected shared_with_codex=true, got %v", doc)
		}
	})
	t.Run("uninstall_shared_false_omitted", func(t *testing.T) {
		var buf bytes.Buffer
		FormatUninstallOutput(HarnessChatGPT, UninstallResult{ConfigPath: `/tmp/mcp.json`, Removed: true, SharedWithCodex: false}, true, &buf)
		var doc map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal: %v (%q)", err, buf.String())
		}
		if _, exists := doc["shared_with_codex"]; exists {
			t.Fatalf("expected shared_with_codex omitted, got %v", doc)
		}
	})
}

func TestWindowsChatGPTUninstallPreValidatesLegacyBeforeCodex(t *testing.T) {
	cases := []struct {
		name       string
		legacyJSON string
	}{
		{
			name:       "malformed_legacy_json",
			legacyJSON: `{not valid json`,
		},
		{
			name:       "foreign_legacy_entry",
			legacyJSON: `{"mcpServers":{"a4sx_mesh":{"command":"/other/binary","args":["mcp"]}}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			home := filepath.Join(tmp, "home")
			appData := filepath.Join(tmp, "appdata")
			stateDir := filepath.Join(tmp, "state")
			exe := filepath.Join(tmp, "a4sx.exe")
			if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
				t.Fatal(err)
			}
			getenv := func(k string) string {
				if k == "APPDATA" {
					return appData
				}
				return ""
			}

			res, err := InstallHarness(HarnessInstallOpts{
				Harness:  HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exe,
				Version:  "1.0.6",
				GOOS:     "windows",
				Getenv:   getenv,
			})
			if err != nil {
				t.Fatalf("install chatgpt: %v", err)
			}
			codexPath := res.ConfigPath
			codexBefore, err := os.ReadFile(codexPath)
			if err != nil {
				t.Fatal(err)
			}
			codexManifestPath, _, err := ResolveManifestPath(stateDir, HarnessCodex)
			if err != nil {
				t.Fatal(err)
			}
			manifestBefore, err := os.ReadFile(codexManifestPath)
			if err != nil {
				t.Fatal(err)
			}

			legacyPath := legacyWindowsChatGPTConfigPath(home, getenv)
			if legacyPath == "" {
				t.Fatal("expected non-empty legacyWindowsChatGPTConfigPath")
			}
			if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(legacyPath, []byte(tc.legacyJSON), 0o600); err != nil {
				t.Fatal(err)
			}

			_, uerr := UninstallHarness(HarnessUninstallOpts{
				Harness:  HarnessChatGPT,
				HomeDir:  home,
				StateDir: stateDir,
				ExePath:  exe,
				GOOS:     "windows",
				Getenv:   getenv,
			})
			if uerr == nil {
				t.Fatalf("expected error from UninstallHarness with %s", tc.name)
			}
			if !strings.Contains(uerr.Error(), "nothing was changed") {
				t.Fatalf("expected pre-validation message, got: %v", uerr)
			}

			codexAfter, err := os.ReadFile(codexPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(codexBefore, codexAfter) {
				t.Fatalf("codex config.toml mutated despite legacy pre-validation error:\nbefore:\n%s\nafter:\n%s", codexBefore, codexAfter)
			}
			manifestAfter, err := os.ReadFile(codexManifestPath)
			if err != nil {
				t.Fatalf("expected codex manifest preserved, got err=%v", err)
			}
			if !bytes.Equal(manifestBefore, manifestAfter) {
				t.Fatalf("codex manifest mutated despite legacy pre-validation error")
			}
		})
	}
}
