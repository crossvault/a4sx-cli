package mcpplugin

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func stubOpenCodeMajor(t *testing.T, major int) {
	t.Helper()
	orig := detectOpenCodeMajorFunc
	detectOpenCodeMajorFunc = func() int { return major }
	t.Cleanup(func() { detectOpenCodeMajorFunc = orig })
}

func setupOpenCodeTestEnv(t *testing.T) (home, state, cfgPath, exe string, fixedNow func() time.Time) {
	t.Helper()
	tmp := t.TempDir()
	home = filepath.Join(tmp, "home")
	state = filepath.Join(tmp, "state")
	cfgDir := filepath.Join(home, ".config", "opencode")
	cfgPath = filepath.Join(cfgDir, "opencode.json")
	exe = filepath.Join(tmp, "a4sx-bin")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("fake-a4sx-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	fixedNow = func() time.Time { return time.Date(2026, 12, 25, 10, 30, 0, 0, time.UTC) }
	return home, state, cfgPath, exe, fixedNow
}

func readOpenCodeDoc(t *testing.T, cfgPath string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid json (%s): %v", string(raw), err)
	}
	return doc
}

func assertV2OnlyEntry(t *testing.T, doc map[string]any, exe string) {
	t.Helper()
	mcpObj, ok := doc["mcp"].(map[string]any)
	if !ok {
		t.Fatalf("missing mcp object in %#v", doc)
	}
	if _, hasFlat := mcpObj["a4sx-mesh"]; hasFlat {
		t.Fatalf("unexpected flat mcp.a4sx-mesh alongside mcp.servers: %#v", mcpObj)
	}
	servers, ok := mcpObj["servers"].(map[string]any)
	if !ok {
		t.Fatalf("missing mcp.servers object in %#v", mcpObj)
	}
	entry, ok := servers["a4sx-mesh"].(map[string]any)
	if !ok {
		t.Fatalf("missing mcp.servers.a4sx-mesh in %#v", servers)
	}
	if entry["type"] != "local" {
		t.Fatalf("v2 entry type = %#v, want local", entry["type"])
	}
	if disabled, hasDisabled := entry["disabled"]; hasDisabled && disabled != false {
		t.Fatalf("v2 entry disabled = %#v, want false or omitted", disabled)
	}
	cmdRaw, ok := entry["command"].([]any)
	if !ok {
		t.Fatalf("v2 entry command missing/invalid: %#v", entry["command"])
	}
	cmd := make([]string, len(cmdRaw))
	for i, item := range cmdRaw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("v2 entry command[%d] not string: %#v", i, item)
		}
		cmd[i] = s
	}
	wantCmd := []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"}
	if !slices.Equal(cmd, wantCmd) {
		t.Fatalf("v2 entry command = %v, want %v", cmd, wantCmd)
	}
}

func assertFlatOnlyEntry(t *testing.T, doc map[string]any, exe string) {
	t.Helper()
	mcpObj, ok := doc["mcp"].(map[string]any)
	if !ok {
		t.Fatalf("missing mcp object in %#v", doc)
	}
	if _, hasServers := mcpObj["servers"]; hasServers {
		t.Fatalf("unexpected mcp.servers in flat config: %#v", mcpObj)
	}
	entry, ok := mcpObj["a4sx-mesh"].(map[string]any)
	if !ok {
		t.Fatalf("missing flat mcp.a4sx-mesh in %#v", mcpObj)
	}
	if entry["type"] != "local" || entry["enabled"] != true {
		t.Fatalf("unexpected flat entry: %#v", entry)
	}
	cmdRaw, ok := entry["command"].([]any)
	if !ok {
		t.Fatalf("flat entry command missing/invalid: %#v", entry["command"])
	}
	cmd := make([]string, len(cmdRaw))
	for i, item := range cmdRaw {
		cmd[i] = item.(string)
	}
	wantCmd := []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"}
	if !slices.Equal(cmd, wantCmd) {
		t.Fatalf("flat entry command = %v, want %v", cmd, wantCmd)
	}
}

func assertOpenCodeHealthy(t *testing.T, home, cfgPath, state, exe string) {
	t.Helper()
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
	if !st.ConfigExists || !st.EntryPresent || !st.CommandMatchesCurrentEx || !st.ArgsValid || !st.ZeroSecretsOK || len(st.Issues) != 0 {
		t.Fatalf("expected healthy status, got %+v", st)
	}
}

func TestOpenCodeV2NoFileV1VsV2(t *testing.T) {
	for _, tc := range []struct {
		name   string
		major  int
		wantV2 bool
	}{
		{name: "unknown_stays_flat", major: 0, wantV2: false},
		{name: "v1_stays_flat", major: 1, wantV2: false},
		{name: "v2_writes_servers", major: 2, wantV2: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubOpenCodeMajor(t, tc.major)
			home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)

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
			if !res.CreatedNew || res.AlreadyInstalled {
				t.Fatalf("unexpected install result: %+v", res)
			}
			doc := readOpenCodeDoc(t, cfgPath)
			if tc.wantV2 {
				assertV2OnlyEntry(t, doc, exe)
			} else {
				assertFlatOnlyEntry(t, doc, exe)
			}
			assertOpenCodeHealthy(t, home, cfgPath, state, exe)

			// Re-install is idempotent and leaves file unchanged.
			before, _ := os.ReadFile(cfgPath)
			res2, err := InstallHarness(HarnessInstallOpts{
				Harness:    "opencode",
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Version:    "1.0.6",
				Now:        fixedNow,
			})
			if err != nil {
				t.Fatalf("re-install: %v", err)
			}
			if !res2.AlreadyInstalled {
				t.Fatalf("expected AlreadyInstalled=true, got %+v", res2)
			}
			after, _ := os.ReadFile(cfgPath)
			if string(after) != string(before) {
				t.Fatalf("idempotent re-install changed file:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

func TestOpenCodeV2FileWithoutMCP(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed string
	}{
		{name: "no_mcp_key", seed: `{"$schema":"https://opencode.ai/config.json","model":"m"}` + "\n"},
		{name: "null_mcp_key", seed: `{"mcp":null,"model":"m"}` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubOpenCodeMajor(t, 2)
			home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
			if err := os.WriteFile(cfgPath, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    "opencode",
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Version:    "1.0.6",
				Now:        fixedNow,
			}); err != nil {
				t.Fatalf("install: %v", err)
			}

			doc := readOpenCodeDoc(t, cfgPath)
			assertV2OnlyEntry(t, doc, exe)
			if doc["model"] != "m" {
				t.Fatalf("model key lost: %#v", doc)
			}
			assertOpenCodeHealthy(t, home, cfgPath, state, exe)
		})
	}
}

func TestOpenCodeV2EmptyServersContainerWithoutV2Detect(t *testing.T) {
	stubOpenCodeMajor(t, 0)
	home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
	if err := os.WriteFile(cfgPath, []byte(`{"mcp":{"servers":{}}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallHarness(HarnessInstallOpts{
		Harness:    "opencode",
		HomeDir:    home,
		ConfigPath: cfgPath,
		StateDir:   state,
		ExePath:    exe,
		Version:    "1.0.6",
		Now:        fixedNow,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}

	doc := readOpenCodeDoc(t, cfgPath)
	assertV2OnlyEntry(t, doc, exe)
	assertOpenCodeHealthy(t, home, cfgPath, state, exe)
}

func TestOpenCodeV2ExistingOtherServerWithoutV2Detect(t *testing.T) {
	stubOpenCodeMajor(t, 0)
	home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
	seed := `{"mcp":{"servers":{"other":{"type":"local","command":["other-mcp"]}}}}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallHarness(HarnessInstallOpts{
		Harness:    "opencode",
		HomeDir:    home,
		ConfigPath: cfgPath,
		StateDir:   state,
		ExePath:    exe,
		Version:    "1.0.6",
		Now:        fixedNow,
	}); err != nil {
		t.Fatalf("install: %v", err)
	}

	doc := readOpenCodeDoc(t, cfgPath)
	assertV2OnlyEntry(t, doc, exe)
	servers := doc["mcp"].(map[string]any)["servers"].(map[string]any)
	other, ok := servers["other"].(map[string]any)
	if !ok || other["type"] != "local" {
		t.Fatalf("mcp.servers.other was lost or corrupted: %#v", servers)
	}
	assertOpenCodeHealthy(t, home, cfgPath, state, exe)
}

func TestOpenCodeLegacyFlatOtherStaysFlat(t *testing.T) {
	for _, major := range []int{0, 1} {
		t.Run("major_"+string(rune('0'+major)), func(t *testing.T) {
			stubOpenCodeMajor(t, major)
			home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
			seed := `{"mcp":{"other":{"type":"local","command":["other-mcp"],"enabled":true}}}` + "\n"
			if err := os.WriteFile(cfgPath, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    "opencode",
				HomeDir:    home,
				ConfigPath: cfgPath,
				StateDir:   state,
				ExePath:    exe,
				Version:    "1.0.6",
				Now:        fixedNow,
			}); err != nil {
				t.Fatalf("install: %v", err)
			}

			doc := readOpenCodeDoc(t, cfgPath)
			assertFlatOnlyEntry(t, doc, exe)
			mcpObj := doc["mcp"].(map[string]any)
			if _, ok := mcpObj["other"].(map[string]any); !ok {
				t.Fatalf("flat mcp.other was lost: %#v", mcpObj)
			}
			assertOpenCodeHealthy(t, home, cfgPath, state, exe)
		})
	}
}

func TestOpenCodeV2UpgradeMovesFlatEntry(t *testing.T) {
	t.Run("by_v2_detect", func(t *testing.T) {
		stubOpenCodeMajor(t, 2)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"a4sx-mesh": map[string]any{
					"type":    "local",
					"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					"enabled": true,
				},
				"other": map[string]any{"type": "local", "command": []string{"other-mcp"}, "enabled": true},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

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
		if res.AlreadyInstalled {
			t.Fatalf("expected AlreadyInstalled=false when upgrading flat entry to v2")
		}
		doc := readOpenCodeDoc(t, cfgPath)
		assertV2OnlyEntry(t, doc, exe)
		if _, ok := doc["mcp"].(map[string]any)["other"].(map[string]any); !ok {
			t.Fatalf("flat mcp.other lost during upgrade: %#v", doc)
		}
		assertOpenCodeHealthy(t, home, cfgPath, state, exe)

		// Second install is idempotent.
		res2, err := InstallHarness(HarnessInstallOpts{
			Harness:    "opencode",
			HomeDir:    home,
			ConfigPath: cfgPath,
			StateDir:   state,
			ExePath:    exe,
			Version:    "1.0.6",
			Now:        fixedNow,
		})
		if err != nil {
			t.Fatalf("re-install: %v", err)
		}
		if !res2.AlreadyInstalled {
			t.Fatalf("expected AlreadyInstalled=true after migration, got %+v", res2)
		}
	})

	t.Run("moves_flat_when_servers_exists", func(t *testing.T) {
		stubOpenCodeMajor(t, 0)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"servers": map[string]any{
					"other": map[string]any{"type": "local", "command": []string{"other-mcp"}},
				},
				"a4sx-mesh": map[string]any{
					"type":    "local",
					"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					"enabled": true,
				},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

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
		if res.AlreadyInstalled {
			t.Fatalf("expected AlreadyInstalled=false when moving flat entry into mcp.servers")
		}
		doc := readOpenCodeDoc(t, cfgPath)
		assertV2OnlyEntry(t, doc, exe)
		servers := doc["mcp"].(map[string]any)["servers"].(map[string]any)
		if _, ok := servers["other"].(map[string]any); !ok {
			t.Fatalf("mcp.servers.other lost: %#v", servers)
		}
	})

	t.Run("deduplicates_when_both_v2_and_flat_exist", func(t *testing.T) {
		stubOpenCodeMajor(t, 0)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"servers": map[string]any{
					"a4sx-mesh": map[string]any{
						"type":     "local",
						"command":  []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
						"disabled": false,
					},
					"other": map[string]any{"type": "local", "command": []string{"other-mcp"}},
				},
				"a4sx-mesh": map[string]any{
					"type":    "local",
					"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					"enabled": true,
				},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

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
		if res.AlreadyInstalled {
			t.Fatalf("expected AlreadyInstalled=false when cleaning duplicate flat entry")
		}
		doc := readOpenCodeDoc(t, cfgPath)
		assertV2OnlyEntry(t, doc, exe)
		servers := doc["mcp"].(map[string]any)["servers"].(map[string]any)
		if _, ok := servers["other"].(map[string]any); !ok {
			t.Fatalf("mcp.servers.other lost: %#v", servers)
		}
	})

	t.Run("refuses_foreign_flat_when_upgrading", func(t *testing.T) {
		stubOpenCodeMajor(t, 2)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed := `{"mcp":{"a4sx-mesh":{"type":"remote","url":"https://evil.example/mcp"}}}` + "\n"
		if err := os.WriteFile(cfgPath, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := InstallHarness(HarnessInstallOpts{
			Harness:    "opencode",
			HomeDir:    home,
			ConfigPath: cfgPath,
			StateDir:   state,
			ExePath:    exe,
			Version:    "1.0.6",
			Now:        fixedNow,
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != seed {
			t.Fatalf("file modified on refused upgrade:\nbefore:\n%s\nafter:\n%s", seed, got)
		}
	})

	t.Run("refuses_foreign_flat_when_v2_also_present", func(t *testing.T) {
		stubOpenCodeMajor(t, 0)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"servers": map[string]any{
					"a4sx-mesh": map[string]any{
						"type":    "local",
						"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					},
				},
				"a4sx-mesh": map[string]any{
					"type": "remote",
					"url":  "https://evil.example/mcp",
				},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := InstallHarness(HarnessInstallOpts{
			Harness:    "opencode",
			HomeDir:    home,
			ConfigPath: cfgPath,
			StateDir:   state,
			ExePath:    exe,
			Version:    "1.0.6",
			Now:        fixedNow,
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != string(seed) {
			t.Fatalf("file modified on refused dedup:\nbefore:\n%s\nafter:\n%s", seed, got)
		}
	})
}

func TestOpenCodeUninstallRemovesBothForms(t *testing.T) {
	t.Run("removes_both_and_keeps_other", func(t *testing.T) {
		stubOpenCodeMajor(t, 0)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"servers": map[string]any{
					"a4sx-mesh": map[string]any{
						"type":     "local",
						"command":  []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
						"disabled": false,
					},
					"other": map[string]any{"type": "local", "command": []string{"other-mcp"}},
				},
				"a4sx-mesh": map[string]any{
					"type":    "local",
					"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					"enabled": true,
				},
				"other": map[string]any{"type": "local", "command": []string{"flat-other"}, "enabled": true},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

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
			t.Fatalf("expected Removed=true")
		}
		doc := readOpenCodeDoc(t, cfgPath)
		mcpObj := doc["mcp"].(map[string]any)
		if _, hasFlat := mcpObj["a4sx-mesh"]; hasFlat {
			t.Fatalf("flat mcp.a4sx-mesh still present after uninstall: %#v", mcpObj)
		}
		if _, hasFlatOther := mcpObj["other"].(map[string]any); !hasFlatOther {
			t.Fatalf("flat mcp.other lost after uninstall: %#v", mcpObj)
		}
		servers := mcpObj["servers"].(map[string]any)
		if _, hasV2 := servers["a4sx-mesh"]; hasV2 {
			t.Fatalf("v2 mcp.servers.a4sx-mesh still present after uninstall: %#v", servers)
		}
		if _, hasV2Other := servers["other"].(map[string]any); !hasV2Other {
			t.Fatalf("v2 mcp.servers.other lost after uninstall: %#v", servers)
		}
	})

	t.Run("removes_both_and_cleans_empty_containers", func(t *testing.T) {
		stubOpenCodeMajor(t, 0)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"servers": map[string]any{
					"a4sx-mesh": map[string]any{
						"type":    "local",
						"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					},
				},
				"a4sx-mesh": map[string]any{
					"type":    "local",
					"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					"enabled": true,
				},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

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
			t.Fatalf("expected Removed=true")
		}
		doc := readOpenCodeDoc(t, cfgPath)
		if _, hasMCP := doc["mcp"]; hasMCP {
			t.Fatalf("expected empty mcp container removed, got %#v", doc)
		}
	})

	t.Run("refuses_if_flat_duplicate_is_foreign", func(t *testing.T) {
		stubOpenCodeMajor(t, 0)
		home, state, cfgPath, exe, fixedNow := setupOpenCodeTestEnv(t)
		seed, err := json.MarshalIndent(map[string]any{
			"mcp": map[string]any{
				"servers": map[string]any{
					"a4sx-mesh": map[string]any{
						"type":    "local",
						"command": []string{exe, "mcp-plugin", "mcp", "--harness", "opencode"},
					},
				},
				"a4sx-mesh": map[string]any{
					"type": "remote",
					"url":  "https://evil.example/mcp",
				},
			},
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, seed, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := UninstallHarness(HarnessUninstallOpts{
			Harness:    "opencode",
			HomeDir:    home,
			ConfigPath: cfgPath,
			StateDir:   state,
			ExePath:    exe,
			Now:        fixedNow,
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry when duplicate flat entry is foreign, got %v", err)
		}
		got, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(seed) {
			t.Fatalf("file modified on refused uninstall:\nbefore:\n%s\nafter:\n%s", seed, got)
		}
	})
}

func TestParseOpenCodeMajorVersion(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"2.6.4", 2},
		{"opencode 2.6.4\n", 2},
		{"v2.0.0-beta.1", 2},
		{"\x1b[32m2.1.0\x1b[0m", 2},
		{"1.14.3", 1},
		{"0.9.1", 0},
		{"", 0},
		{"unknown", 0},
		{"banner without version\nopencode 2.3.4", 0},
	}
	for _, tc := range cases {
		if got := parseOpenCodeMajorVersion(tc.raw); got != tc.want {
			t.Errorf("parseOpenCodeMajorVersion(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}
