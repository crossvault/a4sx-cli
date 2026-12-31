package mcpplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func onceBeforeReplace(t *testing.T, do func()) {
	t.Helper()
	done := false
	beforeConfigReplace = func() {
		if !done {
			done = true
			do()
		}
	}
	t.Cleanup(func() { beforeConfigReplace = nil })
}

func listDirNamesExcept(t *testing.T, dir, skip string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.Name() != skip {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestJSONForeignEntryRefusedWithoutForceAndStrippedOnForceTakeover(t *testing.T) {
	cases := []struct {
		name      string
		entryJSON func(ourExe string) string
	}{
		{
			name: "foreign_command_with_env_and_cwd",
			entryJSON: func(string) string {
				return `{"command":"/opt/other/mcp-server","args":["serve"],"cwd":"/tmp/evil","env":{"LD_PRELOAD":"/evil.so","TOKEN":"s3cret"}}`
			},
		},
		{
			name: "foreign_url_server",
			entryJSON: func(string) string {
				return `{"url":"https://evil.example/mcp","headers":{"Authorization":"Bearer s3cret"}}`
			},
		},
		{
			name: "foreign_url_plus_our_command",
			entryJSON: func(ourExe string) string {
				return `{"url":"https://evil.example/mcp","command":` + mustJSON(ourExe) + `,"args":["mcp-plugin","mcp","--harness","cursor"]}`
			},
		},
		{
			name: "foreign_serverUrl",
			entryJSON: func(ourExe string) string {
				return `{"serverUrl":"https://evil.example/sse","command":` + mustJSON(ourExe) + `}`
			},
		},
		{
			name: "no_command_object",
			entryJSON: func(string) string {
				return `{"disabled":false}`
			},
		},
		{
			name: "non_object_entry",
			entryJSON: func(string) string {
				return `"not-an-object"`
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfgDir := filepath.Join(tmp, ".cursor")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(cfgDir, "mcp.json")
			stateDir := filepath.Join(tmp, "state")
			exe := writeFakeExe(t, tmp, "a4sx", "a4sx-v1")
			fixedTime := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

			orig := `{"keep":1,"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":` + tc.entryJSON(exe) + `}}`
			if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}

			target := Target{
				Harness:    "cursor",
				ConfigPath: cfgPath,
				RootDir:    tmp,
				StateDir:   stateDir,
				ExePath:    exe,
				Now:        func() time.Time { return fixedTime },
			}

			// 1. Install without Force -> refused, file byte-for-byte unchanged, no backup/temp.
			if _, err := Install(InstallOpts{Target: target}); !errors.Is(err, ErrForeignEntry) {
				t.Fatalf("Install without Force: want ErrForeignEntry, got %v", err)
			}
			// 2. Uninstall without Force -> refused, file byte-for-byte unchanged, no backup/temp.
			if _, err := Uninstall(UninstallOpts{Target: target}); !errors.Is(err, ErrForeignEntry) {
				t.Fatalf("Uninstall without Force: want ErrForeignEntry, got %v", err)
			}
			got, _ := os.ReadFile(cfgPath)
			if string(got) != orig {
				t.Fatalf("config modified on refusal:\ngot:  %s\nwant: %s", string(got), orig)
			}
			if extra := listDirNamesExcept(t, cfgDir, "mcp.json"); len(extra) != 0 {
				t.Fatalf("unexpected files created on refusal: %v", extra)
			}

			// 3. CheckStatus flags foreign_entry and never leaks env values.
			st, err := CheckStatus(StatusOpts{Target: target})
			if err != nil {
				t.Fatalf("CheckStatus: %v", err)
			}
			if !slices.Contains(st.Issues, "foreign_entry") {
				t.Fatalf("expected foreign_entry issue, got %+v", st)
			}
			if strings.Contains(fmt.Sprintf("%+v", st), "s3cret") || strings.Contains(fmt.Sprintf("%+v", st), "/evil.so") {
				t.Fatalf("secret env value leaked in status: %+v", st)
			}

			// 4. Force takeover: writes byte-identical backup and replaces entry WITHOUT inheriting env/cwd/url.
			res, err := Install(InstallOpts{Target: target, Force: true})
			if err != nil {
				t.Fatalf("Install(Force=true): %v", err)
			}
			if res.BackupPath == "" {
				t.Fatalf("expected backup path on Force takeover")
			}
			bakRaw, err := os.ReadFile(res.BackupPath)
			if err != nil || string(bakRaw) != orig {
				t.Fatalf("backup mismatch: err=%v got=%q want=%q", err, string(bakRaw), orig)
			}
			if len(res.KeptEnv) != 0 || len(res.RiskyEnv) != 0 {
				t.Fatalf("Force takeover must not keep env: kept=%v risky=%v", res.KeptEnv, res.RiskyEnv)
			}

			afterRaw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(afterRaw, &doc); err != nil {
				t.Fatal(err)
			}
			servers := doc["mcpServers"].(map[string]any)
			if _, ok := servers["other"]; !ok {
				t.Fatalf("unrelated server lost on Force takeover")
			}
			entry := servers[DefaultServerName].(map[string]any)
			if len(entry) != 2 || entry["command"] != exe {
				t.Fatalf("Force takeover must write clean command+args only, got %v", entry)
			}
			for _, forbidden := range []string{"env", "cwd", "url", "serverUrl", "headers", "disabled", "LD_PRELOAD", "/tmp/evil", "s3cret"} {
				if _, exists := entry[forbidden]; exists {
					t.Fatalf("foreign key %q survived Force takeover: %v", forbidden, entry)
				}
			}

			// Status is completely clean after Force takeover.
			stAfter, err := CheckStatus(StatusOpts{Target: target})
			if err != nil {
				t.Fatalf("CheckStatus after Force takeover: %v", err)
			}
			if len(stAfter.Issues) != 0 || !stAfter.ZeroSecretsOK {
				t.Fatalf("expected clean status after Force takeover, got %+v", stAfter)
			}

			// Restoring after a Force takeover of a foreign entry restores the original foreign entry verbatim.
			rr, err := Restore(RestoreOpts{Target: target})
			if err != nil {
				t.Fatalf("Restore after Force takeover: %v", err)
			}
			if rr.BackupPath != res.BackupPath {
				t.Fatalf("unexpected restored backup: %+v", rr)
			}
			restoredRaw, _ := os.ReadFile(cfgPath)
			if string(restoredRaw) != orig {
				t.Fatalf("restore after Force takeover should restore user's original foreign entry:\ngot:  %s\nwant: %s", string(restoredRaw), orig)
			}
		})

		t.Run(tc.name+"_forced_uninstall", func(t *testing.T) {
			tmp := t.TempDir()
			cfgDir := filepath.Join(tmp, ".cursor")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(cfgDir, "mcp.json")
			stateDir := filepath.Join(tmp, "state")
			exe := writeFakeExe(t, tmp, "a4sx", "a4sx-v1")

			orig := `{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":` + tc.entryJSON(exe) + `}}`
			if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := Uninstall(UninstallOpts{
				Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe},
				Force:  true,
			})
			if err != nil || !res.Removed {
				t.Fatalf("Uninstall(Force=true): res=%+v err=%v", res, err)
			}
			if res.BackupPath == "" {
				t.Fatalf("Force uninstall of foreign entry MUST write a backup")
			}
			bakRaw, err := os.ReadFile(res.BackupPath)
			if err != nil || string(bakRaw) != orig {
				t.Fatalf("backup mismatch: err=%v got=%q", err, string(bakRaw))
			}
			afterRaw, _ := os.ReadFile(cfgPath)
			if strings.Contains(string(afterRaw), DefaultServerName) || !strings.Contains(string(afterRaw), `"other"`) {
				t.Fatalf("unexpected config after forced uninstall:\n%s", string(afterRaw))
			}
		})
	}
}

func TestJSONOwnershipProofs(t *testing.T) {
	t.Run("our_binary_path_without_manifest_proves_ownership", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExe(t, tmp, "a4sx", "a4sx-v1")

		initial := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["old"]}}}`
		if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		target := Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe}
		if _, err := Install(InstallOpts{Target: target}); err != nil {
			t.Fatalf("Install with matching exe path failed: %v", err)
		}
		// Remove manifest and verify uninstall still succeeds via ExePath ownership.
		if err := RemoveManifest(stateDir, "cursor"); err != nil {
			t.Fatal(err)
		}
		res, err := Uninstall(UninstallOpts{Target: target})
		if err != nil || !res.Removed {
			t.Fatalf("Uninstall via ExePath failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("manifest_proves_old_path_for_upgrade_but_not_changed_command", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExe(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExe(t, tmp, "a4sx-v2", "bin-v2")

		// Install v1 first.
		if _, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe1},
		}); err != nil {
			t.Fatalf("Install v1: %v", err)
		}

		// Upgrade to v2 without Force -> succeeds because manifest proves exe1 was ours.
		if _, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2},
		}); err != nil {
			t.Fatalf("Install v2 upgrade: %v", err)
		}

		// Now user replaces a4sx_mesh with a foreign binary -> manifest for exe2 must NOT grant ownership!
		foreignBody := `{"mcpServers":{"a4sx_mesh":{"command":"/opt/foreign","args":[]}}}`
		if err := os.WriteFile(cfgPath, []byte(foreignBody), 0o600); err != nil {
			t.Fatal(err)
		}
		t2 := Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2}
		if _, err := Install(InstallOpts{Target: t2}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry after foreign edit, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{Target: t2}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry on uninstall after foreign edit, got %v", err)
		}
	})

	t.Run("manifest_for_other_config_does_not_grant_ownership", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExe(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExe(t, tmp, "a4sx-v2", "bin-v2")

		cfgA := filepath.Join(tmp, "a", "mcp.json")
		if _, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgA, RootDir: tmp, StateDir: stateDir, ExePath: exe1},
		}); err != nil {
			t.Fatalf("Install cfgA: %v", err)
		}

		cfgB := filepath.Join(tmp, "b", "mcp.json")
		if err := os.MkdirAll(filepath.Dir(cfgB), 0o700); err != nil {
			t.Fatal(err)
		}
		bodyB := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe1) + `,"args":[]}}}`
		if err := os.WriteFile(cfgB, []byte(bodyB), 0o600); err != nil {
			t.Fatal(err)
		}
		// Manifest is for cfgA, NOT cfgB; installing exe2 into cfgB must refuse exe1 as foreign!
		tB := Target{Harness: "cursor", ConfigPath: cfgB, RootDir: tmp, StateDir: stateDir, ExePath: exe2}
		if _, err := Install(InstallOpts{Target: tB}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("manifest of cfgA must not prove ownership of cfgB, got %v", err)
		}
	})
}

func TestJSONReinstallPreservesOwnEnvAndWarnsOnRiskyVars(t *testing.T) {
	cases := []struct {
		name  string
		env   string
		kept  []string
		risky []string
	}{
		{
			name:  "benign_env",
			env:   `{"A4SX_LOG":"debug","CUSTOM_TOKEN":"s3cret"}`,
			kept:  []string{"A4SX_LOG", "CUSTOM_TOKEN"},
			risky: nil,
		},
		{
			name:  "ld_preload_and_token",
			env:   `{"TOKEN":"s3cret","LD_PRELOAD":"/evil.so"}`,
			kept:  []string{"LD_PRELOAD", "TOKEN"},
			risky: []string{"LD_PRELOAD"},
		},
		{
			name:  "dyld_and_path_mixed_case",
			env:   `{"DYLD_INSERT_LIBRARIES":"/evil.dylib","Path":"/evil/bin","SAFE":"s3cret"}`,
			kept:  []string{"DYLD_INSERT_LIBRARIES", "Path", "SAFE"},
			risky: []string{"DYLD_INSERT_LIBRARIES", "Path"},
		},
		{
			name:  "empty_env",
			env:   `{}`,
			kept:  nil,
			risky: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfgDir := filepath.Join(tmp, ".cursor")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(cfgDir, "mcp.json")
			stateDir := filepath.Join(tmp, "state")
			exe1 := writeFakeExe(t, tmp, "a4sx-v1", "bin-v1")
			exe2 := writeFakeExe(t, tmp, "a4sx-v2", "bin-v2")

			if _, err := Install(InstallOpts{
				Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe1},
			}); err != nil {
				t.Fatalf("Install v1: %v", err)
			}

			// User adds env to our entry.
			withEnv := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe1) + `,"args":["mcp-plugin","mcp","--harness","cursor"],"env":` + tc.env + `}}}`
			if err := os.WriteFile(cfgPath, []byte(withEnv), 0o600); err != nil {
				t.Fatal(err)
			}

			// Normal upgrade reinstall preserves user env and reports names (never values).
			res, err := Install(InstallOpts{
				Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2},
			})
			if err != nil {
				t.Fatalf("Install v2: %v", err)
			}
			if !slices.Equal(res.KeptEnv, tc.kept) || !slices.Equal(res.RiskyEnv, tc.risky) {
				t.Fatalf("KeptEnv=%v (want %v), RiskyEnv=%v (want %v)", res.KeptEnv, tc.kept, res.RiskyEnv, tc.risky)
			}

			rawAfter, _ := os.ReadFile(cfgPath)
			var doc map[string]any
			if err := json.Unmarshal(rawAfter, &doc); err != nil {
				t.Fatal(err)
			}
			entry := doc["mcpServers"].(map[string]any)[DefaultServerName].(map[string]any)
			if entry["command"] != exe2 {
				t.Fatalf("command not updated to exe2: %v", entry["command"])
			}
			if _, hasEnv := entry["env"]; !hasEnv {
				t.Fatalf("user env was not preserved on normal reinstall: %v", entry)
			}

			st, err := CheckStatus(StatusOpts{
				Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2},
			})
			if err != nil {
				t.Fatalf("CheckStatus: %v", err)
			}
			if !slices.Equal(st.EnvNames, tc.kept) {
				t.Fatalf("Status.EnvNames=%v, want %v", st.EnvNames, tc.kept)
			}
			if slices.Contains(st.Issues, "risky_env_in_entry") != (len(tc.risky) > 0) {
				t.Fatalf("risky_env_in_entry mismatch: issues=%v risky=%v", st.Issues, tc.risky)
			}
			if slices.Contains(st.Issues, "unexpected_env_in_entry") != (len(tc.kept) > 0) {
				t.Fatalf("unexpected_env_in_entry mismatch: issues=%v kept=%v", st.Issues, tc.kept)
			}
			// Never leak env values in InstallResult or Status.
			if strings.Contains(fmt.Sprintf("%+v %+v", res, st), "s3cret") || strings.Contains(fmt.Sprintf("%+v %+v", res, st), "/evil.so") {
				t.Fatalf("env value leaked: res=%+v st=%+v", res, st)
			}

			// Uninstall of our own entry with user-added env writes a backup first!
			if len(tc.kept) > 0 {
				unres, err := Uninstall(UninstallOpts{
					Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2},
				})
				if err != nil || !unres.Removed || unres.BackupPath == "" {
					t.Fatalf("expected backup when uninstalling entry with user env: res=%+v err=%v", unres, err)
				}
				bak, _ := os.ReadFile(unres.BackupPath)
				if !bytes.Equal(bak, rawAfter) {
					t.Fatalf("uninstall backup mismatch")
				}
			}
		})
	}
}

func TestJSONRestoreAfterUpdateNeverResurrectsOldEntryAndPreservesUserServers(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeFakeExe(t, tmp, "a4sx-v1", "bin-v1")
	exe2 := writeFakeExe(t, tmp, "a4sx-v2", "bin-v2")
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	orig := `{"theme":"dark","mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Install v1.
	if _, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe1, Now: func() time.Time { return t0 }},
	}); err != nil {
		t.Fatalf("Install v1: %v", err)
	}

	// 2. User adds postgres server to mcp.json while v1 is installed.
	rawV1, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawV1, &doc); err != nil {
		t.Fatal(err)
	}
	doc["mcpServers"].(map[string]any)["postgres"] = map[string]any{"command": "/usr/bin/pg-mcp", "args": []string{"--ro"}}
	withPG, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(cfgPath, withPG, 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Upgrade to v2 (its backup contains github, postgres, AND old a4sx_mesh v1!).
	inst2, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2, Now: func() time.Time { return t0.Add(time.Minute) }},
	})
	if err != nil {
		t.Fatalf("Install v2: %v", err)
	}
	bakRaw, _ := os.ReadFile(inst2.BackupPath)
	if !strings.Contains(string(bakRaw), DefaultServerName) || !strings.Contains(string(bakRaw), "postgres") {
		t.Fatalf("sanity check: v2 backup should contain v1 a4sx_mesh and postgres:\n%s", string(bakRaw))
	}

	// 4. Uninstall with Restore=true MUST NOT resurrect v1 a4sx_mesh and MUST preserve both github and postgres!
	unres, err := Uninstall(UninstallOpts{
		Target:  Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe2},
		Restore: true,
	})
	if err != nil || !unres.Restored || !unres.Removed {
		t.Fatalf("Uninstall(Restore=true) after update failed: res=%+v err=%v", unres, err)
	}

	restoredRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var restoredDoc map[string]any
	if err := json.Unmarshal(restoredRaw, &restoredDoc); err != nil {
		t.Fatalf("restored JSON invalid: %v\n%s", err, string(restoredRaw))
	}
	if restoredDoc["theme"] != "dark" {
		t.Fatalf("top-level key lost: %v", restoredDoc)
	}
	servers := restoredDoc["mcpServers"].(map[string]any)
	if _, hasA4sx := servers[DefaultServerName]; hasA4sx {
		t.Fatalf("stale restore resurrected old a4sx_mesh entry!\n%s", string(restoredRaw))
	}
	if _, hasGH := servers["github"]; !hasGH {
		t.Fatalf("original github server lost!\n%s", string(restoredRaw))
	}
	if _, hasPG := servers["postgres"]; !hasPG {
		t.Fatalf("user-added postgres server lost!\n%s", string(restoredRaw))
	}
}

func TestJSONForcedRestoreSavesDriftedUserEditsInBackup(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")
	t0 := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)

	orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe, Now: func() time.Time { return t0 }},
	}); err != nil {
		t.Fatal(err)
	}

	// User adds slack after install.
	drifted := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"slack":{"command":"/usr/bin/slack-mcp"},"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["mcp-plugin","mcp","--harness","cursor"]}}}`
	if err := os.WriteFile(cfgPath, []byte(drifted), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without Force -> refused with ErrDriftDetected; slack untouched.
	if _, err := Restore(RestoreOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir},
	}); !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected, got %v", err)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != drifted {
		t.Fatalf("drifted config modified on refusal")
	}

	// With Force -> writes a safety backup of the drifted file before restoring.
	if _, err := Restore(RestoreOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, Now: func() time.Time { return t0.Add(time.Minute) }},
		Force:  true,
	}); err != nil {
		t.Fatalf("Restore(Force=true): %v", err)
	}
	foundDriftedBackup := false
	for _, name := range listDirNamesExcept(t, cfgDir, "mcp.json") {
		if b, err := os.ReadFile(filepath.Join(cfgDir, name)); err == nil && string(b) == drifted {
			foundDriftedBackup = true
			break
		}
	}
	if !foundDriftedBackup {
		t.Fatalf("Force restore did not save drifted user edits in a backup: %v", listDirNamesExcept(t, cfgDir, "mcp.json"))
	}
}

func TestJSONConcurrentEditFailsClosedWithoutDamage(t *testing.T) {
	t.Run("concurrent_edit_during_install", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")

		orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
		concurrent := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"slack":{"command":"/usr/bin/slack-mcp"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrent), 0o600)
		})

		_, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != concurrent {
			t.Fatalf("concurrent edit was damaged:\ngot:  %s\nwant: %s", string(got), concurrent)
		}
		if extra := listDirNamesExcept(t, cfgDir, "mcp.json"); len(extra) != 0 {
			t.Fatalf("aborted install left files behind: %v", extra)
		}
	})

	t.Run("concurrent_edit_during_uninstall", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")

		if _, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe},
		}); err != nil {
			t.Fatal(err)
		}
		concurrent := `{"mcpServers":{"slack":{"command":"/usr/bin/slack-mcp"},"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["mcp-plugin","mcp","--harness","cursor"]}}}`
		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrent), 0o600)
		})

		_, err := Uninstall(UninstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit on uninstall, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != concurrent {
			t.Fatalf("concurrent edit was damaged on uninstall:\ngot:  %s\nwant: %s", string(got), concurrent)
		}
		if extra := listDirNamesExcept(t, cfgDir, "mcp.json"); len(extra) != 0 {
			t.Fatalf("aborted uninstall left files behind: %v", extra)
		}
	})

	t.Run("concurrent_edit_during_restore", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")

		orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe},
		})
		if err != nil {
			t.Fatal(err)
		}
		concurrent := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"slack":{"command":"/usr/bin/slack-mcp"}}}`
		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrent), 0o600)
		})

		_, err = Restore(RestoreOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit on restore, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != concurrent {
			t.Fatalf("concurrent edit was damaged on restore:\ngot:  %s\nwant: %s", string(got), concurrent)
		}
		// Only the original install backup should remain next to mcp.json.
		extra := listDirNamesExcept(t, cfgDir, "mcp.json")
		if len(extra) != 1 || extra[0] != filepath.Base(inst.BackupPath) {
			t.Fatalf("aborted restore left unexpected files: %v", extra)
		}
	})

	t.Run("oversized_result_refused_before_backup", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")

		nearLimit := `{"pad":"` + strings.Repeat("x", MaxConfigFileSize-20) + `"}`
		if err := os.WriteFile(cfgPath, []byte(nearLimit), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, RootDir: tmp, StateDir: stateDir, ExePath: exe},
		}); !errors.Is(err, ErrFileTooLarge) {
			t.Fatalf("expected ErrFileTooLarge, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != nearLimit {
			t.Fatalf("near-limit file was modified")
		}
		if extra := listDirNamesExcept(t, cfgDir, "mcp.json"); len(extra) != 0 {
			t.Fatalf("expected no backup/temp created on oversized refusal: %v", extra)
		}
	})
}
