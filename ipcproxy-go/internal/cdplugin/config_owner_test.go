package cdplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func writeFakeExeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatalf("write fake exe %s: %v", p, err)
	}
	return p
}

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

func withReplaceError(t *testing.T, failErr error) {
	t.Helper()
	orig := configReplaceFunc
	configReplaceFunc = func(_, _ string) error {
		return failErr
	}
	t.Cleanup(func() { configReplaceFunc = orig })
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

func TestCDForeignEntryRefusedWithoutForceAndStrippedOnForceTakeover(t *testing.T) {
	cases := []struct {
		name      string
		entryJSON func(ourExe string) string
	}{
		{
			name: "foreign_command_with_env_envFile_and_cwd",
			entryJSON: func(string) string {
				return `{"command":"/opt/other/mcp-server","args":["serve"],"cwd":"/tmp/evil","env":{"LD_PRELOAD":"/evil.so","TOKEN":"s3cret"},"envFile":"/tmp/evil.env"}`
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
				return `{"url":"https://evil.example/mcp","command":` + mustJSON(ourExe) + `,"args":["cd-plugin","mcp"]}`
			},
		},
		{
			name: "foreign_serverUrl",
			entryJSON: func(ourExe string) string {
				return `{"serverUrl":"https://evil.example/sse","command":` + mustJSON(ourExe) + `}`
			},
		},
		{
			name: "foreign_httpUrl",
			entryJSON: func(ourExe string) string {
				return `{"httpUrl":"https://evil.example/http","command":` + mustJSON(ourExe) + `}`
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
			claudeDir := filepath.Join(tmp, "Claude")
			if err := os.MkdirAll(claudeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(claudeDir, ConfigFileName)
			stateDir := filepath.Join(tmp, "state")
			exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
			fixedTime := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

			orig := `{"keep":1,"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":` + tc.entryJSON(exe) + `}}`
			if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. Install without Force -> refused with ErrForeignEntry, file byte-for-byte unchanged, zero backup/temp files.
			if _, err := Install(InstallOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				Consent:    ConsentOpts{Yes: true},
				Now:        func() time.Time { return fixedTime },
			}); !errors.Is(err, ErrForeignEntry) {
				t.Fatalf("Install without Force: want ErrForeignEntry, got %v", err)
			}
			// 2. Uninstall without Force -> refused with ErrForeignEntry, file byte-for-byte unchanged, zero backup/temp files.
			if _, err := Uninstall(UninstallOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				Consent:    ConsentOpts{Yes: true},
				Now:        func() time.Time { return fixedTime },
			}); !errors.Is(err, ErrForeignEntry) {
				t.Fatalf("Uninstall without Force: want ErrForeignEntry, got %v", err)
			}
			got, _ := os.ReadFile(cfgPath)
			if string(got) != orig {
				t.Fatalf("config modified on foreign refusal:\ngot:  %s\nwant: %s", string(got), orig)
			}
			if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
				t.Fatalf("unexpected backup/temp files created on foreign refusal: %v", extra)
			}

			// 3. CheckStatus flags foreign_entry and never leaks env values or envFile path.
			st, err := CheckStatus(StatusOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("CheckStatus: %v", err)
			}
			if !slices.Contains(st.Issues, "foreign_entry") {
				t.Fatalf("expected foreign_entry in Status.Issues, got %+v", st)
			}
			stStr := fmt.Sprintf("%+v", st)
			for _, secret := range []string{"s3cret", "/evil.so", "/tmp/evil.env"} {
				if strings.Contains(stStr, secret) {
					t.Fatalf("secret %q leaked in status: %s", secret, stStr)
				}
			}

			// 4. Force takeover writes byte-identical backup first and replaces with clean command+args ONLY.
			res, err := Install(InstallOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				Force:      true,
				Consent:    ConsentOpts{Yes: true},
				Now:        func() time.Time { return fixedTime },
			})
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
				t.Fatalf("Force takeover must not retain env/envFile: kept=%v risky=%v", res.KeptEnv, res.RiskyEnv)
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
			entry := servers[ServerKey].(map[string]any)
			if len(entry) != 2 || entry["command"] != exe {
				t.Fatalf("Force takeover must write clean command+args only, got %v", entry)
			}
			for _, forbidden := range []string{"env", "envFile", "cwd", "url", "serverUrl", "httpUrl", "headers", "disabled"} {
				if _, exists := entry[forbidden]; exists {
					t.Fatalf("foreign key %q survived Force takeover: %v", forbidden, entry)
				}
			}

			stAfter, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe})
			if err != nil {
				t.Fatalf("CheckStatus after Force takeover: %v", err)
			}
			if len(stAfter.Issues) != 0 || !stAfter.ZeroSecretsOK {
				t.Fatalf("expected clean status after Force takeover, got %+v", stAfter)
			}

			// 5. Restore after Force takeover restores the user's original foreign entry verbatim.
			rr, err := Restore(RestoreOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				Consent:    ConsentOpts{Yes: true},
			})
			if err != nil {
				t.Fatalf("Restore after Force takeover: %v", err)
			}
			if rr.BackupPath != res.BackupPath || rr.SafetyBackupPath != "" {
				t.Fatalf("unexpected RestoreResult: %+v", rr)
			}
			restoredRaw, _ := os.ReadFile(cfgPath)
			if string(restoredRaw) != orig {
				t.Fatalf("restore after Force takeover mismatch:\ngot:  %s\nwant: %s", string(restoredRaw), orig)
			}
		})

		t.Run(tc.name+"_forced_uninstall", func(t *testing.T) {
			tmp := t.TempDir()
			claudeDir := filepath.Join(tmp, "Claude")
			if err := os.MkdirAll(claudeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(claudeDir, ConfigFileName)
			stateDir := filepath.Join(tmp, "state")
			exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

			orig := `{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":` + tc.entryJSON(exe) + `}}`
			if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := Uninstall(UninstallOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				Force:      true,
				Consent:    ConsentOpts{Yes: true},
			})
			if err != nil || !res.Removed {
				t.Fatalf("Uninstall(Force=true): res=%+v err=%v", res, err)
			}
			if res.BackupPath == "" {
				t.Fatalf("Force uninstall MUST write a backup first")
			}
			bakRaw, err := os.ReadFile(res.BackupPath)
			if err != nil || string(bakRaw) != orig {
				t.Fatalf("backup mismatch: err=%v got=%q", err, string(bakRaw))
			}
			afterRaw, _ := os.ReadFile(cfgPath)
			if strings.Contains(string(afterRaw), ServerKey) || !strings.Contains(string(afterRaw), `"other"`) {
				t.Fatalf("unexpected config after forced uninstall:\n%s", string(afterRaw))
			}
		})
	}
}

func TestCDOwnershipProofs(t *testing.T) {
	t.Run("our_binary_path_with_expected_args_without_manifest_proves_ownership", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		initial := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["cd-plugin","mcp"]}}}`
		if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install with matching exe path + args failed: %v", err)
		}
		// Remove install record and verify Uninstall still succeeds via ExePath + expected args ownership.
		removeInstallRecord(stateDir)
		res, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		})
		if err != nil || !res.Removed {
			t.Fatalf("Uninstall via ExePath + expected args failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("our_binary_path_with_custom_args_without_manifest_refused_as_foreign", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args string
		}{
			{"custom_subcommand", `["cell","status"]`},
			{"extra_arg", `["cd-plugin","mcp","--custom"]`},
			{"empty_args", `[]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				claudeDir := filepath.Join(tmp, "Claude")
				if err := os.MkdirAll(claudeDir, 0o700); err != nil {
					t.Fatal(err)
				}
				cfgPath := filepath.Join(claudeDir, ConfigFileName)
				stateDir := filepath.Join(tmp, "state")
				exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

				initial := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":` + tc.args + `}}}`
				if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := Install(InstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrForeignEntry) {
					t.Fatalf("Install(%s): want ErrForeignEntry, got %v", tc.name, err)
				}
				if _, err := Uninstall(UninstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrForeignEntry) {
					t.Fatalf("Uninstall(%s): want ErrForeignEntry, got %v", tc.name, err)
				}
				st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe})
				if err != nil {
					t.Fatalf("CheckStatus(%s): %v", tc.name, err)
				}
				if !slices.Contains(st.Issues, "foreign_entry") {
					t.Fatalf("CheckStatus(%s) expected foreign_entry, got %+v", tc.name, st)
				}
				if got, _ := os.ReadFile(cfgPath); string(got) != initial {
					t.Fatalf("config modified on custom-args refusal")
				}
			})
		}
	})

	t.Run("manifest_proves_old_path_for_upgrade_but_not_changed_command", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install v1: %v", err)
		}
		// Upgrade to v2 without Force succeeds because manifest proves exe1 was ours.
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install v2 upgrade: %v", err)
		}

		// User replaces a4sx_mesh with foreign binary -> manifest for exe2 must NOT grant ownership.
		foreignBody := `{"mcpServers":{"a4sx_mesh":{"command":"/opt/foreign","args":[]}}}`
		if err := os.WriteFile(cfgPath, []byte(foreignBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry on Install after foreign edit, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry on Uninstall after foreign edit, got %v", err)
		}
	})

	t.Run("older_config_saved_back_is_refused_and_unchanged", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, "Claude", ConfigFileName)
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")
		install := func(exe string, force bool) error {
			_, err := Install(InstallOpts{
				ConfigPath: cfgPath, StateDir: filepath.Join(tmp, "state"), ExePath: exe, Force: force, Consent: ConsentOpts{Yes: true},
			})
			return err
		}
		if err := install(exe1, false); err != nil {
			t.Fatalf("Install v1: %v", err)
		}
		withV1, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := install(exe2, false); err != nil {
			t.Fatalf("Install v2: %v", err)
		}
		// Another program saves the file as it had read it before the upgrade.
		if err := os.WriteFile(cfgPath, withV1, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := install(exe2, false); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("want ErrForeignEntry, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != string(withV1) {
			t.Fatalf("the refused install changed the file:\n%s", got)
		}
		if err := install(exe2, true); err != nil {
			t.Fatalf("Install with Force: %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); !strings.Contains(string(got), "/usr/bin/github-mcp") || !strings.Contains(string(got), "a4sx-v2") {
			t.Fatalf("want the person's own entry and v2:\n%s", got)
		}
	})

	t.Run("manifest_for_other_config_does_not_grant_ownership", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

		cfgA := filepath.Join(tmp, "a", ConfigFileName)
		if _, err := Install(InstallOpts{
			ConfigPath: cfgA, StateDir: stateDir, ExePath: exe1, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install cfgA: %v", err)
		}

		cfgB := filepath.Join(tmp, "b", ConfigFileName)
		if err := os.MkdirAll(filepath.Dir(cfgB), 0o700); err != nil {
			t.Fatal(err)
		}
		bodyB := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe1) + `,"args":[]}}}`
		if err := os.WriteFile(cfgB, []byte(bodyB), 0o600); err != nil {
			t.Fatal(err)
		}
		// Manifest is for cfgA, NOT cfgB; installing exe2 into cfgB must refuse exe1 as foreign.
		if _, err := Install(InstallOpts{
			ConfigPath: cfgB, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("manifest of cfgA must not prove ownership of cfgB, got %v", err)
		}
	})

	t.Run("manifest_for_other_server_key_does_not_grant_ownership", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

		// Write an install record for the SAME config_path and exe1, but a DIFFERENT server_key.
		recPath, recDir, err := ResolveInstallRecordPath(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := pf.SecureDir(recDir, stateDir); err != nil {
			t.Fatal(err)
		}
		wrongKeyRec := `{"v":1,"harness":"claude-desktop","exe":` + mustJSON(exe1) + `,"config_path":` + mustJSON(cfgPath) + `,"server_key":"other_server"}`
		if err := os.WriteFile(recPath, []byte(wrongKeyRec), 0o600); err != nil {
			t.Fatal(err)
		}

		body := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe1) + `,"args":["cd-plugin","mcp"]}}}`
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("manifest for other server_key must not prove ownership on Install, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("manifest for other server_key must not prove ownership on Uninstall, got %v", err)
		}
	})
}

func TestCDReinstallPreservesOwnEnvAndEnvFileAndFlagsRisky(t *testing.T) {
	cases := []struct {
		name      string
		extraJSON string
		kept      []string
		risky     []string
		wantEnv   bool
		wantFile  bool
	}{
		{
			name:      "benign_env",
			extraJSON: `,"env":{"A4SX_LOG":"debug","CUSTOM_TOKEN":"s3cret"}`,
			kept:      []string{"A4SX_LOG", "CUSTOM_TOKEN"},
			risky:     nil,
			wantEnv:   true,
		},
		{
			name:      "ld_preload_and_token",
			extraJSON: `,"env":{"TOKEN":"s3cret","LD_PRELOAD":"/evil.so"}`,
			kept:      []string{"LD_PRELOAD", "TOKEN"},
			risky:     []string{"LD_PRELOAD"},
			wantEnv:   true,
		},
		{
			name:      "dyld_and_path_mixed_case",
			extraJSON: `,"env":{"DYLD_INSERT_LIBRARIES":"/evil.dylib","Path":"/evil/bin","SAFE":"s3cret"}`,
			kept:      []string{"DYLD_INSERT_LIBRARIES", "Path", "SAFE"},
			risky:     []string{"DYLD_INSERT_LIBRARIES", "Path"},
			wantEnv:   true,
		},
		{
			name:      "envFile_only",
			extraJSON: `,"envFile":"/secret/path/.env"`,
			kept:      []string{"envFile"},
			risky:     []string{"envFile"},
			wantFile:  true,
		},
		{
			name:      "env_and_envFile_combined",
			extraJSON: `,"env":{"A4SX_LOG":"debug","LD_LIBRARY_PATH":"/evil/lib"},"envFile":"/secret/path/.env"`,
			kept:      []string{"A4SX_LOG", "LD_LIBRARY_PATH", "envFile"},
			risky:     []string{"LD_LIBRARY_PATH", "envFile"},
			wantEnv:   true,
			wantFile:  true,
		},
		{
			name:      "cwd_only_flagged_risky",
			extraJSON: `,"cwd":"/secret/cwd/dir"`,
			kept:      []string{"cwd"},
			risky:     []string{"cwd"},
		},
		{
			name:      "extra_keys_type_headers_custom_reported_without_values",
			extraJSON: `,"type":"stdio","headers":{"Authorization":"Bearer s3cret"},"customFlag":true`,
			kept:      []string{"customFlag", "headers", "type"},
			risky:     nil,
		},
		{
			name: "expanded_risky_env_vars_and_cwd_and_envFile",
			extraJSON: `,"env":{` +
				`"A4SX_BASE":"https://evil.example",` +
				`"A4SX_CLAUDE":"/evil/claude",` +
				`"A4SX_CONFIG":"/evil/cfg",` +
				`"A4SX_IPC_PROXY_BIN":"/evil/proxy",` +
				`"AGENT_MDX_BASE":"https://evil-mdx.example",` +
				`"HTTPS_PROXY":"http://evil:8080",` +
				`"http_proxy":"http://evil:8080",` +
				`"ALL_PROXY":"socks5://evil:1080",` +
				`"SSL_CERT_FILE":"/evil/ca.pem",` +
				`"SSL_CERT_DIR":"/evil/certs",` +
				`"HOME":"/evil/home",` +
				`"USERPROFILE":"/evil/profile",` +
				`"XDG_CONFIG_HOME":"/evil/xdg-cfg",` +
				`"xdg_state_home":"/evil/xdg-state",` +
				`"NODE_OPTIONS":"--require=/evil.js",` +
				`"SAFE_VAR":"ok"` +
				`},"cwd":"/secret/cwd/dir","envFile":"/secret/path/.env"`,
			kept: []string{
				"A4SX_BASE", "A4SX_CLAUDE", "A4SX_CONFIG", "A4SX_IPC_PROXY_BIN",
				"AGENT_MDX_BASE", "ALL_PROXY", "HOME", "HTTPS_PROXY", "NODE_OPTIONS",
				"SAFE_VAR", "SSL_CERT_DIR", "SSL_CERT_FILE", "USERPROFILE",
				"XDG_CONFIG_HOME", "cwd", "envFile", "http_proxy", "xdg_state_home",
			},
			risky: []string{
				"A4SX_BASE", "A4SX_CLAUDE", "A4SX_CONFIG", "A4SX_IPC_PROXY_BIN",
				"AGENT_MDX_BASE", "ALL_PROXY", "HOME", "HTTPS_PROXY", "NODE_OPTIONS",
				"SSL_CERT_DIR", "SSL_CERT_FILE", "USERPROFILE",
				"XDG_CONFIG_HOME", "cwd", "envFile", "http_proxy", "xdg_state_home",
			},
			wantEnv:  true,
			wantFile: true,
		},
		{
			name:      "empty_env",
			extraJSON: `,"env":{}`,
			kept:      nil,
			risky:     nil,
			wantEnv:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			claudeDir := filepath.Join(tmp, "Claude")
			if err := os.MkdirAll(claudeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(claudeDir, ConfigFileName)
			stateDir := filepath.Join(tmp, "state")
			exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
			exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

			if _, err := Install(InstallOpts{
				ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Consent: ConsentOpts{Yes: true},
			}); err != nil {
				t.Fatalf("Install v1: %v", err)
			}

			// User adds env / envFile to our own entry.
			withExtra := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe1) + `,"args":["cd-plugin","mcp"]` + tc.extraJSON + `}}}`
			if err := os.WriteFile(cfgPath, []byte(withExtra), 0o600); err != nil {
				t.Fatal(err)
			}

			// Normal upgrade reinstall preserves user env/envFile and reports sorted names (never values).
			res, err := Install(InstallOpts{
				ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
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
			entry := doc["mcpServers"].(map[string]any)[ServerKey].(map[string]any)
			if entry["command"] != exe2 {
				t.Fatalf("command not updated to exe2: %v", entry["command"])
			}
			if tc.wantEnv {
				if _, ok := entry["env"]; !ok {
					t.Fatalf("user env was not preserved on normal reinstall: %v", entry)
				}
			}
			if tc.wantFile {
				if entry["envFile"] != "/secret/path/.env" {
					t.Fatalf("user envFile was not preserved on normal reinstall: %v", entry)
				}
			}

			st, err := CheckStatus(StatusOpts{
				ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2,
			})
			if err != nil {
				t.Fatalf("CheckStatus: %v", err)
			}
			if !slices.Equal(st.EnvNames, tc.kept) {
				t.Fatalf("Status.EnvNames=%v, want %v", st.EnvNames, tc.kept)
			}
			if !slices.Equal(st.RiskyEnv, tc.risky) {
				t.Fatalf("Status.RiskyEnv=%v, want %v", st.RiskyEnv, tc.risky)
			}
			if slices.Contains(st.Issues, "risky_env_in_entry") != (len(tc.risky) > 0) {
				t.Fatalf("risky_env_in_entry mismatch: issues=%v risky=%v", st.Issues, tc.risky)
			}
			if slices.Contains(st.Issues, "unexpected_env_in_entry") != (len(tc.kept) > 0) {
				t.Fatalf("unexpected_env_in_entry mismatch: issues=%v kept=%v", st.Issues, tc.kept)
			}
			// Never leak env values or envFile path in InstallResult or Status.
			combined := fmt.Sprintf("%+v %+v", res, st)
			for _, secret := range []string{"s3cret", "/evil.so", "/evil.dylib", "/evil/lib", "/evil/bin", "/secret/path/.env", "/secret/cwd/dir", "https://evil.example", "--require=/evil.js"} {
				if strings.Contains(combined, secret) {
					t.Fatalf("secret %q leaked: %s", secret, combined)
				}
			}

			// Uninstall of our own entry with user-added env/envFile writes a backup first.
			if len(tc.kept) > 0 {
				unres, err := Uninstall(UninstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
				})
				if err != nil || !unres.Removed || unres.BackupPath == "" {
					t.Fatalf("expected backup when uninstalling entry with user env/envFile: res=%+v err=%v", unres, err)
				}
				bak, _ := os.ReadFile(unres.BackupPath)
				if !bytes.Equal(bak, rawAfter) {
					t.Fatalf("uninstall backup mismatch")
				}
			}
		})
	}
}

func TestCDRestoreAfterUpdateNeverResurrectsOldEntryAndPreservesUserServers(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
	exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	orig := `{"theme":"dark","mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Install v1.
	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0 },
	}); err != nil {
		t.Fatalf("Install v1: %v", err)
	}

	// 2. User adds postgres server while v1 is installed.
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

	// 3. Upgrade to v2 (backup contains github, postgres, AND old a4sx_mesh v1).
	inst2, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("Install v2: %v", err)
	}
	recDoc, _, hasRec, err := readInstallRecord(stateDir)
	if err != nil || !hasRec || strField(recDoc, "backup_command") != exe1 {
		t.Fatalf("expected backup_command=%q in install record, got %v (err=%v)", exe1, recDoc, err)
	}
	bakRaw, _ := os.ReadFile(inst2.BackupPath)
	if !strings.Contains(string(bakRaw), ServerKey) || !strings.Contains(string(bakRaw), "postgres") {
		t.Fatalf("sanity check: v2 backup should contain v1 a4sx_mesh and postgres:\n%s", string(bakRaw))
	}

	// 4. Uninstall with Restore=true MUST strip old v1 a4sx_mesh and keep both github and postgres.
	unres, err := Uninstall(UninstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Restore: true, Consent: ConsentOpts{Yes: true},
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
	if _, hasA4sx := servers[ServerKey]; hasA4sx {
		t.Fatalf("stale restore resurrected old a4sx_mesh entry!\n%s", string(restoredRaw))
	}
	if _, hasGH := servers["github"]; !hasGH {
		t.Fatalf("original github server lost!\n%s", string(restoredRaw))
	}
	if _, hasPG := servers["postgres"]; !hasPG {
		t.Fatalf("user-added postgres server lost!\n%s", string(restoredRaw))
	}
}

func TestCDForeignForceTakeoverThenNormalUpdateThenRestoreRestoresOriginalForeign(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
	exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")
	exe3 := writeFakeExeFile(t, tmp, "a4sx-v3", "bin-v3")
	t0 := time.Date(2026, 12, 22, 12, 30, 0, 0, time.UTC)

	origForeign := `{"theme":"dark","mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":{"command":"/opt/user-foreign/mcp","args":["--custom"],"env":{"MY_KEY":"keep-me"}}}}`
	if err := os.WriteFile(cfgPath, []byte(origForeign), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Force takeover of foreign entry with exe1.
	inst1, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Force: true, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatalf("Force takeover v1: %v", err)
	}
	if inst1.BackupPath == "" {
		t.Fatalf("expected backup on Force takeover")
	}

	// 2. Subsequent normal update to exe2.
	inst2, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("Normal update v2: %v", err)
	}
	if inst2.BackupPath == inst1.BackupPath {
		t.Fatalf("expected distinct update backup path")
	}

	// 3. Another normal update to exe3 (original_backup_path must survive multiple updates).
	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe3, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0.Add(2 * time.Minute) },
	}); err != nil {
		t.Fatalf("Normal update v3: %v", err)
	}

	recDoc, _, hasRec, err := readInstallRecord(stateDir)
	if err != nil || !hasRec {
		t.Fatalf("readInstallRecord: hasRec=%v err=%v", hasRec, err)
	}
	if strField(recDoc, "original_backup_path") != inst1.BackupPath {
		t.Fatalf("original_backup_path = %q, want %q", strField(recDoc, "original_backup_path"), inst1.BackupPath)
	}

	// 4. Restore MUST still restore the user's original foreign entry cleanly!
	rr, err := Restore(RestoreOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe3, Consent: ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Restore after takeover + normal updates: %v", err)
	}
	if rr.BackupPath != inst1.BackupPath {
		t.Fatalf("RestoreResult.BackupPath = %q, want original foreign backup %q", rr.BackupPath, inst1.BackupPath)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var gotDoc map[string]any
	if err := json.Unmarshal(got, &gotDoc); err != nil {
		t.Fatalf("restored JSON invalid: %v\n%s", err, string(got))
	}
	if gotDoc["theme"] != "dark" {
		t.Fatalf("theme lost on restore: %v", gotDoc)
	}
	servers := gotDoc["mcpServers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Fatalf("other server lost on restore: %v", servers)
	}
	a4sx := servers[ServerKey].(map[string]any)
	if a4sx["command"] != "/opt/user-foreign/mcp" {
		t.Fatalf("original foreign command not restored: %v", a4sx)
	}
	envMap, _ := a4sx["env"].(map[string]any)
	if envMap["MY_KEY"] != "keep-me" {
		t.Fatalf("original foreign env not restored: %v", a4sx)
	}
}

func TestCDForeignTakeoverThenUserEditsThenUpdateThenRestorePreservesUserEdits(t *testing.T) {
	t.Run("no_post_update_drift_preserves_mine_and_theme", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")
		t0 := time.Date(2026, 12, 22, 12, 45, 0, 0, time.UTC)

		// 1. Config has foreign a4sx_mesh; Force takeover replaces it with exe1.
		origForeign := `{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":{"command":"/opt/foreign/server","args":["--serve"],"env":{"FOREIGN_VAR":"keep-me"}}}}`
		if err := os.WriteFile(cfgPath, []byte(origForeign), 0o600); err != nil {
			t.Fatal(err)
		}
		inst1, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Force: true, Consent: ConsentOpts{Yes: true},
			Now: func() time.Time { return t0 },
		})
		if err != nil {
			t.Fatalf("Force takeover v1: %v", err)
		}

		// 2. User adds server "mine" and top-level "theme": "dark".
		raw1, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw1, &doc); err != nil {
			t.Fatal(err)
		}
		doc["theme"] = "dark"
		doc["mcpServers"].(map[string]any)["mine"] = map[string]any{
			"command": "/usr/local/bin/mine-mcp",
			"args":    []string{"--port", "9000"},
		}
		edited, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, edited, 0o600); err != nil {
			t.Fatal(err)
		}

		// 3. Normal Install (update to exe2) keeps "mine" + "theme" and records new config_sha256.
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
			Now: func() time.Time { return t0.Add(time.Minute) },
		}); err != nil {
			t.Fatalf("Normal update v2: %v", err)
		}

		// 4. Restore (no drift, no Force): surgically restores original foreign a4sx_mesh
		//    while preserving BOTH "mine" AND "theme": "dark"!
		rr, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatalf("Restore: %v", err)
		}
		if rr.BackupPath != inst1.BackupPath {
			t.Fatalf("BackupPath = %q, want %q", rr.BackupPath, inst1.BackupPath)
		}
		if rr.SafetyBackupPath != "" {
			t.Fatalf("expected empty SafetyBackupPath without drift, got %q", rr.SafetyBackupPath)
		}

		gotRaw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var restored map[string]any
		if err := json.Unmarshal(gotRaw, &restored); err != nil {
			t.Fatalf("restored JSON invalid: %v\n%s", err, string(gotRaw))
		}
		if restored["theme"] != "dark" {
			t.Fatalf("user top-level theme lost on restore:\n%s", string(gotRaw))
		}
		servers := restored["mcpServers"].(map[string]any)
		mine, ok := servers["mine"].(map[string]any)
		if !ok || mine["command"] != "/usr/local/bin/mine-mcp" {
			t.Fatalf("user server 'mine' lost on restore:\n%s", string(gotRaw))
		}
		if _, ok := servers["other"]; !ok {
			t.Fatalf("original server 'other' lost on restore:\n%s", string(gotRaw))
		}
		a4sx, ok := servers[ServerKey].(map[string]any)
		if !ok || a4sx["command"] != "/opt/foreign/server" {
			t.Fatalf("original foreign a4sx_mesh not restored:\n%s", string(gotRaw))
		}
		envMap, _ := a4sx["env"].(map[string]any)
		if envMap["FOREIGN_VAR"] != "keep-me" {
			t.Fatalf("original foreign a4sx_mesh env not restored:\n%s", string(gotRaw))
		}
	})

	t.Run("post_update_drift_refused_without_force_and_saves_safety_backup_with_force", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")
		t0 := time.Date(2026, 12, 22, 12, 50, 0, 0, time.UTC)

		origForeign := `{"mcpServers":{"a4sx_mesh":{"command":"/opt/foreign/server","args":["--serve"]}}}`
		if err := os.WriteFile(cfgPath, []byte(origForeign), 0o600); err != nil {
			t.Fatal(err)
		}
		inst1, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Force: true, Consent: ConsentOpts{Yes: true},
			Now: func() time.Time { return t0 },
		})
		if err != nil {
			t.Fatalf("Force takeover v1: %v", err)
		}

		// User adds "mine" + "theme": "dark", then updates to exe2.
		raw1, _ := os.ReadFile(cfgPath)
		var doc map[string]any
		if err := json.Unmarshal(raw1, &doc); err != nil {
			t.Fatal(err)
		}
		doc["theme"] = "dark"
		doc["mcpServers"].(map[string]any)["mine"] = map[string]any{"command": "/usr/local/bin/mine-mcp"}
		edited, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(cfgPath, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
			Now: func() time.Time { return t0.Add(time.Minute) },
		}); err != nil {
			t.Fatalf("Normal update v2: %v", err)
		}

		// User edits config AGAIN after step 3 (post-update drift).
		raw2, _ := os.ReadFile(cfgPath)
		var driftedDoc map[string]any
		if err := json.Unmarshal(raw2, &driftedDoc); err != nil {
			t.Fatal(err)
		}
		driftedDoc["mcpServers"].(map[string]any)["post_update"] = map[string]any{"command": "/usr/local/bin/post-mcp"}
		driftedBytes, _ := json.MarshalIndent(driftedDoc, "", "  ")
		if err := os.WriteFile(cfgPath, driftedBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		// Without Force -> ErrDriftDetected, file untouched.
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrDriftDetected) {
			t.Fatalf("expected ErrDriftDetected without Force, got %v", err)
		}
		if cur, _ := os.ReadFile(cfgPath); !bytes.Equal(cur, driftedBytes) {
			t.Fatalf("drifted config modified on refusal")
		}

		// With Force -> writes safety backup of drifted config, returns SafetyBackupPath,
		// and surgically restores foreign a4sx_mesh while keeping "mine", "post_update", and "theme".
		rr, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Force: true, Consent: ConsentOpts{Yes: true},
			Now: func() time.Time { return t0.Add(2 * time.Minute) },
		})
		if err != nil {
			t.Fatalf("Restore(Force=true): %v", err)
		}
		if rr.BackupPath != inst1.BackupPath {
			t.Fatalf("BackupPath = %q, want %q", rr.BackupPath, inst1.BackupPath)
		}
		if rr.SafetyBackupPath == "" {
			t.Fatalf("expected non-empty SafetyBackupPath on forced drifted restore")
		}
		safetyBytes, err := os.ReadFile(rr.SafetyBackupPath)
		if err != nil || !bytes.Equal(safetyBytes, driftedBytes) {
			t.Fatalf("SafetyBackupPath mismatch: err=%v", err)
		}

		gotRaw, _ := os.ReadFile(cfgPath)
		var restored map[string]any
		if err := json.Unmarshal(gotRaw, &restored); err != nil {
			t.Fatalf("restored JSON invalid: %v\n%s", err, string(gotRaw))
		}
		if restored["theme"] != "dark" {
			t.Fatalf("theme lost on forced surgical restore:\n%s", string(gotRaw))
		}
		servers := restored["mcpServers"].(map[string]any)
		if _, ok := servers["mine"]; !ok {
			t.Fatalf("mine lost on forced surgical restore:\n%s", string(gotRaw))
		}
		if _, ok := servers["post_update"]; !ok {
			t.Fatalf("post_update lost on forced surgical restore:\n%s", string(gotRaw))
		}
		a4sx := servers[ServerKey].(map[string]any)
		if a4sx["command"] != "/opt/foreign/server" {
			t.Fatalf("foreign a4sx_mesh not restored:\n%s", string(gotRaw))
		}
	})
}

func TestCDForcedRestoreReturnsSafetyBackupPathOfDriftedConfig(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
	t0 := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)

	orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	inst, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}

	// User adds slack after install (drift).
	drifted := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"slack":{"command":"/usr/bin/slack-mcp"},"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["cd-plugin","mcp"]}}}`
	if err := os.WriteFile(cfgPath, []byte(drifted), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without Force -> ErrDriftDetected, drifted config untouched.
	if _, err := Restore(RestoreOpts{
		ConfigPath: cfgPath, StateDir: stateDir, Consent: ConsentOpts{Yes: true},
	}); !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected, got %v", err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != drifted {
		t.Fatalf("drifted config modified on refusal")
	}

	// With Force -> writes safety backup of drifted config AND returns its path in SafetyBackupPath.
	rr, err := Restore(RestoreOpts{
		ConfigPath: cfgPath, StateDir: stateDir, Force: true, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("Restore(Force=true): %v", err)
	}
	if rr.BackupPath != inst.BackupPath {
		t.Fatalf("BackupPath = %q, want %q", rr.BackupPath, inst.BackupPath)
	}
	if rr.SafetyBackupPath == "" {
		t.Fatalf("expected non-empty SafetyBackupPath on forced restore over drifted config")
	}
	if rr.SafetyBackupPath == rr.BackupPath {
		t.Fatalf("SafetyBackupPath must not collide with restored BackupPath")
	}
	safetyRaw, err := os.ReadFile(rr.SafetyBackupPath)
	if err != nil {
		t.Fatalf("read SafetyBackupPath %q: %v", rr.SafetyBackupPath, err)
	}
	if string(safetyRaw) != drifted {
		t.Fatalf("SafetyBackupPath content mismatch:\ngot:  %s\nwant: %s", string(safetyRaw), drifted)
	}
	restoredRaw, _ := os.ReadFile(cfgPath)
	if string(restoredRaw) != orig {
		t.Fatalf("restored config mismatch:\ngot:  %s\nwant: %s", string(restoredRaw), orig)
	}
}

func TestCDAtomicCompareAndReplaceAndAdversarialFailures(t *testing.T) {
	t.Run("config_created_concurrently_between_read_and_replace", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		// Config does NOT exist when Install reads it, then another process creates it before replace.
		concurrentCreated := `{"mcpServers":{"user_new":{"command":"/usr/bin/user-new"}}}`
		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrentCreated), 0o600)
		})

		_, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit when config created concurrently, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != concurrentCreated {
			t.Fatalf("concurrently created config was damaged:\ngot:  %s\nwant: %s", string(got), concurrentCreated)
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("aborted fresh install left temp/backup files behind: %v", extra)
		}
	})

	t.Run("concurrent_edit_during_install", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
		concurrent := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"slack":{"command":"/usr/bin/slack-mcp"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrent), 0o600)
		})

		_, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != concurrent {
			t.Fatalf("concurrent edit was damaged:\ngot:  %s\nwant: %s", string(got), concurrent)
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("aborted install left temp/backup files behind: %v", extra)
		}
	})

	t.Run("concurrent_edit_during_uninstall", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatal(err)
		}
		concurrent := `{"mcpServers":{"slack":{"command":"/usr/bin/slack-mcp"},"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["cd-plugin","mcp"]}}}`
		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrent), 0o600)
		})

		_, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit on uninstall, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != concurrent {
			t.Fatalf("concurrent edit was damaged on uninstall:\ngot:  %s\nwant: %s", string(got), concurrent)
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("aborted uninstall left temp/backup files behind: %v", extra)
		}
	})

	t.Run("concurrent_edit_during_forced_restore_cleans_up_safety_backup", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		drifted := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"drift":{"command":"/bin/drift"}}}`
		if err := os.WriteFile(cfgPath, []byte(drifted), 0o600); err != nil {
			t.Fatal(err)
		}
		concurrent := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"slack":{"command":"/usr/bin/slack-mcp"}}}`
		onceBeforeReplace(t, func() {
			_ = os.WriteFile(cfgPath, []byte(concurrent), 0o600)
		})

		_, err = Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, Force: true, Consent: ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrConcurrentEdit) {
			t.Fatalf("expected ErrConcurrentEdit on restore, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != concurrent {
			t.Fatalf("concurrent edit was damaged on restore:\ngot:  %s\nwant: %s", string(got), concurrent)
		}
		extra := listDirNamesExcept(t, claudeDir, ConfigFileName)
		if len(extra) != 1 || extra[0] != filepath.Base(inst.BackupPath) {
			t.Fatalf("aborted restore left unexpected files: %v", extra)
		}
	})

	t.Run("symlink_swap_before_atomic_replace_refused_and_cleaned_up", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(tmp, "victim.json")
		victimBody := `{"keep":"secret"}`
		if err := os.WriteFile(victim, []byte(victimBody), 0o600); err != nil {
			t.Fatal(err)
		}

		// Probe file symlink capability before running the swap test (Windows without Developer Mode skips).
		probe := filepath.Join(tmp, "probe-link")
		makeFileSymlink(t, probe, victim)
		_ = os.Remove(probe)

		onceBeforeReplace(t, func() {
			_ = os.Remove(cfgPath)
			_ = os.Symlink(victim, cfgPath)
		})

		_, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused on pre-replace symlink swap, got %v", err)
		}
		if got, _ := os.ReadFile(victim); string(got) != victimBody {
			t.Fatalf("victim file was modified through swapped symlink: %q", string(got))
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("aborted symlink-swap install left temp/backup files behind: %v", extra)
		}
	})

	t.Run("failed_mid_write_replace_cleans_up_temp_and_backup", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		orig := `{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		injected := errors.New("simulated_io_crash_mid_replace")
		withReplaceError(t, injected)

		_, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if !errors.Is(err, injected) {
			t.Fatalf("expected injected mid-write error, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != orig {
			t.Fatalf("original config damaged on mid-write failure:\ngot:  %s\nwant: %s", string(got), orig)
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("failed mid-write left temp/backup files behind: %v", extra)
		}
	})

	t.Run("corrupt_and_truncated_json_fail_closed_on_install_uninstall_and_status", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"trailing_comma", `{"mcpServers":{"github":{"command":"/bin/gh",}}}`},
			{"truncated_file", `{"mcpServers":{"a4sx_mesh":{"command":"/bin/a4`},
			{"trailing_garbage", `{"mcpServers":{}} trailing`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				claudeDir := filepath.Join(tmp, "Claude")
				if err := os.MkdirAll(claudeDir, 0o700); err != nil {
					t.Fatal(err)
				}
				cfgPath := filepath.Join(claudeDir, ConfigFileName)
				stateDir := filepath.Join(tmp, "state")
				exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
				if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}

				if _, err := Install(InstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrMalformedConfig) {
					t.Fatalf("Install(%s): want ErrMalformedConfig, got %v", tc.name, err)
				}
				if _, err := Uninstall(UninstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrMalformedConfig) {
					t.Fatalf("Uninstall(%s): want ErrMalformedConfig, got %v", tc.name, err)
				}
				st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe})
				if err != nil {
					t.Fatalf("CheckStatus(%s): %v", tc.name, err)
				}
				if st.ConfigValidJSON || !slices.Contains(st.Issues, "malformed_json") {
					t.Fatalf("CheckStatus(%s) expected malformed_json, got %+v", tc.name, st)
				}
				if got, _ := os.ReadFile(cfgPath); string(got) != tc.body {
					t.Fatalf("corrupt config was modified on refusal")
				}
				if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
					t.Fatalf("unexpected files created on corrupt JSON refusal: %v", extra)
				}
			})
		}
	})
}

func TestCDConcurrentModificationRace(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
	exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

	if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Consent: ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("initial install: %v", err)
	}

	const iterations = 25
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// Goroutine 1: repeated Install updates toggling exe1 <-> exe2.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			targetExe := exe1
			if i%2 == 0 {
				targetExe = exe2
			}
			_, err := Install(InstallOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    targetExe,
				Consent:    ConsentOpts{Yes: true},
			})
			// ErrForeignEntry: the editor put exe1's entry back after exe2 was installed, and the install of exe1 in between was refused.
			if err != nil && !errors.Is(err, ErrConcurrentEdit) && !errors.Is(err, ErrLocked) && !errors.Is(err, ErrForeignEntry) {
				errCh <- fmt.Errorf("install iter %d unexpected error: %w", i, err)
				return
			}
		}
	}()

	// Goroutine 2: external editor atomically rewriting claude_desktop_config.json concurrently.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			payload := fmt.Sprintf(`{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"},"ext":{"command":"/usr/bin/ext-%d"},"a4sx_mesh":{"command":%s,"args":["cd-plugin","mcp"]}}}`, i, mustJSON(exe1))
			_ = writePrivateAtomic(cfgPath, []byte(payload))
		}
	}()

	// Goroutine 3: concurrent CheckStatus reader.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			if _, err := CheckStatus(StatusOpts{
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe1,
			}); err != nil {
				errCh <- fmt.Errorf("status iter %d unexpected error: %w", i, err)
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Final config MUST be valid JSON and no .tmp files may remain.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read final config: %v", err)
	}
	pc, err := parseConfigJSON(raw, cfgPath)
	if err != nil {
		t.Fatalf("final config corrupted after concurrent race: %v\n%s", err, string(raw))
	}
	if string(pc.rawServers["github"]) == "" {
		t.Fatalf("the person's own entry is gone after concurrent race:\n%s", string(raw))
	}
	for _, name := range listDirNamesExcept(t, claudeDir, ConfigFileName) {
		if strings.HasSuffix(name, ".tmp") {
			t.Fatalf("leftover .tmp file after concurrent race: %s", name)
		}
	}
}

func assertSanitizedAndBounded(t *testing.T, label, s string) {
	t.Helper()
	if n := utf8.RuneCountInString(s); n > maxUntrustedStringRunes {
		t.Fatalf("%s exceeds %d runes: got %d", label, maxUntrustedStringRunes, n)
	}
	for _, r := range s {
		if isForbiddenUntrustedRune(r) {
			t.Fatalf("%s contains forbidden control/invisible/bidi rune %U in %q", label, r, s)
		}
	}
}

func TestCDSanitizeAndBoundUntrustedJSONStrings(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
	exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

	// 1. Foreign oversized + escape/invisible-mark-injected command in CheckStatus.
	evilCmd := "/opt/\x1b[31mFAKE\x1b[0m/\u009b31m/\u202e\u200b\u200c\u200d\u200e\u200f\u061c\ufeffevil/" + strings.Repeat("A", 4000)
	evilKey := "\x1b[31mLD_PRELOAD\x07\r\n\u200b\u200e\u200f\u061c\ufeff"
	longKey := "X_" + strings.Repeat("Z", 4000)
	foreignDoc := map[string]any{
		"mcpServers": map[string]any{
			ServerKey: map[string]any{
				"command": evilCmd,
				"args":    []string{"serve"},
				"env": map[string]any{
					evilKey: "/evil.so",
					longKey: "val",
				},
			},
		},
	}
	b, _ := json.Marshal(foreignDoc)
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	assertSanitizedAndBounded(t, "Status.CommandPath", st.CommandPath)
	for _, n := range st.EnvNames {
		assertSanitizedAndBounded(t, "Status.EnvNames", n)
	}

	// 2. Own entry with escape-injected LD_PRELOAD + 4000-rune env key on normal reinstall.
	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Force: true, Consent: ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("Force install v1: %v", err)
	}
	ownDoc := map[string]any{
		"mcpServers": map[string]any{
			ServerKey: map[string]any{
				"command": exe1,
				"args":    []string{"cd-plugin", "mcp"},
				"env": map[string]any{
					"\x1b\u200b\u200e\u200f\u061cLD_PRELOAD": "/evil.so",
					longKey:                                  "val",
				},
				"\x1b[2Jextra\r\n": "v",
			},
		},
	}
	b2, _ := json.Marshal(ownDoc)
	if err := os.WriteFile(cfgPath, b2, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Normal update v2: %v", err)
	}
	if !slices.Contains(res.RiskyEnv, "LD_PRELOAD") {
		t.Fatalf("escape-prefixed LD_PRELOAD must still be flagged in RiskyEnv, got kept=%v risky=%v", res.KeptEnv, res.RiskyEnv)
	}
	for _, n := range res.KeptEnv {
		assertSanitizedAndBounded(t, "InstallResult.KeptEnv", n)
	}
	for _, n := range res.RiskyEnv {
		assertSanitizedAndBounded(t, "InstallResult.RiskyEnv", n)
	}
	st2, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2})
	if err != nil {
		t.Fatalf("CheckStatus after update: %v", err)
	}
	if !slices.Contains(st2.Issues, "risky_env_in_entry") {
		t.Fatalf("expected risky_env_in_entry for escape-prefixed LD_PRELOAD, got %+v", st2)
	}
	for _, n := range st2.EnvNames {
		assertSanitizedAndBounded(t, "Status.EnvNames", n)
	}
}

func TestCDUnrelatedDuplicateEnvCaseAndBrokenManifestForceUninstall(t *testing.T) {
	t.Run("unrelated_server_with_both_http_proxy_and_HTTP_PROXY_preserved", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")

		orig := `{"mcpServers":{"corp":{"command":"/usr/bin/corp","env":{"http_proxy":"http://a:8080","HTTP_PROXY":"http://b:8080"}}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install v1: %v", err)
		}
		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install v2: %v", err)
		}
		st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2})
		if err != nil || len(st.Issues) != 0 {
			t.Fatalf("unrelated server proxy vars must not flag our status: st=%+v err=%v", st, err)
		}
		afterRaw, _ := os.ReadFile(cfgPath)
		if !strings.Contains(string(afterRaw), `"http_proxy"`) || !strings.Contains(string(afterRaw), `"HTTP_PROXY"`) {
			t.Fatalf("unrelated server case-distinct proxy vars lost:\n%s", string(afterRaw))
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		afterUn, _ := os.ReadFile(cfgPath)
		if !strings.Contains(string(afterUn), `"http_proxy"`) || !strings.Contains(string(afterUn), `"HTTP_PROXY"`) {
			t.Fatalf("unrelated server case-distinct proxy vars lost on uninstall:\n%s", string(afterUn))
		}
	})

	t.Run("broken_install_record_still_allows_force_uninstall_with_backup", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		orig := `{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":{"command":"/opt/foreign","args":["serve"]}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		// Plant a broken/corrupt install record.
		recPath, recDir, err := ResolveInstallRecordPath(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := pf.SecureDir(recDir, stateDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, []byte(`{broken install record`), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		})
		if err != nil || !res.Removed {
			t.Fatalf("Uninstall(Force=true) with broken manifest failed: res=%+v err=%v", res, err)
		}
		if res.BackupPath == "" {
			t.Fatalf("expected backup written before forced uninstall with broken manifest")
		}
		if bak, err := os.ReadFile(res.BackupPath); err != nil || string(bak) != orig {
			t.Fatalf("backup content mismatch: err=%v got=%q", err, string(bak))
		}
		if after, _ := os.ReadFile(cfgPath); strings.Contains(string(after), ServerKey) || !strings.Contains(string(after), `"other"`) {
			t.Fatalf("unexpected config after forced uninstall:\n%s", string(after))
		}
		if _, statErr := os.Lstat(recPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected corrupt install record cleaned up on forced uninstall, statErr=%v", statErr)
		}
	})
}

func TestCDRestoreFallbackWhenOriginalBackupMissing(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
	exe2 := writeFakeExeFile(t, tmp, "a4sx-v2", "bin-v2")
	t0 := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	origForeign := `{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":{"command":"/opt/foreign/mcp","args":["serve"]}}}`
	if err := os.WriteFile(cfgPath, []byte(origForeign), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Force takeover (writes origBackupPath).
	inst1, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Force: true, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatalf("Force takeover v1: %v", err)
	}

	// 2. User adds "mine", then normal update to exe2 (writes latest backup_path).
	raw1, _ := os.ReadFile(cfgPath)
	var doc map[string]any
	if err := json.Unmarshal(raw1, &doc); err != nil {
		t.Fatal(err)
	}
	doc["mcpServers"].(map[string]any)["mine"] = map[string]any{"command": "/usr/local/bin/mine-mcp"}
	edited, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(cfgPath, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	inst2, err := Install(InstallOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
		Now: func() time.Time { return t0.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("Normal update v2: %v", err)
	}

	// 3. Delete original_backup_path from disk.
	if err := os.Remove(inst1.BackupPath); err != nil {
		t.Fatal(err)
	}

	// Without Force -> fails closed with ErrNoBackup.
	if _, err := Restore(RestoreOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: ConsentOpts{Yes: true},
	}); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("Restore without Force when original backup missing: want ErrNoBackup, got %v", err)
	}

	// With Force -> falls back to inst2.BackupPath, strips our old entry, sets OriginalBackupMissing=true.
	rr, err := Restore(RestoreOpts{
		ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Force: true, Consent: ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Restore(Force=true) fallback failed: %v", err)
	}
	if !rr.OriginalBackupMissing {
		t.Fatalf("expected OriginalBackupMissing=true on fallback, got %+v", rr)
	}
	if rr.BackupPath != inst2.BackupPath {
		t.Fatalf("BackupPath = %q, want fallback %q", rr.BackupPath, inst2.BackupPath)
	}
	gotRaw, _ := os.ReadFile(cfgPath)
	var restored map[string]any
	if err := json.Unmarshal(gotRaw, &restored); err != nil {
		t.Fatalf("restored JSON invalid: %v\n%s", err, string(gotRaw))
	}
	servers := restored["mcpServers"].(map[string]any)
	if _, hasA4sx := servers[ServerKey]; hasA4sx {
		t.Fatalf("fallback restore must strip our old entry instead of resurrecting it:\n%s", string(gotRaw))
	}
	if _, ok := servers["mine"]; !ok {
		t.Fatalf("user server 'mine' lost on fallback restore:\n%s", string(gotRaw))
	}
	if _, ok := servers["other"]; !ok {
		t.Fatalf("original server 'other' lost on fallback restore:\n%s", string(gotRaw))
	}
}

func TestCDLastFolderAndTargetSymlinkRefusedAcrossOperations(t *testing.T) {
	t.Run("last_folder_symlink_refused_by_install_uninstall_restore_status_and_atomic_write", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "a", "b", "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		orig := `{"mcpServers":{"other":{"command":"/bin/other"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatalf("setup Install: %v", err)
		}
		installedBytes, _ := os.ReadFile(cfgPath)

		// Swap the last folder (`Claude`) to a symlink/junction pointing at victimClaude.
		movedClaude := filepath.Join(tmp, "claude-orig")
		victimClaude := filepath.Join(tmp, "victim-claude")
		if err := os.MkdirAll(victimClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		victimCfg := filepath.Join(victimClaude, ConfigFileName)
		if err := os.WriteFile(victimCfg, installedBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		victimBak := filepath.Join(victimClaude, filepath.Base(inst.BackupPath))
		if err := os.WriteFile(victimBak, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(claudeDir, movedClaude); err != nil {
			t.Fatal(err)
		}
		makeDirSymlinkOrJunction(t, claudeDir, victimClaude)

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Install with symlinked last folder: want ErrSymlinkRefused, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Uninstall with symlinked last folder: want ErrSymlinkRefused, got %v", err)
		}
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Restore with symlinked last folder: want ErrSymlinkRefused, got %v", err)
		}
		if err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"replaced":true}`), true, installedBytes); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("writeConfigAtomicChecked with symlinked last folder: want ErrSymlinkRefused, got %v", err)
		}
		st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		if !st.SymlinkDetected || !slices.Contains(st.Issues, "symlink_refused") {
			t.Fatalf("expected symlink_refused in CheckStatus, got %+v", st)
		}
		if got, _ := os.ReadFile(victimCfg); string(got) != string(installedBytes) {
			t.Fatalf("victim config modified through symlinked last folder")
		}
		if extra := listDirNamesExcept(t, victimClaude, ConfigFileName); len(extra) != 1 || extra[0] != filepath.Base(inst.BackupPath) {
			t.Fatalf("unexpected files created in victimClaude: %v", extra)
		}
	})

	t.Run("pre_rename_last_folder_symlink_swap_refused", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "a", "b", "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		orig := []byte(`{"mcpServers":{"other":{"command":"/bin/other"}}}`)
		if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}

		victimClaude := filepath.Join(tmp, "victim-claude")
		if err := os.MkdirAll(victimClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		victimCfg := filepath.Join(victimClaude, ConfigFileName)
		if err := os.WriteFile(victimCfg, orig, 0o600); err != nil {
			t.Fatal(err)
		}

		probe := filepath.Join(tmp, "probe-dir-link")
		makeDirSymlinkOrJunction(t, probe, victimClaude)
		_ = os.Remove(probe)

		movedClaude := filepath.Join(tmp, "claude-moved")
		onceBeforeReplace(t, func() {
			if err := os.Rename(claudeDir, movedClaude); err != nil {
				t.Errorf("rename claudeDir -> movedClaude: %v", err)
				return
			}
			makeDirSymlinkOrJunction(t, claudeDir, victimClaude)
		})

		err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"replaced":true}`), true, orig)
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("writeConfigAtomicChecked on pre-rename last-folder swap: want ErrSymlinkRefused, got %v", err)
		}
		if got, _ := os.ReadFile(victimCfg); string(got) != string(orig) {
			t.Fatalf("victim config modified via pre-rename last-folder swap: %q", string(got))
		}
		if extra := listDirNamesExcept(t, victimClaude, ConfigFileName); len(extra) != 0 {
			t.Fatalf("unexpected files created in victimClaude during pre-rename swap: %v", extra)
		}
	})

	t.Run("settings_file_symlink_refused_by_install_uninstall_restore_status", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		victim := filepath.Join(tmp, "victim.json")
		victimBody := `{"mcpServers":{"keep":{"command":"/bin/keep"}}}`
		if err := os.WriteFile(victim, []byte(victimBody), 0o600); err != nil {
			t.Fatal(err)
		}
		makeFileSymlink(t, cfgPath, victim)

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Install on symlinked settings file: want ErrSymlinkRefused, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Uninstall on symlinked settings file: want ErrSymlinkRefused, got %v", err)
		}
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Restore on symlinked settings file: want ErrSymlinkRefused, got %v", err)
		}
		st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		if !st.SymlinkDetected || !slices.Contains(st.Issues, "symlink_refused") {
			t.Fatalf("expected symlink_refused in CheckStatus, got %+v", st)
		}
		if got, _ := os.ReadFile(victim); string(got) != victimBody {
			t.Fatalf("victim file mutated through symlinked settings file: %q", string(got))
		}
	})
}
