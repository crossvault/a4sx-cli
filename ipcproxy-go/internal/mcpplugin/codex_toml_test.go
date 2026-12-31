package mcpplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func findPythonTomllib(t *testing.T) string {
	t.Helper()
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	var cands []string
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			cands = append(cands, p)
		}
	}
	// Scan every PATH entry so a leading WindowsApps Store stub (rc=9009) cannot shadow real Python.
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, name := range names {
			exe := name
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(exe), ".exe") {
				exe += ".exe"
			}
			p := filepath.Join(dir, exe)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				cands = append(cands, p)
			}
		}
	}
	seen := make(map[string]bool, len(cands))
	for _, p := range cands {
		key := p
		if runtime.GOOS == "windows" {
			key = strings.ToLower(filepath.Clean(p))
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out, err := exec.Command(p, "-I", "-c", "import sys, tomllib; print(sys.version_info[0])").Output()
		if err == nil && strings.TrimSpace(string(out)) == "3" {
			return p
		}
	}
	t.Skip("python3 with tomllib not found in PATH")
	return ""
}

// parseTOMLStrict validates raw TOML bytes with Python 3.11+ stdlib tomllib.loads
// and returns the decoded document map.
func parseTOMLStrict(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	py := findPythonTomllib(t)
	cmd := exec.Command(py, "-c", "import json, sys, tomllib; print(json.dumps(tomllib.loads(sys.stdin.read())))")
	cmd.Stdin = bytes.NewReader(raw)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("strict TOML parse failed (%v): %s\n--- TOML ---\n%s", err, strings.TrimSpace(stderr.String()), string(raw))
	}
	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("decode tomllib JSON output: %v\nstdout=%s", err, stdout.String())
	}
	return doc
}

func makeFakeExe(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho "+name+"\n"), 0o700); err != nil {
		t.Fatalf("write fake exe %s: %v", name, err)
	}
	return p
}

func TestCodexAndGrokTOMLSubTablesUninstall(t *testing.T) {
	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			cases := []struct {
				name  string
				build func(exe string) string
			}{
				{
					name: "unquoted_subtables_and_array",
					build: func(exe string) string {
						return "# header comment\n" +
							"[mcp_servers.a4sx-mesh]\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
							"[mcp_servers.other]\n" +
							`command = "/usr/bin/other-mcp"` + "\n\n" +
							"[mcp_servers.a4sx-mesh.tools.send_message]\n" +
							`approval_mode = "approve"` + "\n\n" +
							"[[mcp_servers.a4sx-mesh.hooks]]\n" +
							`name = "audit"` + "\n\n" +
							"[mcp_servers.a4sx-mesh-other]\n" +
							`command = "/usr/bin/unrelated-prefix"` + "\n"
					},
				},
				{
					name: "quoted_double_and_single_subtables",
					build: func(exe string) string {
						return `[mcp_servers."a4sx-mesh"]` + "\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
							`[mcp_servers."a4sx-mesh".tools.send_message]` + "\n" +
							`approval_mode = "approve"` + "\n\n" +
							`[mcp_servers.'a4sx-mesh'.env]` + "\n" +
							`FOO = "bar"` + "\n\n" +
							"[mcp_servers.a4sx-mesh-other]\n" +
							`command = "/usr/bin/unrelated-prefix"` + "\n\n" +
							"[mcp_servers.other]\n" +
							`command = "/usr/bin/other-mcp"` + "\n"
					},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tmp := t.TempDir()
					exe := makeFakeExe(t, tmp, "a4sx")
					cfg := filepath.Join(tmp, "config.toml")
					stateDir := filepath.Join(tmp, "state")

					seed := tc.build(exe)
					parseTOMLStrict(t, []byte(seed))
					if err := os.WriteFile(cfg, []byte(seed), 0o600); err != nil {
						t.Fatal(err)
					}

					res, err := UninstallHarness(HarnessUninstallOpts{
						Harness:    harness,
						ConfigPath: cfg,
						StateDir:   stateDir,
						ExePath:    exe,
					})
					if err != nil {
						t.Fatalf("UninstallHarness(%s/%s): %v", harness, tc.name, err)
					}
					if !res.Removed {
						t.Fatalf("expected Removed=true")
					}
					if res.BackupPath == "" {
						t.Fatalf("expected backup to be created when removing sub-tables")
					}
					bak, err := os.ReadFile(res.BackupPath)
					if err != nil {
						t.Fatalf("read backup: %v", err)
					}
					if string(bak) != seed {
						t.Fatalf("backup mismatch:\ngot:\n%s\nwant:\n%s", string(bak), seed)
					}

					after, err := os.ReadFile(cfg)
					if err != nil {
						t.Fatal(err)
					}
					doc := parseTOMLStrict(t, after)
					servers, ok := doc["mcp_servers"].(map[string]any)
					if !ok {
						t.Fatalf("mcp_servers missing after uninstall: %#v", doc)
					}
					if _, exists := servers["a4sx-mesh"]; exists {
						t.Fatalf("a4sx-mesh or its sub-tables still present after uninstall:\n%s", string(after))
					}
					if _, exists := servers["other"]; !exists {
						t.Fatalf("unrelated [mcp_servers.other] lost:\n%s", string(after))
					}
					if _, exists := servers["a4sx-mesh-other"]; !exists {
						t.Fatalf("unrelated [mcp_servers.a4sx-mesh-other] lost:\n%s", string(after))
					}
				})
			}
		})
	}
}

func TestCodexAndGrokTOMLInstallAndRepairPreservesSubTablesAndExtraKeys(t *testing.T) {
	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			tmp := t.TempDir()
			exe1 := makeFakeExe(t, tmp, "a4sx-v1")
			exe2 := makeFakeExe(t, tmp, "a4sx-v2")
			cfg := filepath.Join(tmp, "config.toml")
			stateDir := filepath.Join(tmp, "state")

			// Initial install with exe1.
			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe1,
			}); err != nil {
				t.Fatalf("initial install: %v", err)
			}

			// User customizes [mcp_servers.a4sx-mesh] with extra keys, multiline args, comments, and a sub-table.
			customized := "# user top comment\n" +
				"[mcp_servers.a4sx-mesh]\n" +
				"# keep my custom timeout\n" +
				"command = " + `"` + filepath.ToSlash(exe1) + `"` + "\n" +
				"args = [\n" +
				"    \"mcp-plugin\",\n" +
				"    \"mcp\",\n" +
				"]\n" +
				"startup_timeout_sec = 30\n" +
				"tool_timeout_sec = 60\n" +
				"enabled = true\n\n" +
				"# keep sub-table comment\n" +
				"[mcp_servers.a4sx-mesh.tools.send_message]\n" +
				"approval_mode = \"approve\"\n\n" +
				"[mcp_servers.other]\n" +
				"command = \"/usr/bin/other\"\n"
			parseTOMLStrict(t, []byte(customized))
			if err := os.WriteFile(cfg, []byte(customized), 0o600); err != nil {
				t.Fatal(err)
			}

			// Repair / upgrade to exe2.
			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe2,
			}); err != nil {
				t.Fatalf("repair install: %v", err)
			}

			after, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			doc := parseTOMLStrict(t, after)
			servers := doc["mcp_servers"].(map[string]any)
			ours, ok := servers["a4sx-mesh"].(map[string]any)
			if !ok {
				t.Fatalf("missing a4sx-mesh after repair:\n%s", string(after))
			}
			if got := ours["command"]; got != exe2 {
				t.Fatalf("command = %v, want %q", got, exe2)
			}
			rawArgs, _ := ours["args"].([]any)
			gotArgs := make([]string, len(rawArgs))
			for i, a := range rawArgs {
				gotArgs[i], _ = a.(string)
			}
			wantArgs := []string{"mcp-plugin", "mcp", "--harness", harness}
			if !slices.Equal(gotArgs, wantArgs) {
				t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
			}
			if ours["startup_timeout_sec"] != float64(30) {
				t.Fatalf("startup_timeout_sec lost: %#v", ours)
			}
			if ours["tool_timeout_sec"] != float64(60) {
				t.Fatalf("tool_timeout_sec lost: %#v", ours)
			}
			if ours["enabled"] != true {
				t.Fatalf("enabled lost: %#v", ours)
			}
			tools, _ := ours["tools"].(map[string]any)
			sendMsg, _ := tools["send_message"].(map[string]any)
			if sendMsg["approval_mode"] != "approve" {
				t.Fatalf("sub-table [mcp_servers.a4sx-mesh.tools.send_message] lost:\n%s", string(after))
			}
			if !strings.Contains(string(after), "# keep my custom timeout") || !strings.Contains(string(after), "# keep sub-table comment") {
				t.Fatalf("user comments lost on repair:\n%s", string(after))
			}
			if _, ok := servers["other"]; !ok {
				t.Fatalf("unrelated [mcp_servers.other] lost:\n%s", string(after))
			}
		})
	}
}

func TestCodexAndGrokTOMLRefusesInlineAndDottedKeys(t *testing.T) {
	cases := []struct {
		name string
		toml string
	}{
		{
			name: "inline_mcp_servers",
			toml: "mcp_servers = { other = { command = \"x\" } }\n",
		},
		{
			name: "dotted_self_command",
			toml: "mcp_servers.a4sx-mesh.command = \"x\"\n",
		},
		{
			name: "dotted_self_inline",
			toml: "mcp_servers.a4sx-mesh = { command = \"x\" }\n",
		},
		{
			name: "dotted_quoted_self",
			toml: "mcp_servers.\"a4sx-mesh\".command = \"x\"\n",
		},
		{
			name: "table_mcp_servers_inline_self",
			toml: "[mcp_servers]\na4sx-mesh = { command = \"x\" }\n",
		},
		{
			name: "table_mcp_servers_dotted_self",
			toml: "[mcp_servers]\na4sx-mesh.command = \"x\"\n",
		},
	}

	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					parseTOMLStrict(t, []byte(tc.toml))
					tmp := t.TempDir()
					exe := makeFakeExe(t, tmp, "a4sx")
					cfgDir := filepath.Join(tmp, "cfg")
					if err := os.MkdirAll(cfgDir, 0o700); err != nil {
						t.Fatal(err)
					}
					cfg := filepath.Join(cfgDir, "config.toml")
					stateDir := filepath.Join(tmp, "state")
					if err := os.WriteFile(cfg, []byte(tc.toml), 0o600); err != nil {
						t.Fatal(err)
					}

					for _, force := range []bool{false, true} {
						if _, err := InstallHarness(HarnessInstallOpts{
							Harness:    harness,
							ConfigPath: cfg,
							StateDir:   stateDir,
							ExePath:    exe,
							Force:      force,
						}); !errors.Is(err, ErrMalformedConfig) || !errors.Is(err, ErrUnsupportedTOML) {
							t.Fatalf("InstallHarness(force=%t): got %v, want ErrMalformedConfig+ErrUnsupportedTOML", force, err)
						}
						if _, err := UninstallHarness(HarnessUninstallOpts{
							Harness:    harness,
							ConfigPath: cfg,
							StateDir:   stateDir,
							ExePath:    exe,
							Force:      force,
						}); !errors.Is(err, ErrMalformedConfig) || !errors.Is(err, ErrUnsupportedTOML) {
							t.Fatalf("UninstallHarness(force=%t): got %v, want ErrMalformedConfig+ErrUnsupportedTOML", force, err)
						}
					}

					got, err := os.ReadFile(cfg)
					if err != nil {
						t.Fatal(err)
					}
					if string(got) != tc.toml {
						t.Fatalf("file modified on refusal:\ngot:\n%q\nwant:\n%q", string(got), tc.toml)
					}
					entries, err := os.ReadDir(cfgDir)
					if err != nil {
						t.Fatal(err)
					}
					if len(entries) != 1 {
						t.Fatalf("expected no backup/temp files in %s, found %d entries", cfgDir, len(entries))
					}

					st, err := CheckHarnessStatus(HarnessStatusOpts{
						Harness:    harness,
						ConfigPath: cfg,
						StateDir:   stateDir,
						ExePath:    exe,
					})
					if err != nil {
						t.Fatalf("CheckHarnessStatus: %v", err)
					}
					if !slices.Contains(st.Issues, "unsupported_toml_syntax") {
						t.Fatalf("expected unsupported_toml_syntax issue, got %v", st.Issues)
					}
				})
			}
		})
	}
}

func TestCodexAndGrokTOMLPreservesCommentsOnUninstall(t *testing.T) {
	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			cases := []struct {
				name string
				seed func(exe string) string
			}{
				{
					name: "middle_section_comments_before_next_table",
					seed: func(exe string) string {
						return "[mcp_servers.first]\n" +
							`command = "/usr/bin/first"` + "\n\n" +
							"[mcp_servers.a4sx-mesh]\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
							"# Keep this comment belonging to second\n" +
							"# And this second comment line\n" +
							"[mcp_servers.second]\n" +
							`command = "/usr/bin/second"` + "\n"
					},
				},
				{
					name: "top_section_comments_before_next_table",
					seed: func(exe string) string {
						return "[mcp_servers.a4sx-mesh]\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
							"# Keep this comment belonging to second\n" +
							"[mcp_servers.second]\n" +
							`command = "/usr/bin/second"` + "\n"
					},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tmp := t.TempDir()
					exe := makeFakeExe(t, tmp, "a4sx")
					cfg := filepath.Join(tmp, "config.toml")
					stateDir := filepath.Join(tmp, "state")

					raw := tc.seed(exe)
					parseTOMLStrict(t, []byte(raw))
					if err := os.WriteFile(cfg, []byte(raw), 0o600); err != nil {
						t.Fatal(err)
					}

					res, err := UninstallHarness(HarnessUninstallOpts{
						Harness:    harness,
						ConfigPath: cfg,
						StateDir:   stateDir,
						ExePath:    exe,
					})
					if err != nil {
						t.Fatalf("uninstall: %v", err)
					}
					if !res.Removed {
						t.Fatalf("expected Removed=true")
					}
					after, err := os.ReadFile(cfg)
					if err != nil {
						t.Fatal(err)
					}
					doc := parseTOMLStrict(t, after)
					servers := doc["mcp_servers"].(map[string]any)
					if _, exists := servers["a4sx-mesh"]; exists {
						t.Fatalf("a4sx-mesh still present:\n%s", string(after))
					}
					if _, exists := servers["second"]; !exists {
						t.Fatalf("second missing:\n%s", string(after))
					}
					if !strings.Contains(string(after), "# Keep this comment belonging to second") {
						t.Fatalf("comment before next table was deleted:\n%s", string(after))
					}
				})
			}
		})
	}
}

func TestCodexAndGrokTOMLForeignCommandWithManifestAndBackup(t *testing.T) {
	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			tmp := t.TempDir()
			exe := makeFakeExe(t, tmp, "a4sx")
			cfgDir := filepath.Join(tmp, "cfg")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(cfgDir, "config.toml")
			stateDir := filepath.Join(tmp, "state")

			// 1. Install cleanly so a valid manifest record exists for cfg.
			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
			}); err != nil {
				t.Fatalf("initial install: %v", err)
			}

			// 2. User replaces [mcp_servers.a4sx-mesh] with a foreign command.
			foreignTOML := "[mcp_servers.a4sx-mesh]\n" +
				`command = "/usr/local/bin/someone-elses-tool"` + "\n" +
				`args = ["--serve"]` + "\n\n" +
				"[mcp_servers.keep]\n" +
				`command = "/usr/bin/keep"` + "\n"
			parseTOMLStrict(t, []byte(foreignTOML))
			if err := os.WriteFile(cfg, []byte(foreignTOML), 0o600); err != nil {
				t.Fatal(err)
			}

			beforeEntries, _ := os.ReadDir(cfgDir)

			// 3. Install without Force -> refused with ErrForeignEntry, file unchanged.
			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
			}); !errors.Is(err, ErrForeignEntry) {
				t.Fatalf("Install without Force on foreign command with manifest: got %v, want ErrForeignEntry", err)
			}

			// 4. Uninstall without Force -> refused with ErrForeignEntry, file unchanged, no backup written.
			if _, err := UninstallHarness(HarnessUninstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
			}); !errors.Is(err, ErrForeignEntry) {
				t.Fatalf("Uninstall without Force on foreign command with manifest: got %v, want ErrForeignEntry", err)
			}
			got, _ := os.ReadFile(cfg)
			if string(got) != foreignTOML {
				t.Fatalf("config modified on ErrForeignEntry refusal")
			}
			afterRefuseEntries, _ := os.ReadDir(cfgDir)
			if len(afterRefuseEntries) != len(beforeEntries) {
				t.Fatalf("unexpected files created on ErrForeignEntry refusal")
			}

			// 5. Uninstall WITH Force -> removes entry, writes pre-edit backup matching foreignTOML, valid TOML.
			res, err := UninstallHarness(HarnessUninstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
				Force:      true,
			})
			if err != nil {
				t.Fatalf("Uninstall with Force: %v", err)
			}
			if !res.Removed {
				t.Fatalf("expected Removed=true")
			}
			if res.BackupPath == "" {
				t.Fatalf("expected backup to be created when force-removing foreign entry")
			}
			bak, err := os.ReadFile(res.BackupPath)
			if err != nil {
				t.Fatalf("read backup: %v", err)
			}
			if string(bak) != foreignTOML {
				t.Fatalf("backup mismatch:\ngot:\n%s\nwant:\n%s", string(bak), foreignTOML)
			}

			after, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			doc := parseTOMLStrict(t, after)
			servers := doc["mcp_servers"].(map[string]any)
			if _, exists := servers["a4sx-mesh"]; exists {
				t.Fatalf("a4sx-mesh still present after force uninstall:\n%s", string(after))
			}
			if _, exists := servers["keep"]; !exists {
				t.Fatalf("unrelated [mcp_servers.keep] lost:\n%s", string(after))
			}
		})
	}
}

func TestCodexAndGrokTOMLSecretFieldsAllFourForms(t *testing.T) {
	const (
		secretVal1 = "SUPER_SECRET_VALUE_ONE_9911"
		secretVal2 = "Bearer SUPER_SECRET_TOKEN_TWO_8822"
		secretVal3 = "SUPER_SECRET_QUOTED_THREE_7733"
		secretVal4 = "SUPER_SECRET_QUOTED_FOUR_6644"
	)

	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			cases := []struct {
				name       string
				build      func(exe string) string
				wantFields []string
			}{
				{
					name: "1_own_table",
					build: func(exe string) string {
						return "[mcp_servers.a4sx-mesh]\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
							"[mcp_servers.a4sx-mesh.env]\n" +
							`API_KEY = "` + secretVal1 + `"` + "\n\n" +
							"[mcp_servers.a4sx-mesh.http_headers]\n" +
							`Authorization = "` + secretVal2 + `"` + "\n"
					},
					wantFields: []string{
						"mcp_servers.a4sx-mesh.env.API_KEY",
						"mcp_servers.a4sx-mesh.http_headers.Authorization",
					},
				},
				{
					name: "2_inline_table",
					build: func(exe string) string {
						return "[mcp_servers.a4sx-mesh]\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n" +
							`env = { API_KEY = "` + secretVal1 + `" }` + "\n" +
							`http_headers = { Authorization = "` + secretVal2 + `" }` + "\n"
					},
					wantFields: []string{
						"mcp_servers.a4sx-mesh.env.API_KEY",
						"mcp_servers.a4sx-mesh.http_headers.Authorization",
					},
				},
				{
					name: "3_dotted_key",
					build: func(exe string) string {
						return "[mcp_servers.a4sx-mesh]\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n" +
							`env.API_KEY = "` + secretVal1 + `"` + "\n" +
							`http_headers.Authorization = "` + secretVal2 + `"` + "\n"
					},
					wantFields: []string{
						"mcp_servers.a4sx-mesh.env.API_KEY",
						"mcp_servers.a4sx-mesh.http_headers.Authorization",
					},
				},
				{
					name: "4a_quoted_table_headers",
					build: func(exe string) string {
						return `[mcp_servers."a4sx-mesh"]` + "\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n\n" +
							`[mcp_servers."a4sx-mesh".env]` + "\n" +
							`API_KEY = "` + secretVal1 + `"` + "\n\n" +
							`[mcp_servers.a4sx-mesh."http_headers"]` + "\n" +
							`"X-Auth" = "` + secretVal2 + `"` + "\n"
					},
					wantFields: []string{
						"mcp_servers.a4sx-mesh.env.API_KEY",
						"mcp_servers.a4sx-mesh.http_headers.X-Auth",
					},
				},
				{
					name: "4b_quoted_dotted_and_inline",
					build: func(exe string) string {
						return `[mcp_servers."a4sx-mesh"]` + "\n" +
							"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
							`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n" +
							`env."X-Token" = "` + secretVal3 + `"` + "\n" +
							`"env".TOKEN = "` + secretVal4 + `"` + "\n" +
							`"http_headers" = { "X-Auth" = "` + secretVal2 + `" }` + "\n"
					},
					wantFields: []string{
						"mcp_servers.a4sx-mesh.env.TOKEN",
						"mcp_servers.a4sx-mesh.env.X-Token",
						"mcp_servers.a4sx-mesh.http_headers.X-Auth",
					},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tmp := t.TempDir()
					exe := makeFakeExe(t, tmp, "a4sx")
					cfg := filepath.Join(tmp, "config.toml")
					stateDir := filepath.Join(tmp, "state")

					raw := tc.build(exe)
					parseTOMLStrict(t, []byte(raw))
					if err := os.WriteFile(cfg, []byte(raw), 0o600); err != nil {
						t.Fatal(err)
					}

					st, err := CheckHarnessStatus(HarnessStatusOpts{
						Harness:    harness,
						ConfigPath: cfg,
						StateDir:   stateDir,
						ExePath:    exe,
					})
					if err != nil {
						t.Fatalf("CheckHarnessStatus: %v", err)
					}
					if st.ZeroSecretsOK {
						t.Fatalf("expected ZeroSecretsOK=false, got true (status=%+v)", st)
					}
					if !slices.Contains(st.Issues, "unexpected_secret_fields") {
						t.Fatalf("expected unexpected_secret_fields in Issues, got %v", st.Issues)
					}
					if !slices.Equal(st.EnvNames, tc.wantFields) {
						t.Fatalf("EnvNames=%v, want %v", st.EnvNames, tc.wantFields)
					}

					// Verify plain-text and JSON status outputs fail and never leak secret values.
					var txtOut, jsonOut bytes.Buffer
					FormatStatusOutput(st, false, &txtOut)
					FormatStatusOutput(st, true, &jsonOut)
					for _, out := range []string{txtOut.String(), jsonOut.String()} {
						for _, field := range tc.wantFields {
							if !strings.Contains(out, field) {
								t.Fatalf("status output missing %q:\n%s", field, out)
							}
						}
						for _, secret := range []string{secretVal1, secretVal2, secretVal3, secretVal4} {
							if strings.Contains(out, secret) {
								t.Fatalf("status output leaked secret value %q:\n%s", secret, out)
							}
						}
					}
					if !strings.Contains(txtOut.String(), "installed: false") {
						t.Fatalf("expected installed: false in text status:\n%s", txtOut.String())
					}
					if rc := RunPlugin("status", []string{"--config", cfg, harness}, &bytes.Buffer{}, &bytes.Buffer{}); rc != 1 {
						t.Fatalf("RunPlugin(status) rc=%d, want 1", rc)
					}
				})
			}

			t.Run("clean_entry_ok", func(t *testing.T) {
				tmp := t.TempDir()
				exe := makeFakeExe(t, tmp, "a4sx")
				cfg := filepath.Join(tmp, "config.toml")
				stateDir := filepath.Join(tmp, "state")

				if _, err := InstallHarness(HarnessInstallOpts{
					Harness:    harness,
					ConfigPath: cfg,
					StateDir:   stateDir,
					ExePath:    exe,
				}); err != nil {
					t.Fatalf("InstallHarness: %v", err)
				}
				st, err := CheckHarnessStatus(HarnessStatusOpts{
					Harness:    harness,
					ConfigPath: cfg,
					StateDir:   stateDir,
					ExePath:    exe,
				})
				if err != nil {
					t.Fatalf("CheckHarnessStatus: %v", err)
				}
				if !st.ZeroSecretsOK || len(st.EnvNames) != 0 || len(st.Issues) != 0 {
					t.Fatalf("expected clean status, got %+v", st)
				}
			})
		})
	}
}

func TestCodexAndGrokTOMLInstallForceReplacesSubTablesWithBackup(t *testing.T) {
	for _, harness := range []string{HarnessCodex, HarnessGrok} {
		t.Run(harness, func(t *testing.T) {
			tmp := t.TempDir()
			exe := makeFakeExe(t, tmp, "a4sx")
			cfg := filepath.Join(tmp, "config.toml")
			stateDir := filepath.Join(tmp, "state")

			seed := "# top comment preserved\n" +
				`[mcp_servers."a4sx-mesh".env]` + "\n" +
				`BEFORE_KEY = "before-secret"` + "\n\n" +
				"[mcp_servers.a4sx-mesh]\n" +
				"command = " + `"` + filepath.ToSlash(exe) + `"` + "\n" +
				`args = ["mcp-plugin", "mcp", "--harness", "` + harness + `"]` + "\n" +
				`custom_flag = true` + "\n\n" +
				"[mcp_servers.other]\n" +
				`command = "/usr/bin/other-mcp"` + "\n\n" +
				"[mcp_servers.a4sx-mesh.http_headers]\n" +
				`Authorization = "Bearer after-secret"` + "\n\n" +
				"[mcp_servers.a4sx-mesh.tools.send_message]\n" +
				`approval_mode = "approve"` + "\n\n" +
				"[mcp_servers.a4sx-mesh-other]\n" +
				`command = "/usr/bin/unrelated-prefix"` + "\n"

			parseTOMLStrict(t, []byte(seed))
			if err := os.WriteFile(cfg, []byte(seed), 0o600); err != nil {
				t.Fatal(err)
			}

			// 1. Without --force: user's existing config and sub-tables must NOT be removed.
			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
				Force:      false,
			}); err != nil {
				t.Fatalf("InstallHarness(force=false): %v", err)
			}
			afterNoForce, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			docNoForce := parseTOMLStrict(t, afterNoForce)
			serversNoForce := docNoForce["mcp_servers"].(map[string]any)
			entryNoForce := serversNoForce["a4sx-mesh"].(map[string]any)
			if _, hasEnv := entryNoForce["env"]; !hasEnv {
				t.Fatalf("install without --force removed .env sub-table:\n%s", string(afterNoForce))
			}
			if _, hasHdr := entryNoForce["http_headers"]; !hasHdr {
				t.Fatalf("install without --force removed .http_headers sub-table:\n%s", string(afterNoForce))
			}
			if _, hasTools := entryNoForce["tools"]; !hasTools {
				t.Fatalf("install without --force removed .tools sub-table:\n%s", string(afterNoForce))
			}
			if entryNoForce["custom_flag"] != true {
				t.Fatalf("install without --force removed user key custom_flag:\n%s", string(afterNoForce))
			}

			// 2. With --force: replaces entry + removes all sub-tables, saves pre-edit backup, and reports backup path.
			preForceBytes := afterNoForce
			resForce, err := InstallHarness(HarnessInstallOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
				Force:      true,
			})
			if err != nil {
				t.Fatalf("InstallHarness(force=true): %v", err)
			}
			if resForce.BackupPath == "" {
				t.Fatalf("expected BackupPath to be set on install --force")
			}
			bakBytes, err := os.ReadFile(resForce.BackupPath)
			if err != nil {
				t.Fatalf("read backup %s: %v", resForce.BackupPath, err)
			}
			if !bytes.Equal(bakBytes, preForceBytes) {
				t.Fatalf("backup content mismatch:\ngot:\n%s\nwant:\n%s", string(bakBytes), string(preForceBytes))
			}

			// Verify FormatInstallOutput reports the backup copy's path in both text and JSON modes.
			var txtOut, jsonOut bytes.Buffer
			FormatInstallOutput(harness, resForce, false, &txtOut)
			FormatInstallOutput(harness, resForce, true, &jsonOut)
			if !strings.Contains(txtOut.String(), "backup") || !strings.Contains(txtOut.String(), resForce.BackupPath) {
				t.Fatalf("plain-text install output did not report backup path %q:\n%s", resForce.BackupPath, txtOut.String())
			}
			var jsonMap map[string]any
			if err := json.Unmarshal(jsonOut.Bytes(), &jsonMap); err != nil {
				t.Fatalf("unmarshal install JSON: %v", err)
			}
			if jsonMap["backup_path"] != resForce.BackupPath {
				t.Fatalf("JSON backup_path=%v, want %q", jsonMap["backup_path"], resForce.BackupPath)
			}

			// Verify rewritten config.toml is valid TOML, has clean a4sx-mesh entry with no sub-tables, and preserves unrelated entries.
			afterForce, err := os.ReadFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			docForce := parseTOMLStrict(t, afterForce)
			serversForce := docForce["mcp_servers"].(map[string]any)
			entryForce := serversForce["a4sx-mesh"].(map[string]any)
			if _, hasEnv := entryForce["env"]; hasEnv {
				t.Fatalf("install --force left .env sub-table:\n%s", string(afterForce))
			}
			if _, hasHdr := entryForce["http_headers"]; hasHdr {
				t.Fatalf("install --force left .http_headers sub-table:\n%s", string(afterForce))
			}
			if _, hasTools := entryForce["tools"]; hasTools {
				t.Fatalf("install --force left .tools sub-table:\n%s", string(afterForce))
			}
			if _, hasCustom := entryForce["custom_flag"]; hasCustom {
				t.Fatalf("install --force left extra key custom_flag:\n%s", string(afterForce))
			}
			if _, hasOther := serversForce["other"]; !hasOther {
				t.Fatalf("unrelated [mcp_servers.other] lost:\n%s", string(afterForce))
			}
			if _, hasOtherPrefix := serversForce["a4sx-mesh-other"]; !hasOtherPrefix {
				t.Fatalf("unrelated [mcp_servers.a4sx-mesh-other] lost:\n%s", string(afterForce))
			}
			if !strings.Contains(string(afterForce), "# top comment preserved") {
				t.Fatalf("top comment lost:\n%s", string(afterForce))
			}

			// Status check after --force must be completely clean.
			st, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:    harness,
				ConfigPath: cfg,
				StateDir:   stateDir,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("CheckHarnessStatus after force: %v", err)
			}
			if !st.EntryPresent || !st.ArgsValid || !st.ZeroSecretsOK || len(st.EnvNames) != 0 || len(st.Issues) != 0 {
				t.Fatalf("expected clean status after install --force, got %+v", st)
			}
		})
	}
}

// Repair #2 (#4408): repeated install without --force when a sub-table is present
// MUST NOT rewrite config.toml or create any new backup files when bytes are unchanged.
func TestCodexTOML_InstallWithoutForce_SubTableNoRewriteNoBackup(t *testing.T) {
	root := t.TempDir()
	exe := makeFakeExe(t, root, "a4sx")
	stateDir := filepath.Join(root, "state")
	cfgPath := filepath.Join(root, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}

	orig := "[mcp_servers.a4sx-mesh]\n" +
		"command = " + strconv.Quote(filepath.ToSlash(exe)) + "\n" +
		`args = ["mcp-plugin", "mcp", "--harness", "codex"]` + "\n\n" +
		"[mcp_servers.a4sx-mesh.env]\n" +
		`SECRET_TOKEN = "do-not-leak-me"` + "\n\n" +
		"[mcp_servers.a4sx-mesh.tools]\n" +
		"enabled = true\n"
	parseTOMLStrict(t, []byte(orig))
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(cfgPath, past, past); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		ts := time.Date(2026, 12, 25, 12, 0, i, 0, time.UTC)
		res, err := InstallHarness(HarnessInstallOpts{
			Harness:    HarnessCodex,
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Force:      false,
			Now:        func() time.Time { return ts },
		})
		if err != nil {
			t.Fatalf("run %d InstallHarness: %v", i+1, err)
		}
		if !res.AlreadyInstalled {
			t.Fatalf("run %d expected AlreadyInstalled=true when bytes unchanged, got %+v", i+1, res)
		}
		if res.BackupPath != "" {
			t.Fatalf("run %d expected no BackupPath, got %q", i+1, res.BackupPath)
		}
	}

	entries, err := os.ReadDir(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".bak.") {
			t.Fatalf("unexpected backup file created on no-op install: %s", e.Name())
		}
	}
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(past) {
		t.Fatalf("config.toml was rewritten! mtime=%v want %v", fi.ModTime(), past)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != orig {
		t.Fatalf("config.toml bytes changed:\ngot:  %q\nwant: %q", string(got), orig)
	}
}

// Small #5 (#4408): install --force names all removed sub-tables (names ONLY, never values),
// including both secret sub-tables (.env/.http_headers) and harmless ones (.tools), alongside the backup path.
func TestCodexTOML_InstallForce_ReportsRemovedSubTablesNamesOnly(t *testing.T) {
	root := t.TempDir()
	exe := makeFakeExe(t, root, "a4sx")
	stateDir := filepath.Join(root, "state")
	cfgPath := filepath.Join(root, "codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}

	orig := "[mcp_servers.a4sx-mesh]\n" +
		"command = " + strconv.Quote(filepath.ToSlash(exe)) + "\n" +
		`args = ["mcp-plugin", "mcp", "--harness", "codex"]` + "\n\n" +
		"[mcp_servers.a4sx-mesh.env]\n" +
		`API_KEY = "SUPER_SECRET_VALUE_999"` + "\n\n" +
		"[mcp_servers.a4sx-mesh.http_headers]\n" +
		`Authorization = "Bearer TOP_SECRET_TOKEN"` + "\n\n" +
		"[mcp_servers.a4sx-mesh.tools]\n" +
		"enabled = true\n"
	parseTOMLStrict(t, []byte(orig))
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := InstallHarness(HarnessInstallOpts{
		Harness:    HarnessCodex,
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Force:      true,
		Now:        func() time.Time { return time.Date(2026, 12, 25, 12, 5, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("InstallHarness --force: %v", err)
	}
	wantRemoved := []string{
		"mcp_servers.a4sx-mesh.env",
		"mcp_servers.a4sx-mesh.http_headers",
		"mcp_servers.a4sx-mesh.tools",
	}
	if !slices.Equal(res.RemovedSubTables, wantRemoved) {
		t.Fatalf("RemovedSubTables = %v, want %v", res.RemovedSubTables, wantRemoved)
	}
	if res.BackupPath == "" {
		t.Fatal("expected BackupPath to be set on --force rewrite")
	}

	var txtBuf bytes.Buffer
	FormatInstallOutput(HarnessCodex, res, false, &txtBuf)
	txt := txtBuf.String()
	if !strings.Contains(txt, "a4sx: backup "+res.BackupPath) {
		t.Fatalf("text output missing backup path: %s", txt)
	}
	if !strings.Contains(txt, "a4sx: removed_sub_tables mcp_servers.a4sx-mesh.env, mcp_servers.a4sx-mesh.http_headers, mcp_servers.a4sx-mesh.tools") {
		t.Fatalf("text output missing removed_sub_tables: %s", txt)
	}
	if strings.Contains(txt, "SUPER_SECRET_VALUE_999") || strings.Contains(txt, "TOP_SECRET_TOKEN") {
		t.Fatalf("text output leaked secret values: %s", txt)
	}

	var jsonBuf bytes.Buffer
	FormatInstallOutput(HarnessCodex, res, true, &jsonBuf)
	jsonStr := jsonBuf.String()
	if strings.Contains(jsonStr, "SUPER_SECRET_VALUE_999") || strings.Contains(jsonStr, "TOP_SECRET_TOKEN") {
		t.Fatalf("json output leaked secret values: %s", jsonStr)
	}
	var payload map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &payload); err != nil {
		t.Fatalf("parse json output: %v\n%s", err, jsonStr)
	}
	rawList, ok := payload["removed_sub_tables"].([]any)
	if !ok || len(rawList) != 3 {
		t.Fatalf("json output missing removed_sub_tables: %+v", payload)
	}
}

func TestParseTOMLStringScalarRejectsEmbeddedSingleQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{in: `'C:\bin\a4sx.exe'`, want: `C:\bin\a4sx.exe`, ok: true},
		{in: `''`, want: ``, ok: true},
		{in: `'foo' 'bar'`, want: ``, ok: false},
		{in: `'foo'bar'`, want: ``, ok: false},
		{in: `"a\"b"`, want: `a"b`, ok: true},
	}
	for _, tc := range cases {
		got, ok := parseTOMLStringScalar(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseTOMLStringScalar(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseTOMLStringArrayRejectsExtraCommas(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		ok   bool
	}{
		{in: `[]`, want: []string{}, ok: true},
		{in: `["a", "b"]`, want: []string{"a", "b"}, ok: true},
		{in: `["a", "b",]`, want: []string{"a", "b"}, ok: true},
		{in: `['a', 'b',]`, want: []string{"a", "b"}, ok: true},
		{in: `[, "a"]`, want: nil, ok: false},
		{in: `["a",, "b"]`, want: nil, ok: false},
		{in: `[,"a",]`, want: nil, ok: false},
		{in: `["a" "b"]`, want: nil, ok: false},
	}
	for _, tc := range cases {
		got, ok := parseTOMLStringArray(tc.in)
		if ok != tc.ok || !slices.Equal(got, tc.want) {
			t.Errorf("parseTOMLStringArray(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
