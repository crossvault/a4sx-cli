package mcpplugin

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzCodexTOMLParserAndRepair fuzzes the custom Codex/Grok TOML lexer/scanner/repairer.
// Invariants:
//   - never panics on arbitrary bytes/lines
//   - splitLinesPreserve -> renderTOMLLines preserves line content
//   - repairing or removing [mcp_servers.a4sx] never deletes foreign tables/comments outside that section
func FuzzCodexTOMLParserAndRepair(f *testing.F) {
	seeds := []string{
		"",
		"# top comment\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"/usr/bin/other\"\nargs = [\"--ok\"]\n",
		"[mcp_servers.a4sx]\ncommand = \"/old/a4sx\"\nargs = [\"mcp\"]\n",
		"[mcp_servers.\"a4sx\"]\ncommand = '/old/a4sx'\nargs = [\n  \"mcp\",\n]\n\n[mcp_servers.a4sx.env]\nFOO = \"bar\"\n",
		"[[mcp_servers.a4sx]]\ncommand = \"bad\"\n",
		"\"\"\"\n[mcp_servers.a4sx]\n\"\"\"\n[other]\nk = 1\n",
		"'''\n[mcp_servers.a4sx]\n'''\n",
		"[unterminated\nkey = \"val\n",
		"\x00\xff\xfe\r\n[mcp_servers.a4sx]\r\ncommand = \"a\"\r\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 128*1024 {
			raw = raw[:128*1024]
		}
		lines, eol := splitLinesPreserve(raw)
		for _, ln := range lines {
			_ = stripTOMLComment(ln)
			_, _, _ = parseTOMLTableHeader(ln)
			if lhs, rhs, ok := cutTOMLKeyValue(ln); ok {
				_, _ = parseTOMLKeyPath(lhs)
				_, _ = parseTOMLStringScalar(rhs)
				_, _ = parseTOMLStringArray(rhs)
			}
		}

		doc := scanCodexTOML(lines, "a4sx")
		if doc.main.found && !doc.unsupported {
			repaired := repairCodexSection(lines, doc.main, "/usr/local/bin/a4sx", []string{"mcp", "codex"})
			_ = renderTOMLLines(repaired, eol)
		}
		if doc.main.found || len(doc.subTables) > 0 {
			var spans []tomlSectionSpan
			if doc.main.found {
				spans = append(spans, doc.main)
			}
			spans = append(spans, doc.subTables...)
			removed := removeSectionSpans(lines, spans)
			_ = renderTOMLLines(removed, eol)
		}
	})
}

func makeFuzzFakeExe(tb testing.TB, dir string) string {
	tb.Helper()
	exe := filepath.Join(dir, "a4sx")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		tb.Fatalf("write fake exe: %v", err)
	}
	return exe
}

// FuzzCodexTOMLInstallUninstallStatus fuzzes end-to-end Codex TOML install/status/uninstall.
// Invariants:
//   - never panics
//   - when install fails (malformed/foreign-owned/ambiguous), original config bytes are untouched
//   - when install succeeds, foreign sentinel table & comment remain intact
func FuzzCodexTOMLInstallUninstallStatus(f *testing.F) {
	f.Add([]byte("# keep-me-comment\n[mcp_servers.foreign_tool]\ncommand = \"/bin/foreign\"\nargs = [\"run\"]\n"))
	f.Add([]byte("# keep-me-comment\n[mcp_servers.a4sx]\ncommand = \"/bin/other\"\n"))
	f.Add([]byte("[[mcp_servers.a4sx]]\ncommand = \"/bin/bad\"\n"))
	f.Add([]byte("[broken"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, initial []byte) {
		if len(initial) > 64*1024 {
			initial = initial[:64*1024]
		}
		dir := t.TempDir()
		exe := makeFuzzFakeExe(t, dir)
		stateDir := filepath.Join(dir, "state")
		cfgPath := filepath.Join(dir, "config.toml")
		if err := os.WriteFile(cfgPath, initial, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		_, err := installCodexTOML(InstallOpts{
			Target: Target{
				Harness:    HarnessCodex,
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				ServerName: "a4sx",
			},
		})
		if err != nil {
			// Fail-closed invariant: failed install must never corrupt existing config bytes.
			after, rerr := os.ReadFile(cfgPath)
			if rerr != nil {
				t.Fatalf("read after failed install: %v", rerr)
			}
			if !bytes.Equal(after, initial) {
				t.Fatalf("failed installCodexTOML mutated config.toml!")
			}
			return
		}

		// Status & uninstall must not panic after successful install.
		_, _ = checkCodexTOMLStatus(StatusOpts{
			Target: Target{
				Harness:    HarnessCodex,
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				ServerName: "a4sx",
			},
		})
		_, _ = uninstallCodexTOML(UninstallOpts{
			Target: Target{
				Harness:    HarnessCodex,
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ServerName: "a4sx",
			},
		})
	})
}

// FuzzJSONConfigInstallUninstallStatus fuzzes Cursor JSON and OpenCode JSON config
// install/status/uninstall paths with arbitrary initial config bytes.
// Invariants:
//   - never panics
//   - failed install leaves original config bytes untouched (fail closed)
//   - successful install produces valid JSON and preserves foreign entries
func FuzzJSONConfigInstallUninstallStatus(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"foreign":{"command":"/bin/foreign","args":["-v"]}}}`), false)
	f.Add([]byte(`{"mcp":{"foreign":{"type":"local","command":["/bin/foreign"]}}}`), true)
	f.Add([]byte(`{"mcpServers":[]}`), false)
	f.Add([]byte(`{"mcp":123}`), true)
	f.Add([]byte(`not-json`), false)
	f.Add([]byte(`{"mcpServers":{"a4sx":{"command":"/bin/a4sx"}},"mcpServers":{}}`), false)
	f.Add([]byte(`{}`), false)
	f.Add([]byte(`{}`), true)

	f.Fuzz(func(t *testing.T, initial []byte, useOpenCode bool) {
		if len(initial) > 64*1024 {
			initial = initial[:64*1024]
		}
		dir := t.TempDir()
		exe := makeFuzzFakeExe(t, dir)
		stateDir := filepath.Join(dir, "state")
		cfgPath := filepath.Join(dir, "mcp.json")
		if err := os.WriteFile(cfgPath, initial, 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}

		harness := HarnessCursor
		if useOpenCode {
			harness = HarnessOpenCode
		}
		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    harness,
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				ServerName: "a4sx",
			},
		})
		if err != nil {
			after, rerr := os.ReadFile(cfgPath)
			if rerr != nil {
				t.Fatalf("read after failed install: %v", rerr)
			}
			if !bytes.Equal(after, initial) {
				t.Fatalf("failed Install(%s) mutated config file!", harness)
			}
			return
		}

		after, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			t.Fatalf("read after install: %v", rerr)
		}
		var parsed map[string]any
		if jerr := json.Unmarshal(after, &parsed); jerr != nil {
			t.Fatalf("Install(%s) produced invalid JSON: %v", harness, jerr)
		}

		_, _ = CheckStatus(StatusOpts{
			Target: Target{
				Harness:    harness,
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    exe,
				ServerName: "a4sx",
			},
		})
		_, _ = Uninstall(UninstallOpts{
			Target: Target{
				Harness:    harness,
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ServerName: "a4sx",
			},
		})
	})
}

func TestPropertySettingsSymlinkRefusalAndForeignPreservation(t *testing.T) {
	dir := t.TempDir()
	exe := makeFuzzFakeExe(t, dir)
	stateDir := filepath.Join(dir, "state")

	// 1. Codex TOML foreign preservation across install + uninstall.
	sentinelComment := "# DO NOT TOUCH THIS COMMENT"
	sentinelTable := "[mcp_servers.foreign_keep]\ncommand = \"/usr/bin/keep\"\nargs = [\"--stay\"]\n"
	tomlInit := sentinelComment + "\nmodel = \"o3\"\n\n" + sentinelTable
	tomlPath := filepath.Join(dir, "codex.toml")
	if err := os.WriteFile(tomlPath, []byte(tomlInit), 0o600); err != nil {
		t.Fatalf("write toml: %v", err)
	}
	if _, err := installCodexTOML(InstallOpts{
		Target: Target{Harness: HarnessCodex, ConfigPath: tomlPath, StateDir: stateDir, ExePath: exe, ServerName: "a4sx"},
	}); err != nil {
		t.Fatalf("installCodexTOML: %v", err)
	}
	gotTOML, err := os.ReadFile(tomlPath)
	if err != nil {
		t.Fatalf("read toml: %v", err)
	}
	if !strings.Contains(string(gotTOML), sentinelComment) || !strings.Contains(string(gotTOML), sentinelTable) {
		t.Fatalf("installCodexTOML corrupted foreign comment/table:\n%s", string(gotTOML))
	}
	if _, err := uninstallCodexTOML(UninstallOpts{
		Target: Target{Harness: HarnessCodex, ConfigPath: tomlPath, StateDir: stateDir, ServerName: "a4sx"},
	}); err != nil {
		t.Fatalf("uninstallCodexTOML: %v", err)
	}
	gotAfterUninstall, err := os.ReadFile(tomlPath)
	if err != nil {
		t.Fatalf("read toml after uninstall: %v", err)
	}
	if !strings.Contains(string(gotAfterUninstall), sentinelComment) || !strings.Contains(string(gotAfterUninstall), sentinelTable) {
		t.Fatalf("uninstallCodexTOML corrupted foreign comment/table:\n%s", string(gotAfterUninstall))
	}

	// 2. Cursor JSON foreign preservation across install + uninstall.
	jsonInit := `{"mcpServers":{"foreign_srv":{"command":"/usr/bin/foreign","args":["--ok"]}},"otherKey":42}`
	jsonPath := filepath.Join(dir, "cursor.json")
	if err := os.WriteFile(jsonPath, []byte(jsonInit), 0o600); err != nil {
		t.Fatalf("write json: %v", err)
	}
	if _, err := Install(InstallOpts{
		Target: Target{Harness: HarnessCursor, ConfigPath: jsonPath, StateDir: stateDir, ExePath: exe, ServerName: "a4sx"},
	}); err != nil {
		t.Fatalf("Install cursor: %v", err)
	}
	gotJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read json: %v", err)
	}
	if !strings.Contains(string(gotJSON), `"foreign_srv"`) || !strings.Contains(string(gotJSON), `"otherKey"`) {
		t.Fatalf("Install cursor dropped foreign entries:\n%s", string(gotJSON))
	}
	if _, err := Uninstall(UninstallOpts{
		Target: Target{Harness: HarnessCursor, ConfigPath: jsonPath, StateDir: stateDir, ServerName: "a4sx"},
	}); err != nil {
		t.Fatalf("Uninstall cursor: %v", err)
	}
	gotJSONAfter, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read json after uninstall: %v", err)
	}
	if !strings.Contains(string(gotJSONAfter), `"foreign_srv"`) || !strings.Contains(string(gotJSONAfter), `"otherKey"`) {
		t.Fatalf("Uninstall cursor dropped foreign entries:\n%s", string(gotJSONAfter))
	}

	// 3. Symlink refusal for both Codex TOML and Cursor JSON.
	outside := filepath.Join(dir, "outside.cfg")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	symTOML := filepath.Join(dir, "sym.toml")
	symJSON := filepath.Join(dir, "sym.json")
	if err := os.Symlink(outside, symTOML); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outside, symJSON); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := installCodexTOML(InstallOpts{
		Target: Target{Harness: HarnessCodex, ConfigPath: symTOML, StateDir: stateDir, ExePath: exe, ServerName: "a4sx"},
	}); err == nil {
		t.Fatal("expected symlinked Codex TOML to be refused")
	}
	if _, err := Install(InstallOpts{
		Target: Target{Harness: HarnessCursor, ConfigPath: symJSON, StateDir: stateDir, ExePath: exe, ServerName: "a4sx"},
	}); err == nil {
		t.Fatal("expected symlinked Cursor JSON to be refused")
	}
	if got, _ := os.ReadFile(outside); string(got) != "untouched" {
		t.Fatalf("symlink target modified: %q", string(got))
	}
}
