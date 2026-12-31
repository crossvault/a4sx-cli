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
	"strings"
	"testing"
	"time"
)

func writeFakeExe(t *testing.T, dir, name, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".exe") {
		name += ".exe"
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatalf("write fake exe: %v", err)
	}
	return p
}

func makeDirSymlinkOrJunction(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	if err := os.Symlink(targetDir, linkPath); err == nil {
		return
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetDir).CombinedOutput()
		if err != nil {
			t.Skipf("cannot create symlink or junction on Windows: %v (%s)", err, string(out))
		}
		return
	}
	t.Fatalf("os.Symlink(%q, %q) failed unexpectedly", targetDir, linkPath)
}

func makeFileSymlink(t *testing.T, linkPath, targetFile string) {
	t.Helper()
	if err := os.Symlink(targetFile, linkPath); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("file symlinks require elevated privileges or Developer Mode on Windows: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q): %v", targetFile, linkPath, err)
	}
}

func TestInstallFreshZeroSecretsManifestAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "harness", "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "a4sx-binary-v1")
	fixedTime := time.Date(2026, 12, 21, 22, 30, 0, 0, time.UTC)

	res, err := Install(InstallOpts{
		Target: Target{
			Harness:    "cursor",
			ConfigPath: cfgPath,
			RootDir:    tmp,
			StateDir:   stateDir,
			ExePath:    exe,
			Now:        func() time.Time { return fixedTime },
		},
	})
	if err != nil {
		t.Fatalf("fresh install failed: %v", err)
	}
	if !res.CreatedNew || res.AlreadyInstalled || res.BackupPath != "" {
		t.Fatalf("unexpected fresh install result: %+v", res)
	}
	if res.CommandSHA256 == "" || res.ConfigSHA256 == "" || res.EntrySHA256 == "" {
		t.Fatalf("expected non-empty SHA256 fields: %+v", res)
	}
	if res.InstalledAt != "2026-12-21T22:30:00Z" {
		t.Fatalf("InstalledAt = %q, want 2026-12-21T22:30:00Z", res.InstalledAt)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok {
		t.Fatalf("missing mcpServers: %v", doc)
	}
	entry, ok := servers[DefaultServerName].(map[string]any)
	if !ok {
		t.Fatalf("missing %s entry: %v", DefaultServerName, servers)
	}
	if entry["command"] != exe {
		t.Fatalf("command = %v, want %s", entry["command"], exe)
	}
	gotArgs, _ := entry["args"].([]any)
	wantArgs := []string{"mcp-plugin", "mcp", "--harness", "cursor"}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
	for i, w := range wantArgs {
		if gotArgs[i] != w {
			t.Fatalf("args[%d] = %v, want %q", i, gotArgs[i], w)
		}
	}
	if len(entry) != 2 {
		t.Fatalf("expected only command and args in entry, got %v", entry)
	}
	for _, forbidden := range []string{"token", "secret", "key", "password", "join", "env"} {
		if strings.Contains(strings.ToLower(string(raw)), `"`+forbidden+`"`) {
			t.Fatalf("written config must not contain %q: %s", forbidden, string(raw))
		}
	}

	// Verify install manifest location and fields.
	wantManifestPath := filepath.Join(stateDir, "a4sx", "cursor-plugin", InstallRecordName)
	if res.ManifestPath != wantManifestPath {
		t.Fatalf("ManifestPath = %q, want %q", res.ManifestPath, wantManifestPath)
	}
	manifest, _, exists, err := ReadManifest(stateDir, "cursor")
	if err != nil || !exists {
		t.Fatalf("ReadManifest: exists=%v err=%v", exists, err)
	}
	if manifest.CommandSHA256 != res.CommandSHA256 || manifest.ConfigPath != cfgPath || manifest.InstalledAt != "2026-12-21T22:30:00Z" {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// Verify private file permissions on Unix (0600) and Windows (owner-only DACL).
	assertPrivateFilePerm(t, cfgPath)
	assertPrivateFilePerm(t, res.ManifestPath)
}

func TestInstallMergePreservesUnrelatedKeysServersNumbersAndIdempotency(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "a4sx-v1")

	origJSON := `{
  "theme": "dark",
  "bigInt": 9007199254740993,
  "hugeInt": 12345678901234567891,
  "floatZero": 1.0,
  "sciNum": 1e2,
  "mcpServers": {
    "filesystem": {
      "command": "/usr/bin/npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {"FOO": "bar"}
    }
  }
}`
	origBytes := append([]byte{0xef, 0xbb, 0xbf}, []byte(origJSON)...)
	if err := os.WriteFile(cfgPath, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2026, 12, 21, 22, 45, 0, 0, time.UTC)
	res, err := Install(InstallOpts{
		Target: Target{
			Harness:    "cursor",
			ConfigPath: cfgPath,
			RootDir:    tmp,
			StateDir:   stateDir,
			ExePath:    exe,
			Now:        func() time.Time { return fixedTime },
		},
	})
	if err != nil {
		t.Fatalf("merge install failed: %v", err)
	}
	if res.CreatedNew || res.AlreadyInstalled {
		t.Fatalf("unexpected result flags: %+v", res)
	}
	wantBak := filepath.Join(cfgDir, "mcp.json.bak.20261221T224500Z")
	if res.BackupPath != wantBak {
		t.Fatalf("BackupPath = %q, want %q", res.BackupPath, wantBak)
	}
	bakBytes, err := os.ReadFile(res.BackupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(bakBytes, origBytes) {
		t.Fatalf("backup not byte-identical to original")
	}

	mergedRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"9007199254740993", "12345678901234567891", "1.0", "1e2", `"filesystem"`, `"FOO"`, `"theme"`} {
		if !strings.Contains(string(mergedRaw), want) {
			t.Fatalf("merged config lost %q:\n%s", want, string(mergedRaw))
		}
	}

	// Idempotent reinstall should return AlreadyInstalled=true and NOT create a second backup.
	res2, err := Install(InstallOpts{
		Target: Target{
			Harness:    "cursor",
			ConfigPath: cfgPath,
			RootDir:    tmp,
			StateDir:   stateDir,
			ExePath:    exe,
			Now:        func() time.Time { return fixedTime.Add(time.Minute) },
		},
	})
	if err != nil {
		t.Fatalf("idempotent reinstall failed: %v", err)
	}
	if !res2.AlreadyInstalled {
		t.Fatalf("expected AlreadyInstalled=true, got %+v", res2)
	}
	entries, _ := os.ReadDir(cfgDir)
	if len(entries) != 2 {
		t.Fatalf("expected only mcp.json + 1 backup, got %d files", len(entries))
	}
}

func TestUninstallAndDriftCheckedRestore(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "a4sx-v1")

	orig := "{\n  \"keepTop\": true,\n  \"bigInt\": 9007199254740993,\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"/bin/other\"\n    }\n  }\n}\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	inst, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	// Surgical uninstall removes ONLY a4sx_mesh, leaves "other" and top-level keys intact.
	unres, err := Uninstall(UninstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
	})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !unres.Removed || unres.Restored {
		t.Fatalf("unexpected uninstall result: %+v", unres)
	}
	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterRaw), "9007199254740993") || !strings.Contains(string(afterRaw), `"other"`) || strings.Contains(string(afterRaw), DefaultServerName) {
		t.Fatalf("unexpected config after uninstall:\n%s", string(afterRaw))
	}
	if _, err := os.Stat(inst.ManifestPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("manifest should be removed after uninstall")
	}

	// Second uninstall is a clean no-op.
	unres2, err := Uninstall(UninstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
	})
	if err != nil || unres2.Removed {
		t.Fatalf("expected Removed=false nil err on repeat uninstall, got res=%+v err=%v", unres2, err)
	}

	// Reinstall, then test restore security invariants:
	inst2, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("reinstall: %v", err)
	}

	// 1. Backup path escaping config dir -> ErrBackupIntegrity.
	outside := filepath.Join(tmp, "outside.bak")
	if err := os.WriteFile(outside, afterRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Restore(RestoreOpts{
		Target:     Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
		BackupPath: outside,
	})
	if !errors.Is(err, ErrBackupIntegrity) {
		t.Fatalf("expected ErrBackupIntegrity for outside backup, got %v", err)
	}

	// 2. Post-install drift -> refused without Force.
	drifted := `{"keepTop":false,"mcpServers":{}}`
	if err := os.WriteFile(cfgPath, []byte(drifted), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Uninstall(UninstallOpts{
		Target:  Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
		Restore: true,
	})
	if !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected without Force, got %v", err)
	}

	// 3. Tampered backup SHA-256 -> ErrBackupIntegrity even with Force.
	if err := os.WriteFile(inst2.BackupPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Restore(RestoreOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
		Force:  true,
	})
	if !errors.Is(err, ErrBackupIntegrity) {
		t.Fatalf("expected ErrBackupIntegrity for tampered backup, got %v", err)
	}

	// 4. Restore valid backup bytes + Force=true succeeds despite drift.
	if err := os.WriteFile(inst2.BackupPath, afterRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	unRestore, err := Uninstall(UninstallOpts{
		Target:  Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
		Restore: true,
		Force:   true,
	})
	if err != nil {
		t.Fatalf("uninstall --restore --force: %v", err)
	}
	if !unRestore.Restored || unRestore.BackupPath != inst2.BackupPath {
		t.Fatalf("unexpected restore result: %+v", unRestore)
	}
	got, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(got, afterRaw) {
		t.Fatalf("restored bytes mismatch")
	}
}

func TestSymlinkAndJunctionRefusalTargetAndParentChain(t *testing.T) {
	t.Run("direct_parent_dir_symlink_or_junction", func(t *testing.T) {
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real-cursor")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(tmp, ".cursor")
		makeDirSymlinkOrJunction(t, linkDir, realDir)

		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: filepath.Join(linkDir, "mcp.json"),
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    writeFakeExe(t, tmp, "a4sx", "bin"),
			},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for parent symlink/junction, got %v", err)
		}
	})

	t.Run("ancestor_dir_symlink_or_junction_chain", func(t *testing.T) {
		tmp := t.TempDir()
		realAncestor := filepath.Join(tmp, "real-ancestor")
		if err := os.MkdirAll(realAncestor, 0o700); err != nil {
			t.Fatal(err)
		}
		linkAncestor := filepath.Join(tmp, "link-ancestor")
		makeDirSymlinkOrJunction(t, linkAncestor, realAncestor)

		// Deep nested path under symlinked ancestor where intermediate dir doesn't exist yet.
		cfgPath := filepath.Join(linkAncestor, "nested", ".cursor", "mcp.json")
		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: cfgPath,
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    writeFakeExe(t, tmp, "a4sx", "bin"),
			},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for ancestor junction/symlink, got %v", err)
		}
		if _, statErr := os.Lstat(filepath.Join(realAncestor, "nested")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("must not create nested dir through symlinked ancestor")
		}
	})

	t.Run("config_file_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(tmp, "victim.json")
		if err := os.WriteFile(victim, []byte(`{"secret":"keep"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgLink := filepath.Join(cfgDir, "mcp.json")
		makeFileSymlink(t, cfgLink, victim)

		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: cfgLink,
				RootDir:    tmp,
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    writeFakeExe(t, tmp, "a4sx", "bin"),
			},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for target symlink, got %v", err)
		}
		got, _ := os.ReadFile(victim)
		if string(got) != `{"secret":"keep"}` {
			t.Fatalf("victim file was modified: %q", string(got))
		}
	})

	t.Run("backup_file_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, ".cursor")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "mcp.json")
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(tmp, "backup-victim.json")
		if err := os.WriteFile(victim, []byte(`{"untouched":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		fixedTime := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
		bakLink := filepath.Join(cfgDir, "mcp.json.bak.20261221T090000Z")
		makeFileSymlink(t, bakLink, victim)

		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: cfgPath,
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    writeFakeExe(t, tmp, "a4sx", "bin"),
				Now:        func() time.Time { return fixedTime },
			},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for backup symlink, got %v", err)
		}
	})

	t.Run("manifest_dir_symlink_or_junction", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "state")
		a4sxDir := filepath.Join(stateDir, "a4sx")
		realTarget := filepath.Join(tmp, "real-state")
		if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		makeDirSymlinkOrJunction(t, filepath.Join(a4sxDir, "cursor-plugin"), realTarget)

		cfgPath := filepath.Join(tmp, ".cursor", "mcp.json")
		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: cfgPath,
				StateDir:   stateDir,
				ExePath:    writeFakeExe(t, tmp, "a4sx", "bin"),
			},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for manifest dir symlink/junction, got %v", err)
		}
		if _, statErr := os.Lstat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("must not write config when manifest dir is a symlink")
		}
	})
}

func TestBoundedReadOver4MiBRefused(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "bin")

	// Build a valid JSON object slightly larger than 4 MiB.
	pad := strings.Repeat("a", MaxConfigFileSize)
	oversized := []byte(`{"pad":"` + pad + `","mcpServers":{}}`)
	if len(oversized) <= MaxConfigFileSize {
		t.Fatalf("test payload must exceed %d bytes", MaxConfigFileSize)
	}
	if err := os.WriteFile(cfgPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge on Install, got %v", err)
	}

	_, err = Uninstall(UninstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
	})
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge on Uninstall, got %v", err)
	}

	st, err := CheckStatus(StatusOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if !slices.Contains(st.Issues, "file_too_large") {
		t.Fatalf("expected file_too_large issue in status, got %+v", st)
	}
}

func TestMalformedAndDuplicateKeyJSONRefused(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantDup bool
	}{
		{"empty", "", false},
		{"invalid_syntax", `{"mcpServers": { broken`, false},
		{"top_level_array", `["not", "an", "object"]`, false},
		{"top_level_null", `null`, false},
		{"trailing_tokens", `{"mcpServers":{}} {"extra":1}`, false},
		{"mcpServers_not_object", `{"mcpServers": ["wrong"]}`, false},
		{"top_level_dup_key", `{"mcpServers":{},"mcpServers":{}}`, true},
		{"top_level_case_folded_dup_key", `{"mcpServers":{},"MCPSERVERS":{}}`, true},
		{"nested_dup_server_key", `{"mcpServers":{"srv":{"command":"/a"},"srv":{"command":"/b"}}}`, true},
		{"array_nested_dup_key", `{"items":[{"k":1,"k":2}],"mcpServers":{}}`, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfgDir := filepath.Join(tmp, ".cursor")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(cfgDir, "mcp.json")
			if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := Install(InstallOpts{
				Target: Target{
					Harness:    "cursor",
					ConfigPath: cfgPath,
					StateDir:   filepath.Join(tmp, "state"),
					ExePath:    writeFakeExe(t, tmp, "a4sx", "bin"),
				},
			})
			if !errors.Is(err, ErrMalformedConfig) {
				t.Fatalf("expected ErrMalformedConfig, got %v", err)
			}
			if tc.wantDup && !errors.Is(err, ErrDuplicateKey) {
				t.Fatalf("expected ErrDuplicateKey, got %v", err)
			}
			after, _ := os.ReadFile(cfgPath)
			if string(after) != tc.body {
				t.Fatalf("malformed file was clobbered")
			}
			entries, _ := os.ReadDir(cfgDir)
			if len(entries) != 1 {
				t.Fatalf("expected no backup/temp files created on refusal, got %d entries", len(entries))
			}
		})
	}

	// Same key at DIFFERENT nesting depths is valid JSON and must be accepted.
	if err := ValidateStrictJSONObject([]byte(`{"a":{"a":1,"b":[{"a":2}]}}`), "valid.json"); err != nil {
		t.Fatalf("same key at different depths must be accepted, got %v", err)
	}
}

func TestCommandSHA256DriftDetectionAndAutoRepair(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".cursor", "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "original-a4sx-v1")

	res, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if res.CommandSHA256 == "" {
		t.Fatalf("expected non-empty CommandSHA256")
	}

	st, err := CheckStatus(StatusOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if !st.EntryPresent || !st.CommandMatchesCurrentEx || !st.CommandSHA256Matches || !st.ArgsValid || !st.ZeroSecretsOK || len(st.Issues) != 0 {
		t.Fatalf("expected healthy status, got %+v", st)
	}

	// Mutate binary in place -> CheckStatus MUST flag command_sha256_mismatch.
	if err := os.WriteFile(exe, []byte("mutated-a4sx-v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	st2, err := CheckStatus(StatusOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("CheckStatus after mutation: %v", err)
	}
	if st2.CommandSHA256Matches || !slices.Contains(st2.Issues, "command_sha256_mismatch") {
		t.Fatalf("expected command_sha256_mismatch, got %+v", st2)
	}

	// Re-install WITHOUT Force repairs command_sha256 in manifest.
	res2, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("Install repair: %v", err)
	}
	if res2.AlreadyInstalled || res2.CommandSHA256 == res.CommandSHA256 {
		t.Fatalf("expected manifest repair with new CommandSHA256, got %+v", res2)
	}
	st3, err := CheckStatus(StatusOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("CheckStatus after repair: %v", err)
	}
	if !st3.CommandSHA256Matches || len(st3.Issues) != 0 {
		t.Fatalf("expected clean status after repair, got %+v", st3)
	}
}

func TestPathRefusalHarnessValidationAndLock(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".cursor", "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "bin")

	for _, badHarness := range []string{"", "../evil", "Cursor", "a/b"} {
		_, err := Install(InstallOpts{
			Target: Target{Harness: badHarness, ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
		})
		if !errors.Is(err, ErrInvalidHarness) {
			t.Fatalf("harness %q: expected ErrInvalidHarness, got %v", badHarness, err)
		}
	}

	for _, badExe := range []string{"relative/a4sx", filepath.Join(tmp, "a4sx$bad"), filepath.Join(tmp, "a4sx`bad")} {
		_, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: badExe},
		})
		if !errors.Is(err, ErrPathRefused) {
			t.Fatalf("exe %q: expected ErrPathRefused, got %v", badExe, err)
		}
	}

	// Lock contention fails closed with ErrLocked.
	unlock, err := acquireOpLock(stateDir, "cursor")
	if err != nil {
		t.Fatalf("acquireOpLock: %v", err)
	}
	defer unlock()

	_, err = Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked while lock held, got %v", err)
	}
}

func TestBackupExclusiveNeverOverwritesExistingBackup(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")

	orig := `{"v":1,"mcpServers":{}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	existingBak := filepath.Join(cfgDir, "mcp.json.bak.20261221T120000Z")
	if err := os.WriteFile(existingBak, []byte(`{"precious":"keep"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Install(InstallOpts{
		Target: Target{
			Harness:    "cursor",
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Now:        func() time.Time { return fixedTime },
		},
	})
	if err != nil {
		t.Fatalf("Install with colliding backup ts: %v", err)
	}
	if res.BackupPath == existingBak {
		t.Fatalf("must not reuse existing backup path %s", existingBak)
	}
	if !strings.HasPrefix(filepath.Base(res.BackupPath), "mcp.json.bak.20261221T120000Z-") {
		t.Fatalf("unexpected collision backup path: %s", res.BackupPath)
	}
	gotPrecious, _ := os.ReadFile(existingBak)
	if string(gotPrecious) != `{"precious":"keep"}` {
		t.Fatalf("existing backup was overwritten: %q", string(gotPrecious))
	}
	gotNewBak, _ := os.ReadFile(res.BackupPath)
	if string(gotNewBak) != orig {
		t.Fatalf("new backup content mismatch: %q", string(gotNewBak))
	}
}

func TestRestoreFailsClosedOnEmptyConfigSHA256(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "mcp.json")
	stateDir := filepath.Join(tmp, "state")
	exe := writeFakeExe(t, tmp, "a4sx", "bin-v1")

	orig := `{"keep":true,"mcpServers":{}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	inst, err := Install(InstallOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	// Rewrite manifest with empty config_sha256 (valid backup_sha256 + command_sha256).
	m, _, ok, err := ReadManifest(stateDir, "cursor")
	if err != nil || !ok {
		t.Fatalf("ReadManifest: ok=%v err=%v", ok, err)
	}
	m.ConfigSHA256 = ""
	if _, err := WriteManifest(stateDir, "cursor", *m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	// Restore without Force MUST fail closed with ErrDriftDetected.
	_, err = Restore(RestoreOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
	})
	if !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected when config_sha256 is empty, got %v", err)
	}

	// CheckStatus must also flag config_modified_since_install (never silently healthy).
	st, err := CheckStatus(StatusOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
	})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if st.ConfigDigestMatches || !slices.Contains(st.Issues, "config_modified_since_install") {
		t.Fatalf("expected config_modified_since_install on empty config_sha256, got %+v", st)
	}

	// Restore WITH Force succeeds because backup_sha256 is still valid.
	rr, err := Restore(RestoreOpts{
		Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir},
		Force:  true,
	})
	if err != nil || rr.BackupPath != inst.BackupPath {
		t.Fatalf("Restore(Force=true) failed: rr=%+v err=%v", rr, err)
	}
}

func TestInstallFailsClosedOnMissingNonRegularOrSymlinkExe(t *testing.T) {
	t.Run("missing_exe", func(t *testing.T) {
		tmp := t.TempDir()
		cfgPath := filepath.Join(tmp, ".cursor", "mcp.json")
		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: cfgPath,
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    filepath.Join(tmp, "does-not-exist"),
			},
		})
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist for missing exe, got %v", err)
		}
		if _, statErr := os.Lstat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("config must not be written when exe is missing")
		}
	})

	t.Run("dir_as_exe", func(t *testing.T) {
		tmp := t.TempDir()
		dirExe := filepath.Join(tmp, "dir-exe")
		if err := os.MkdirAll(dirExe, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: filepath.Join(tmp, ".cursor", "mcp.json"),
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    dirExe,
			},
		})
		if err == nil {
			t.Fatalf("expected error when ExePath is a directory")
		}
	})

	t.Run("symlink_exe", func(t *testing.T) {
		tmp := t.TempDir()
		realExe := writeFakeExe(t, tmp, "real-a4sx", "binary")
		symExe := filepath.Join(tmp, "sym-a4sx")
		makeFileSymlink(t, symExe, realExe)

		_, err := Install(InstallOpts{
			Target: Target{
				Harness:    "cursor",
				ConfigPath: filepath.Join(tmp, ".cursor", "mcp.json"),
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    symExe,
			},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for symlinked ExePath, got %v", err)
		}
	})

	t.Run("device_paths_refused", func(t *testing.T) {
		tmp := t.TempDir()
		exe := writeFakeExe(t, tmp, "a4sx", "bin")
		for _, bad := range []string{`\\.\NUL`, `\\?\C:\temp\mcp.json`, `//./pipe/a4sx`, `//?/C:/temp/mcp.json`} {
			_, err := Install(InstallOpts{
				Target: Target{Harness: "cursor", ConfigPath: bad, StateDir: filepath.Join(tmp, "state"), ExePath: exe},
			})
			if !errors.Is(err, ErrPathRefused) {
				t.Fatalf("ConfigPath %q: expected ErrPathRefused, got %v", bad, err)
			}
			_, err = Install(InstallOpts{
				Target: Target{Harness: "cursor", ConfigPath: filepath.Join(tmp, ".cursor", "mcp.json"), StateDir: filepath.Join(tmp, "state"), ExePath: bad},
			})
			if !errors.Is(err, ErrPathRefused) {
				t.Fatalf("ExePath %q: expected ErrPathRefused, got %v", bad, err)
			}
		}
	})
}

func TestReadManifestValidationAndCheckStatusSurfacesErrors(t *testing.T) {
	setup := func(t *testing.T) (tmp, cfgPath, stateDir, exe, recPath string) {
		t.Helper()
		tmp = t.TempDir()
		cfgPath = filepath.Join(tmp, ".cursor", "mcp.json")
		stateDir = filepath.Join(tmp, "state")
		exe = writeFakeExe(t, tmp, "a4sx", "bin-v1")
		res, err := Install(InstallOpts{
			Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe},
		})
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		return tmp, cfgPath, stateDir, exe, res.ManifestPath
	}

	validSHA := strings.Repeat("a", 64)

	t.Run("case_folded_dup_key_in_manifest", func(t *testing.T) {
		_, cfgPath, stateDir, exe, recPath := setup(t)
		raw := `{"v":1,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + validSHA + `","COMMAND_SHA256":"` + strings.Repeat("b", 64) + `","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z"}`
		if err := os.WriteFile(recPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := ReadManifest(stateDir, "cursor"); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("expected ErrDuplicateKey, got %v", err)
		}
		st, err := CheckStatus(StatusOpts{Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe}})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		if !slices.Contains(st.Issues, "manifest_duplicate_json_key") {
			t.Fatalf("CheckStatus must report manifest_duplicate_json_key, got %+v", st)
		}
	})

	t.Run("unknown_field_in_manifest", func(t *testing.T) {
		_, cfgPath, stateDir, exe, recPath := setup(t)
		raw := `{"v":1,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + validSHA + `","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z","unexpected":true}`
		if err := os.WriteFile(recPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := ReadManifest(stateDir, "cursor"); !errors.Is(err, ErrMalformedConfig) {
			t.Fatalf("expected ErrMalformedConfig for unknown field, got %v", err)
		}
		st, err := CheckStatus(StatusOpts{Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe}})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		if !slices.Contains(st.Issues, "manifest_invalid") {
			t.Fatalf("CheckStatus must report manifest_invalid, got %+v", st)
		}
	})

	t.Run("empty_or_malformed_command_sha256_and_bad_version", func(t *testing.T) {
		_, cfgPath, stateDir, exe, recPath := setup(t)
		cases := []struct {
			name string
			body string
		}{
			{"empty_command_sha256", `{"v":1,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z"}`},
			{"uppercase_command_sha256", `{"v":1,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + strings.Repeat("A", 64) + `","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z"}`},
			{"wrong_v", `{"v":2,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + validSHA + `","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z"}`},
			{"wrong_harness", `{"v":1,"harness":"other","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + validSHA + `","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z"}`},
			{"relative_config_path", `{"v":1,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + validSHA + `","config_path":"rel/mcp.json","config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","installed_at":"2026-12-21T00:00:00Z"}`},
			{"bad_backup_sha256", `{"v":1,"harness":"cursor","version":"1.0","server_name":"a4sx_mesh","command":` + mustJSON(exe) + `,"command_sha256":"` + validSHA + `","config_path":` + mustJSON(cfgPath) + `,"config_sha256":"` + validSHA + `","entry_sha256":"` + validSHA + `","backup_sha256":"not-hex","installed_at":"2026-12-21T00:00:00Z"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if err := os.WriteFile(recPath, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, _, _, err := ReadManifest(stateDir, "cursor"); !errors.Is(err, ErrMalformedConfig) {
					t.Fatalf("expected ErrMalformedConfig, got %v", err)
				}
				st, err := CheckStatus(StatusOpts{Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe}})
				if err != nil {
					t.Fatalf("CheckStatus: %v", err)
				}
				if !slices.Contains(st.Issues, "manifest_invalid") {
					t.Fatalf("CheckStatus must report manifest_invalid, got %+v", st)
				}
			})
		}
	})

	t.Run("manifest_symlink_surfaced_in_CheckStatus", func(t *testing.T) {
		tmp, cfgPath, stateDir, exe, recPath := setup(t)
		realDir := filepath.Join(tmp, "real-manifest-dir")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		pluginDir := filepath.Dir(recPath)
		if err := os.RemoveAll(pluginDir); err != nil {
			t.Fatal(err)
		}
		makeDirSymlinkOrJunction(t, pluginDir, realDir)

		st, err := CheckStatus(StatusOpts{Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe}})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		if !st.SymlinkDetected || !slices.Contains(st.Issues, "manifest_symlink_refused") {
			t.Fatalf("expected SymlinkDetected=true + manifest_symlink_refused, got %+v", st)
		}
	})

	t.Run("manifest_oversized_surfaced_in_CheckStatus", func(t *testing.T) {
		_, cfgPath, stateDir, exe, recPath := setup(t)
		big := []byte(`{"pad":"` + strings.Repeat("x", MaxConfigFileSize) + `"}`)
		if err := os.WriteFile(recPath, big, 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := CheckStatus(StatusOpts{Target: Target{Harness: "cursor", ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe}})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		if !slices.Contains(st.Issues, "manifest_too_large") {
			t.Fatalf("expected manifest_too_large, got %+v", st)
		}
	})
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
