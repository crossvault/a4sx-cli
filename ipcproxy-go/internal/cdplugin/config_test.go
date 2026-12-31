package cdplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testExePath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return filepath.Join(t.TempDir(), "a4sx.exe")
	}
	return filepath.Join(t.TempDir(), "a4sx")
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

func TestResolveConfigPath(t *testing.T) {
	winCfg, winDir, err := ResolveConfigPath("windows", `C:\Users\alice\AppData\Roaming`, "", "")
	if err != nil {
		t.Fatalf("windows resolve: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(winCfg), "/Claude/claude_desktop_config.json") {
		t.Fatalf("unexpected windows config path: %s", winCfg)
	}
	if filepath.Base(winDir) != "Claude" {
		t.Fatalf("unexpected windows parent dir: %s", winDir)
	}

	macCfg, macDir, err := ResolveConfigPath("darwin", "", "/Users/alice", "")
	if err != nil {
		t.Fatalf("darwin resolve: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(macCfg), "/Library/Application Support/Claude/claude_desktop_config.json") {
		t.Fatalf("unexpected darwin config path: %s", macCfg)
	}
	if filepath.Base(macDir) != "Claude" {
		t.Fatalf("unexpected darwin parent dir: %s", macDir)
	}

	_, _, err = ResolveConfigPath("linux", "", "/home/alice", "")
	if !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS on linux, got %v", err)
	}
}

func TestInstallFreshAndZeroSecrets(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "Claude", ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	res, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("fresh install failed: %v", err)
	}
	if !res.CreatedNew || res.AlreadyInstalled || res.BackupPath != "" {
		t.Fatalf("unexpected fresh install result: %+v", res)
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
		t.Fatalf("missing mcpServers object: %v", doc)
	}
	entry, ok := servers[ServerKey].(map[string]any)
	if !ok {
		t.Fatalf("missing %s entry: %v", ServerKey, servers)
	}
	if entry["command"] != exe {
		t.Fatalf("command = %v, want %s", entry["command"], exe)
	}
	args, _ := entry["args"].([]any)
	if len(args) != 2 || args[0] != "cd-plugin" || args[1] != "mcp" {
		t.Fatalf("args = %v, want [cd-plugin mcp]", args)
	}
	// Invariant 5: zero secrets or extra env fields in written config.
	if len(entry) != 2 {
		t.Fatalf("expected only command and args in %s entry, got %v", ServerKey, entry)
	}
	for _, forbidden := range []string{"token", "secret", "key", "password", "join", "env"} {
		if strings.Contains(strings.ToLower(string(raw)), `"`+forbidden+`"`) {
			t.Fatalf("written config must not contain %q: %s", forbidden, string(raw))
		}
	}

	// Verify install record written.
	if _, err := os.Stat(res.InstallRecord); err != nil {
		t.Fatalf("install record missing: %v", err)
	}

	// POSIX permissions check.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("stat config: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("config perm = %o, want 0600", perm)
		}
	}
}

func TestInstallMergePreservesUnrelatedKeysAndCreatesBackup(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	// Include UTF-8 BOM, unrelated top-level keys, and another MCP server.
	origJSON := `{"theme":"dark","preferences":{"zoom":1.25},"mcpServers":{"filesystem":{"command":"/usr/bin/npx","args":["-y","@modelcontextprotocol/server-filesystem","/tmp"],"env":{"FOO":"bar"}}}}`
	origBytes := append([]byte{0xef, 0xbb, 0xbf}, []byte(origJSON)...)
	if err := os.WriteFile(cfgPath, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2026, 12, 20, 8, 30, 0, 0, time.UTC)
	res, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
		Now:        func() time.Time { return fixedTime },
	})
	if err != nil {
		t.Fatalf("merge install failed: %v", err)
	}
	if res.CreatedNew || res.AlreadyInstalled {
		t.Fatalf("unexpected result flags: %+v", res)
	}
	if res.BackupPath == "" {
		t.Fatalf("expected backup path when modifying existing config")
	}

	// Backup must be byte-identical to original config.
	bakBytes, err := os.ReadFile(res.BackupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(bakBytes, origBytes) {
		t.Fatalf("backup mismatch:\ngot:  %q\nwant: %q", bakBytes, origBytes)
	}

	// Merged config must preserve theme, preferences, and filesystem server untouched.
	mergedRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(mergedRaw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["theme"] != "dark" {
		t.Fatalf("top-level key theme lost: %v", doc)
	}
	prefs, _ := doc["preferences"].(map[string]any)
	if prefs["zoom"] != 1.25 {
		t.Fatalf("nested preferences lost: %v", doc)
	}
	servers, _ := doc["mcpServers"].(map[string]any)
	fsSrv, ok := servers["filesystem"].(map[string]any)
	if !ok || fsSrv["command"] != "/usr/bin/npx" {
		t.Fatalf("existing mcpServers.filesystem altered: %v", servers)
	}
	if _, ok := servers[ServerKey].(map[string]any); !ok {
		t.Fatalf("missing %s entry after merge", ServerKey)
	}

	// Idempotent reinstall should not prompt and should not create a second backup.
	res2, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: false, IsTTY: func() bool { return false }},
	})
	if err != nil {
		t.Fatalf("idempotent reinstall failed: %v", err)
	}
	if !res2.AlreadyInstalled {
		t.Fatalf("expected AlreadyInstalled=true on second install")
	}
}

func TestConsentGateEnforcement(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "Claude", ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	// 1. Non-TTY without --yes fails closed without touching disk.
	_, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent: ConsentOpts{
			Yes:   false,
			IsTTY: func() bool { return false },
		},
	})
	if !errors.Is(err, ErrConsentRequired) {
		t.Fatalf("expected ErrConsentRequired, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Dir(cfgPath)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-TTY refusal must not create parent dir")
	}

	// 2. Interactive "n" fails closed without touching disk.
	var promptBuf bytes.Buffer
	_, err = Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent: ConsentOpts{
			Yes:   false,
			IsTTY: func() bool { return true },
			In:    strings.NewReader("n\n"),
			Out:   &promptBuf,
		},
	})
	if !errors.Is(err, ErrConsentDeclined) {
		t.Fatalf("expected ErrConsentDeclined on 'n', got %v", err)
	}
	if !strings.Contains(promptBuf.String(), cfgPath) {
		t.Fatalf("consent prompt must name target config path %q, got: %q", cfgPath, promptBuf.String())
	}
	if _, statErr := os.Lstat(cfgPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("declined consent must not create config")
	}

	// 3. Interactive EOF fails closed without touching disk.
	_, err = Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent: ConsentOpts{
			Yes:   false,
			IsTTY: func() bool { return true },
			In:    strings.NewReader(""),
			Out:   &bytes.Buffer{},
		},
	})
	if !errors.Is(err, ErrConsentDeclined) {
		t.Fatalf("expected ErrConsentDeclined on EOF, got %v", err)
	}

	// 4. Interactive "y" succeeds.
	res, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent: ConsentOpts{
			Yes:   false,
			IsTTY: func() bool { return true },
			In:    strings.NewReader("y\n"),
			Out:   &bytes.Buffer{},
		},
	})
	if err != nil {
		t.Fatalf("interactive 'y' should succeed: %v", err)
	}
	if res.ConfigPath != cfgPath {
		t.Fatalf("unexpected ConfigPath: %s", res.ConfigPath)
	}
}

func TestSymlinkRefusalOnConfigParentAndBackup(t *testing.T) {
	t.Run("parent_dir_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real-claude")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(tmp, "Claude")
		makeDirSymlinkOrJunction(t, linkDir, realDir)

		_, err := Install(InstallOpts{
			ConfigPath: filepath.Join(linkDir, ConfigFileName),
			StateDir:   filepath.Join(tmp, "state"),
			ExePath:    testExePath(t),
			Consent:    ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for parent symlink, got %v", err)
		}
	})

	t.Run("config_file_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(tmp, "victim.json")
		if err := os.WriteFile(victim, []byte(`{"secret":"keep"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgLink := filepath.Join(claudeDir, ConfigFileName)
		makeFileSymlink(t, cfgLink, victim)

		_, err := Install(InstallOpts{
			ConfigPath: cfgLink,
			StateDir:   filepath.Join(tmp, "state"),
			ExePath:    testExePath(t),
			Consent:    ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for config file symlink, got %v", err)
		}
		got, _ := os.ReadFile(victim)
		if string(got) != `{"secret":"keep"}` {
			t.Fatalf("victim file was modified: %q", string(got))
		}
	})

	t.Run("backup_file_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(tmp, "backup-victim.json")
		if err := os.WriteFile(victim, []byte(`{"untouched":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		fixedTime := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
		bakPath := filepath.Join(claudeDir, BackupPrefix+"20261220T090000Z"+BackupSuffix)
		makeFileSymlink(t, bakPath, victim)

		// Install must refuse symlink at backup path.
		_, err := Install(InstallOpts{
			ConfigPath: cfgPath,
			StateDir:   filepath.Join(tmp, "state"),
			ExePath:    testExePath(t),
			Consent:    ConsentOpts{Yes: true},
			Now:        func() time.Time { return fixedTime },
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for backup symlink on install, got %v", err)
		}

		// Restore must also refuse symlink at backup path.
		_, err = Restore(RestoreOpts{
			ConfigPath: cfgPath,
			StateDir:   filepath.Join(tmp, "state"),
			BackupPath: bakPath,
			Consent:    ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for backup symlink on restore, got %v", err)
		}
	})
}

func TestUninstallAndRestore(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	orig := "{\n  \"keepTop\": true,\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"/bin/other\"\n    }\n  }\n}\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	inst, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	// Uninstall removes ONLY a4sx_mesh and preserves "other" and "keepTop".
	unres, err := Uninstall(UninstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent:    ConsentOpts{Yes: true},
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
	var doc map[string]any
	if err := json.Unmarshal(afterRaw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["keepTop"] != true {
		t.Fatalf("keepTop lost on uninstall")
	}
	servers, _ := doc["mcpServers"].(map[string]any)
	if _, exists := servers[ServerKey]; exists {
		t.Fatalf("%s still present after uninstall", ServerKey)
	}
	if _, exists := servers["other"]; !exists {
		t.Fatalf("other server lost after uninstall")
	}
	if _, err := os.Stat(inst.InstallRecord); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("install record should be removed after uninstall")
	}

	// Reinstall then uninstall with --restore: restores pre-reinstall backup cleanly.
	inst2, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	resRestore, err := Uninstall(UninstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Restore:    true,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("uninstall --restore: %v", err)
	}
	if !resRestore.Restored || resRestore.BackupPath != inst2.BackupPath {
		t.Fatalf("expected Restored=true with backup %s, got %+v", inst2.BackupPath, resRestore)
	}
	restoredRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredRaw, afterRaw) {
		t.Fatalf("restored config mismatch:\ngot:  %q\nwant: %q", string(restoredRaw), string(afterRaw))
	}
}

func TestMalformedJSONFailsClosedWithoutClobbering(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid_syntax", `{ "mcpServers": { broken`},
		{"top_level_array", `["not", "an", "object"]`},
		{"mcpServers_not_object", `{"mcpServers": ["wrong"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			claudeDir := filepath.Join(tmp, "Claude")
			if err := os.MkdirAll(claudeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(claudeDir, ConfigFileName)
			if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := Install(InstallOpts{
				ConfigPath: cfgPath,
				StateDir:   filepath.Join(tmp, "state"),
				ExePath:    testExePath(t),
				Consent:    ConsentOpts{Yes: true},
			})
			if !errors.Is(err, ErrMalformedConfig) {
				t.Fatalf("expected ErrMalformedConfig, got %v", err)
			}
			after, _ := os.ReadFile(cfgPath)
			if string(after) != tc.body {
				t.Fatalf("malformed file was clobbered: %q", string(after))
			}
			entries, _ := os.ReadDir(claudeDir)
			if len(entries) != 1 {
				t.Fatalf("expected no backup/temp files on malformed JSON refusal, got %d entries", len(entries))
			}
		})
	}
}

func TestPathRefusalOnRelativeOrShellUnsafeExe(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "Claude", ConfigFileName)

	for _, bad := range []string{"relative/a4sx", filepath.Join(tmp, "a4sx$bad"), filepath.Join(tmp, "a4sx`bad")} {
		_, err := Install(InstallOpts{
			ConfigPath: cfgPath,
			StateDir:   filepath.Join(tmp, "state"),
			ExePath:    bad,
			Consent:    ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrPathRefused) {
			t.Fatalf("exe %q: expected ErrPathRefused, got %v", bad, err)
		}
	}
}

func TestCheckStatusDetectsHealthyStaleModifiedAndSecrets(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "Claude", ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe1 := filepath.Join(tmp, "v1", "a4sx")
	exe2 := filepath.Join(tmp, "v2", "a4sx")

	// Missing config.
	st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1})
	if err != nil {
		t.Fatal(err)
	}
	if st.ConfigExists || len(st.Issues) == 0 || st.Issues[0] != "config_missing" {
		t.Fatalf("expected config_missing, got %+v", st)
	}

	// Healthy install.
	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe1,
		Consent:    ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatal(err)
	}
	st, err = CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1})
	if err != nil {
		t.Fatal(err)
	}
	if !st.ConfigExists || !st.ConfigValidJSON || !st.EntryPresent || !st.CommandMatchesCurrentEx || !st.ArgsValid || !st.ZeroSecretsOK || !st.ConfigDigestMatches || len(st.Issues) != 0 {
		t.Fatalf("expected completely healthy status, got %+v", st)
	}

	// Stale exe path after upgrade.
	st, err = CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2})
	if err != nil {
		t.Fatal(err)
	}
	if st.CommandMatchesCurrentEx || !containsStr(st.Issues, "stale_exe_path") {
		t.Fatalf("expected stale_exe_path, got %+v", st)
	}

	// Manual injection of env secret into a4sx_mesh.
	tampered := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe1) + `,"args":["cd-plugin","mcp"],"env":{"A4SX_SECRET":"leak"}}}}`
	if err := os.WriteFile(cfgPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1})
	if err != nil {
		t.Fatal(err)
	}
	if st.ZeroSecretsOK || !containsStr(st.Issues, "unexpected_env_in_entry") || !containsStr(st.Issues, "config_modified_since_install") {
		t.Fatalf("expected unexpected_env_in_entry and config_modified_since_install, got %+v", st)
	}
}

func TestRunPluginCLISourceRefusedAndInvalidArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := RunPluginInstall([]string{"claude-desktop", "--source", "https://evil.example/plugin.zip"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), TextCDSourceRefused) {
		t.Fatalf("expected exit 2 + source refusal, got code=%d stderr=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunPluginInstall([]string{"claude-desktop", "https://evil.example/a.git"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), TextCDSourceRefused) {
		t.Fatalf("expected exit 2 + URL refusal, got code=%d stderr=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = RunPluginUninstall([]string{"claude-desktop", "--unknown-flag"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 on unknown flag, got code=%d", code)
	}
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// callbackReader runs onRead before returning data, simulating a concurrent edit while the consent prompt waits.
type callbackReader struct {
	onRead func()
	data   string
	done   bool
}

func (r *callbackReader) Read(p []byte) (int, error) {
	if !r.done {
		r.done = true
		if r.onRead != nil {
			r.onRead()
		}
		n := copy(p, r.data)
		return n, nil
	}
	return 0, os.ErrClosed
}

func TestConcurrentEditDuringConsentAndLock(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	orig := `{"theme":"light","mcpServers":{}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	mutated := `{"theme":"dark","mcpServers":{"added_concurrently":{"command":"/bin/c"}}}`

	// 1. Config mutated while Install consent prompt is waiting -> fail closed with ErrConcurrentEdit.
	_, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent: ConsentOpts{
			IsTTY: func() bool { return true },
			In: &callbackReader{
				data: "y\n",
				onRead: func() {
					_ = os.WriteFile(cfgPath, []byte(mutated), 0o600)
				},
			},
			Out: &bytes.Buffer{},
		},
	})
	if !errors.Is(err, ErrConcurrentEdit) {
		t.Fatalf("expected ErrConcurrentEdit on Install, got %v", err)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != mutated {
		t.Fatalf("Install clobbered concurrent edit: %q", string(got))
	}

	// Install cleanly so we can test Uninstall concurrent edit.
	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("clean install: %v", err)
	}

	// 2. Config mutated while Uninstall consent prompt is waiting -> fail closed with ErrConcurrentEdit.
	mutated2 := `{"theme":"solarized","mcpServers":{"a4sx_mesh":{"command":"/bin/x","args":["cd-plugin","mcp"]}}}`
	_, err = Uninstall(UninstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent: ConsentOpts{
			IsTTY: func() bool { return true },
			In: &callbackReader{
				data: "y\n",
				onRead: func() {
					_ = os.WriteFile(cfgPath, []byte(mutated2), 0o600)
				},
			},
			Out: &bytes.Buffer{},
		},
	})
	if !errors.Is(err, ErrConcurrentEdit) {
		t.Fatalf("expected ErrConcurrentEdit on Uninstall, got %v", err)
	}
	got2, _ := os.ReadFile(cfgPath)
	if string(got2) != mutated2 {
		t.Fatalf("Uninstall clobbered concurrent edit: %q", string(got2))
	}

	// 3. Exclusive lock held -> fail closed with ErrLocked.
	unlock, err := acquireOpLock(stateDir)
	if err != nil {
		t.Fatalf("acquireOpLock: %v", err)
	}
	defer unlock()

	_, err = Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Force:      true,
		Consent:    ConsentOpts{Yes: true},
	})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked while lock held, got %v", err)
	}
}

func TestPreserveJSONNumbersAndEmptyMCPServers(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	orig := `{
  "bigInt": 9007199254740993,
  "hugeInt": 12345678901234567891,
  "floatZero": 1.0,
  "sciNum": 1e2,
  "mcpServers": {}
}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("install: %v", err)
	}
	afterInstall, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"9007199254740993", "12345678901234567891", "1.0", "1e2"} {
		if !strings.Contains(string(afterInstall), want) {
			t.Fatalf("install failed to preserve JSON number %q verbatim:\n%s", want, string(afterInstall))
		}
	}

	// Uninstall when a4sx_mesh was the only server MUST preserve numbers AND keep "mcpServers": {}.
	if _, err := Uninstall(UninstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent:    ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	afterUninstall, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"9007199254740993", "12345678901234567891", "1.0", "1e2", `"mcpServers": {}`} {
		if !strings.Contains(string(afterUninstall), want) {
			t.Fatalf("uninstall failed to preserve %q:\n%s", want, string(afterUninstall))
		}
	}
}

func TestRestoreBackupEscapeTamperAndDrift(t *testing.T) {
	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "Claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(claudeDir, ConfigFileName)
	stateDir := filepath.Join(tmp, "state")
	exe := testExePath(t)

	orig := `{"keep":"original","mcpServers":{}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	inst, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	// 1. Backup path escaping parent dir -> ErrBackupIntegrity.
	outside := filepath.Join(tmp, "outside.bak")
	if err := os.WriteFile(outside, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Restore(RestoreOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		BackupPath: outside,
		Consent:    ConsentOpts{Yes: true},
	})
	if !errors.Is(err, ErrBackupIntegrity) {
		t.Fatalf("expected ErrBackupIntegrity for outside backup path, got %v", err)
	}

	// 2. Post-install config drift -> refused without Force, allowed with Force.
	drifted := `{"keep":"user_edited_after_install","mcpServers":{}}`
	if err := os.WriteFile(cfgPath, []byte(drifted), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Restore(RestoreOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent:    ConsentOpts{Yes: true},
	})
	if !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected without Force, got %v", err)
	}

	// 3. Tampered backup file (SHA-256 mismatch) -> ErrBackupIntegrity even with Force.
	if err := os.WriteFile(inst.BackupPath, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Restore(RestoreOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Force:      true,
		Consent:    ConsentOpts{Yes: true},
	})
	if !errors.Is(err, ErrBackupIntegrity) {
		t.Fatalf("expected ErrBackupIntegrity for tampered backup, got %v", err)
	}

	// Restore valid backup bytes, then Force=true succeeds despite drift.
	if err := os.WriteFile(inst.BackupPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	rr, err := Restore(RestoreOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Force:      true,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Restore with Force=true should succeed: %v", err)
	}
	if rr.BackupPath != inst.BackupPath {
		t.Fatalf("unexpected backup path: %s", rr.BackupPath)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != orig {
		t.Fatalf("restored content mismatch: %q", string(got))
	}
}

func TestCommandSHA256AndAlreadyAbsentAndFormatCLIError(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "Claude", ConfigFileName)
	stateDir := filepath.Join(tmp, "state")

	// N8: real file at exe -> command_sha256 recorded in a4sx-install.json.
	exe := filepath.Join(tmp, "a4sx-bin")
	if err := os.WriteFile(exe, []byte("fake-binary-bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	inst, err := Install(InstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	wantCmdSum := sha256Hex([]byte("fake-binary-bytes"))
	if inst.CommandSHA256 != wantCmdSum {
		t.Fatalf("CommandSHA256 = %q, want %q", inst.CommandSHA256, wantCmdSum)
	}
	recDoc, _, hasRec, err := readInstallRecord(stateDir)
	if err != nil || !hasRec || strField(recDoc, "command_sha256") != wantCmdSum {
		t.Fatalf("install record missing command_sha256: %v", recDoc)
	}

	// N3/N4: if a4sx_mesh is absent from config, Uninstall must NOT delete install record without consent.
	if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unres, err := Uninstall(UninstallOpts{
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent:    ConsentOpts{Yes: false, IsTTY: func() bool { return false }},
	})
	if err != nil || unres.Removed {
		t.Fatalf("expected Removed=false nil err, got res=%+v err=%v", unres, err)
	}
	if _, err := os.Stat(inst.InstallRecord); err != nil {
		t.Fatalf("install record must not be deleted when a4sx_mesh is already absent: %v", err)
	}

	// Must-fix 4: formatCLIError uses stamped texts-cd-1 & clean texts-cd-2 strings (zero raw codes).
	checks := []struct {
		err  error
		want string
	}{
		{wrapPathErr(ErrSymlinkRefused, "/p/c.json"), strings.ReplaceAll(TextCDSymlinkRefused, "{path}", "/p/c.json")},
		{wrapPathErr(ErrMalformedConfig, "/p/c.json"), strings.ReplaceAll(TextCDMalformedConfig, "{path}", "/p/c.json")},
		{wrapPathErr(ErrNoBackup, "/p/c.json"), strings.ReplaceAll(TextCDNoBackup, "{path}", "/p/c.json")},
		{wrapPathErr(ErrPathRefused, "/p/c.json"), strings.ReplaceAll(TextCDPathRefused, "{path}", "/p/c.json")},
		{wrapPathErr(ErrConcurrentEdit, "/p/c.json"), strings.ReplaceAll(TextCDConcurrentEdit, "{path}", "/p/c.json")},
		{wrapPathErr(ErrLocked, "/p/lock"), TextCDLockHeld},
		{wrapPathErr(ErrDriftDetected, "/p/c.json"), strings.ReplaceAll(TextCDRestoreDrift, "{path}", "/p/c.json")},
		{wrapPathErr(ErrBackupIntegrity, "/p/c.json"), strings.ReplaceAll(TextCDBackupIntegrity, "{path}", "/p/c.json")},
	}
	for _, c := range checks {
		if got := formatCLIError(c.err); got != c.want {
			t.Errorf("formatCLIError(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
