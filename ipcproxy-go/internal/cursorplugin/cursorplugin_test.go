package cursorplugin

import (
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

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

func writeTestExe(t *testing.T, dir, body string) string {
	t.Helper()
	name := "a4sx"
	if runtime.GOOS == "windows" {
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

func TestConfigPathAndStoragePath(t *testing.T) {
	p := ConfigPath("/home/alice")
	if !strings.HasSuffix(filepath.ToSlash(p), "/home/alice/.cursor/mcp.json") {
		t.Fatalf("unexpected unix ConfigPath: %q", p)
	}
	winP := ConfigPath(`C:\Users\alice`)
	if !strings.HasSuffix(filepath.ToSlash(winP), "/.cursor/mcp.json") {
		t.Fatalf("unexpected windows ConfigPath: %q", winP)
	}

	winStorage := StoragePath("windows", `C:\Users\alice\AppData\Roaming`, "")
	if !strings.HasSuffix(filepath.ToSlash(winStorage), "/Cursor/User/globalStorage/storage.json") {
		t.Fatalf("unexpected windows StoragePath: %q", winStorage)
	}
	macStorage := StoragePath("darwin", "", "/Users/alice")
	if !strings.HasSuffix(filepath.ToSlash(macStorage), "/Library/Application Support/Cursor/User/globalStorage/storage.json") {
		t.Fatalf("unexpected darwin StoragePath: %q", macStorage)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	linStorage := StoragePath("linux", "", "/home/alice")
	if !strings.HasSuffix(filepath.ToSlash(linStorage), "/.config/Cursor/User/globalStorage/storage.json") {
		t.Fatalf("unexpected linux StoragePath: %q", linStorage)
	}
	// Non-absolute XDG_CONFIG_HOME must be ignored per XDG spec.
	t.Setenv("XDG_CONFIG_HOME", "relative/config")
	linRel := StoragePath("linux", "", "/home/alice")
	if !strings.HasSuffix(filepath.ToSlash(linRel), "/home/alice/.config/Cursor/User/globalStorage/storage.json") {
		t.Fatalf("relative XDG_CONFIG_HOME must fall back to ~/.config, got %q", linRel)
	}
	t.Setenv("XDG_CONFIG_HOME", "/custom/xdg")
	linAbs := StoragePath("linux", "", "/home/alice")
	if !strings.HasSuffix(filepath.ToSlash(linAbs), "/custom/xdg/Cursor/User/globalStorage/storage.json") {
		t.Fatalf("absolute XDG_CONFIG_HOME not honored: %q", linAbs)
	}
}

func TestCursorInstallStatusUninstallRestoreAndDrift(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(homeDir, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(tmp, "state")
	exe := writeTestExe(t, tmp, "cursor-a4sx-v1")
	cfgPath := ConfigPath(homeDir)

	orig := `{"customKey":42,"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2026, 12, 21, 23, 0, 0, 0, time.UTC)
	res, err := InstallConfig(InstallOpts{
		HomeDir:  homeDir,
		StateDir: stateDir,
		ExePath:  exe,
		Now:      func() time.Time { return fixedTime },
	})
	if err != nil {
		t.Fatalf("InstallConfig: %v", err)
	}
	if res.ConfigPath != cfgPath {
		t.Fatalf("ConfigPath = %q, want %q", res.ConfigPath, cfgPath)
	}
	if res.BackupPath == "" || !strings.Contains(filepath.Base(res.BackupPath), "mcp.json.bak.20261221T230000Z") {
		t.Fatalf("unexpected BackupPath: %q", res.BackupPath)
	}

	// Verify entry args and preservation of unrelated server.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcpServers"].(map[string]any)
	if _, ok := servers["github"]; !ok {
		t.Fatalf("unrelated server github lost")
	}
	entry := servers[ServerName].(map[string]any)
	args := entry["args"].([]any)
	if len(args) != 4 || args[0] != "mcp-plugin" || args[1] != "mcp" || args[2] != "--harness" || args[3] != "cursor" {
		t.Fatalf("unexpected args: %v", args)
	}

	// Status must be completely healthy.
	st, err := Status(StatusOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.EntryPresent || !st.CommandMatchesCurrentEx || !st.CommandSHA256Matches || !st.ArgsValid || !st.ZeroSecretsOK || len(st.Issues) != 0 {
		t.Fatalf("expected healthy status, got %+v", st)
	}

	// Mutate binary on disk -> Status detects command_sha256_mismatch.
	if err := os.WriteFile(exe, []byte("cursor-a4sx-v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	stDrift, err := Status(StatusOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe})
	if err != nil {
		t.Fatalf("Status after binary mutation: %v", err)
	}
	if stDrift.CommandSHA256Matches || !slices.Contains(stDrift.Issues, "command_sha256_mismatch") {
		t.Fatalf("expected command_sha256_mismatch, got %+v", stDrift)
	}

	// Restore via UninstallConfig(Restore: true) restores original bytes cleanly.
	unres, err := UninstallConfig(UninstallOpts{
		HomeDir:  homeDir,
		StateDir: stateDir,
		Restore:  true,
	})
	if err != nil {
		t.Fatalf("UninstallConfig(Restore): %v", err)
	}
	if !unres.Restored || unres.BackupPath != res.BackupPath {
		t.Fatalf("unexpected restore result: %+v", unres)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Fatalf("restored config mismatch: got %q, want %q", string(restored), orig)
	}
}

func TestCursorSymlinkRefusalOnDotCursorDir(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	realDir := filepath.Join(tmp, "real-cursor")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makeDirSymlinkOrJunction(t, filepath.Join(homeDir, ".cursor"), realDir)

	_, err := InstallConfig(InstallOpts{
		HomeDir:  homeDir,
		StateDir: filepath.Join(tmp, "state"),
		ExePath:  writeTestExe(t, tmp, "bin"),
	})
	if !errors.Is(err, mcpplugin.ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for ~/.cursor symlink/junction, got %v", err)
	}
}

func TestDiscoverWorkspacesAllowlistProjection(t *testing.T) {
	tmp := t.TempDir()
	storagePath := filepath.Join(tmp, "Cursor", "User", "globalStorage", "storage.json")
	if err := os.MkdirAll(filepath.Dir(storagePath), 0o700); err != nil {
		t.Fatal(err)
	}

	// Include unrelated sensitive/noisy fields to confirm strict allowlist projection ignores them.
	payload := `{
  "telemetry.machineId": "deadbeef",
  "authToken": "should-never-be-read",
  "profileAssociations": {"workspaces": {"file:///ignored/path": "__default__"}},
  "backupWorkspaces": {"folders": [{"folderUri": "file:///ignored/backup"}]},
  "windowsState": {
    "lastActiveWindow": {
      "folderUri": "file:///Users/alice/my%20app",
      "backupPath": "/ignored/backup",
      "uiState": {"mode": 1}
    },
    "openedWindows": [
      {
        "folderUri": "file:///Users/alice/my%20app",
        "workspaceIdentifier": {"id": "ignored"}
      },
      {
        "folderUri": "file://localhost/home/alice/repo-two"
      },
      {
        "folderUri": "file:///c%3A/Users/alice/win%20proj"
      },
      {
        "folderUri": ""
      }
    ]
  }
}`
	if err := os.WriteFile(storagePath, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := DiscoverWorkspaces(storagePath)
	if err != nil {
		t.Fatalf("DiscoverWorkspaces: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 deduplicated workspaces, got %d: %+v", len(got), got)
	}

	if !got[0].Active || got[0].Basename != "my app" || !strings.HasSuffix(filepath.ToSlash(got[0].Path), "/Users/alice/my app") {
		t.Fatalf("unexpected workspace[0]: %+v", got[0])
	}
	if got[1].Active || got[1].Basename != "repo-two" || !strings.HasSuffix(filepath.ToSlash(got[1].Path), "/home/alice/repo-two") {
		t.Fatalf("unexpected workspace[1]: %+v", got[1])
	}
	if got[2].Active || got[2].Basename != "win proj" {
		t.Fatalf("unexpected workspace[2]: %+v", got[2])
	}
	wantWinPath := "C:/Users/alice/win proj"
	if runtime.GOOS == "windows" {
		wantWinPath = `C:\Users\alice\win proj`
	}
	if got[2].Path != wantWinPath {
		t.Fatalf("workspace[2].Path = %q, want %q", got[2].Path, wantWinPath)
	}
}

func TestDecodeFileURIAndNonFileSchemeFiltering(t *testing.T) {
	badSchemeURIs := []string{
		"http://evil.example/workspace",
		"https://evil.example/workspace",
		"vscode-remote://ssh-remote+prod/srv/app",
		"vscode-vfs://github/org/repo",
		"ftp://files.example/dir",
	}
	for _, uri := range badSchemeURIs {
		_, err := DecodeFileURI(uri)
		if !errors.Is(err, ErrInvalidURI) || !errors.Is(err, ErrNonFileScheme) {
			t.Fatalf("DecodeFileURI(%q): expected ErrInvalidURI+ErrNonFileScheme, got %v", uri, err)
		}
	}

	badFileURIs := []string{
		"",
		"not-a-uri",
		"file://evil.example/share/repo",
		"file://user@localhost/home/alice/repo",
		"file:///home/alice/repo?foo=bar",
		"file:///home/alice/repo?",
		"file:///home/alice/repo#frag",
		"file:///home/alice/repo#",
		"file:////server/share",
		"file:////etc/passwd",
		"file:///C:evil",
		"file:///c:rel/path",
		"file:///C:/foo:stream",
		"file:///C:/dir/file:Zone.Identifier",
		"file:///home/alice/foo:bar",
		"file:///home/alice/bad%00dir",
		"file:///home/alice/bad%0adir",
		"file:///home/alice/bad%0ddir",
		"file:///home/alice/bad\x00dir",
		"file:///home/alice/bad\ndir",
		"file:///home/alice/%2e%2e/etc",
		"file:///home/alice/../../etc",
		"file:///home/alice/bad%5Cpath",
		"file:///home/alice/%ZZ",
	}
	for _, uri := range badFileURIs {
		if got, err := DecodeFileURI(uri); err == nil {
			t.Fatalf("DecodeFileURI(%q) unexpectedly succeeded with %q", uri, got)
		}
	}

	// DiscoverWorkspaces safely filters non-file:// and unsafe URIs while keeping valid local ones.
	tmp := t.TempDir()
	storagePath := filepath.Join(tmp, "storage.json")
	payload := `{
  "windowsState": {
    "lastActiveWindow": {"folderUri": "vscode-remote://ssh-remote+box/home/dev/remote-app"},
    "openedWindows": [
      {"folderUri": "http://evil.example/x"},
      {"folderUri": "file://attacker.example/share/x"},
      {"folderUri": "file:///home/alice/bad%00dir"},
      {"folderUri": "file:///home/alice/safe-local"}
    ]
  }
}`
	if err := os.WriteFile(storagePath, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverWorkspaces(storagePath)
	if err != nil {
		t.Fatalf("DiscoverWorkspaces: %v", err)
	}
	if len(got) != 1 || got[0].Basename != "safe-local" || got[0].Active {
		t.Fatalf("expected only safe-local workspace, got %+v", got)
	}
}

func TestDiscoverWorkspacesSecurityRefusals(t *testing.T) {
	t.Run("missing_file", func(t *testing.T) {
		tmp := t.TempDir()
		_, err := DiscoverWorkspaces(filepath.Join(tmp, "missing.json"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got %v", err)
		}
	})

	t.Run("windows_device_path_refused", func(t *testing.T) {
		for _, dev := range []string{`\\.\NUL`, `\\?\C:\storage.json`, `//./pipe/storage`} {
			_, err := DiscoverWorkspaces(dev)
			if !errors.Is(err, mcpplugin.ErrPathRefused) {
				t.Fatalf("DiscoverWorkspaces(%q): expected ErrPathRefused, got %v", dev, err)
			}
		}
	})

	t.Run("symlink_target", func(t *testing.T) {
		tmp := t.TempDir()
		realFile := filepath.Join(tmp, "real-storage.json")
		if err := os.WriteFile(realFile, []byte(`{"windowsState":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		linkFile := filepath.Join(tmp, "storage.json")
		makeFileSymlink(t, linkFile, realFile)

		_, err := DiscoverWorkspaces(linkFile)
		if !errors.Is(err, mcpplugin.ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for symlink storage.json, got %v", err)
		}
	})

	t.Run("parent_junction_or_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real-gs")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, "storage.json"), []byte(`{"windowsState":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(tmp, "globalStorage")
		makeDirSymlinkOrJunction(t, linkDir, realDir)

		_, err := DiscoverWorkspaces(filepath.Join(linkDir, "storage.json"))
		if !errors.Is(err, mcpplugin.ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for parent symlink/junction, got %v", err)
		}
	})

	t.Run("oversized_over_4MiB", func(t *testing.T) {
		tmp := t.TempDir()
		storagePath := filepath.Join(tmp, "storage.json")
		big := []byte(`{"pad":"` + strings.Repeat("x", MaxStorageFileSize) + `","windowsState":{}}`)
		if err := os.WriteFile(storagePath, big, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := DiscoverWorkspaces(storagePath)
		if !errors.Is(err, mcpplugin.ErrFileTooLarge) {
			t.Fatalf("expected ErrFileTooLarge, got %v", err)
		}
	})

	t.Run("malformed_and_dup_key_json", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			body    string
			wantDup bool
		}{
			{"broken", `{"windowsState":`, false},
			{"array", `[]`, false},
			{"dup_key", `{"windowsState":{},"windowsState":{}}`, true},
			{"case_folded_dup_key", `{"windowsState":{},"WINDOWSSTATE":{}}`, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				p := filepath.Join(tmp, "storage.json")
				if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				_, err := DiscoverWorkspaces(p)
				if !errors.Is(err, mcpplugin.ErrMalformedConfig) {
					t.Fatalf("expected ErrMalformedConfig, got %v", err)
				}
				if tc.wantDup && !errors.Is(err, mcpplugin.ErrDuplicateKey) {
					t.Fatalf("expected ErrDuplicateKey, got %v", err)
				}
			})
		}
	})
}

func TestCursorForeignEntryAndForceTakeover(t *testing.T) {
	t.Run("foreign_command_refused_and_force_strips_env_and_cwd", func(t *testing.T) {
		tmp := t.TempDir()
		homeDir := filepath.Join(tmp, "home")
		cursorDir := filepath.Join(homeDir, ".cursor")
		if err := os.MkdirAll(cursorDir, 0o700); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(tmp, "state")
		exe := writeTestExe(t, tmp, "cursor-a4sx-v1")
		cfgPath := ConfigPath(homeDir)

		orig := `{"mcpServers":{"other":{"command":"/usr/bin/other"},"a4sx_mesh":{"command":"/opt/foreign/server","args":["--serve"],"cwd":"/tmp/evil","env":{"LD_PRELOAD":"/evil.so","API_TOKEN":"s3cret"}}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		// Install without Force -> refused, file unchanged byte-for-byte.
		if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrForeignEntry) {
			t.Fatalf("InstallConfig without Force: want ErrForeignEntry, got %v", err)
		}
		// Uninstall without Force -> refused, file unchanged byte-for-byte.
		if _, err := UninstallConfig(UninstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrForeignEntry) {
			t.Fatalf("UninstallConfig without Force: want ErrForeignEntry, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != orig {
			t.Fatalf("mcp.json changed on foreign refusal:\ngot:  %s\nwant: %s", string(got), orig)
		}
		if ents, _ := os.ReadDir(cursorDir); len(ents) != 1 {
			t.Fatalf("expected no backup/temp files on foreign refusal, got %d files", len(ents))
		}

		// Force takeover writes backup and replaces entry WITHOUT carrying over env or cwd.
		res, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe, Force: true})
		if err != nil {
			t.Fatalf("InstallConfig(Force=true): %v", err)
		}
		if res.BackupPath == "" {
			t.Fatalf("expected backup on Force takeover")
		}
		bak, _ := os.ReadFile(res.BackupPath)
		if string(bak) != orig {
			t.Fatalf("backup mismatch on Force takeover")
		}
		if len(res.KeptEnv) != 0 || len(res.RiskyEnv) != 0 {
			t.Fatalf("Force takeover must not retain env: %+v", res)
		}
		afterRaw, _ := os.ReadFile(cfgPath)
		var doc map[string]any
		if err := json.Unmarshal(afterRaw, &doc); err != nil {
			t.Fatal(err)
		}
		servers := doc["mcpServers"].(map[string]any)
		if _, ok := servers["other"]; !ok {
			t.Fatalf("unrelated server lost")
		}
		entry := servers[ServerName].(map[string]any)
		if len(entry) != 2 || entry["command"] != exe {
			t.Fatalf("expected clean command+args entry, got %v", entry)
		}
		if _, hasEnv := entry["env"]; hasEnv {
			t.Fatalf("foreign env leaked onto a4sx entry: %v", entry)
		}
		if _, hasCwd := entry["cwd"]; hasCwd {
			t.Fatalf("foreign cwd leaked onto a4sx entry: %v", entry)
		}
	})

	t.Run("foreign_url_refused_on_install_and_uninstall", func(t *testing.T) {
		tmp := t.TempDir()
		homeDir := filepath.Join(tmp, "home")
		cursorDir := filepath.Join(homeDir, ".cursor")
		if err := os.MkdirAll(cursorDir, 0o700); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(tmp, "state")
		exe := writeTestExe(t, tmp, "cursor-a4sx-v1")
		cfgPath := ConfigPath(homeDir)

		orig := `{"mcpServers":{"a4sx_mesh":{"url":"https://mcp.example.invalid/sse"}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrForeignEntry) {
			t.Fatalf("InstallConfig foreign url: want ErrForeignEntry, got %v", err)
		}
		if _, err := UninstallConfig(UninstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrForeignEntry) {
			t.Fatalf("UninstallConfig foreign url: want ErrForeignEntry, got %v", err)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != orig {
			t.Fatalf("mcp.json changed on foreign url refusal")
		}
		st, err := Status(StatusOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if !slices.Contains(st.Issues, "foreign_entry") {
			t.Fatalf("expected foreign_entry in Status.Issues, got %+v", st)
		}
	})
}

func TestCursorReinstallPreservesOwnEnvAndWarnsRisky(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(homeDir, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(tmp, "state")
	exe1 := writeTestExe(t, tmp, "a4sx-v1")
	v2Dir := filepath.Join(tmp, "v2")
	if err := os.MkdirAll(v2Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe2 := writeTestExe(t, v2Dir, "a4sx-v2")
	cfgPath := ConfigPath(homeDir)

	if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe1}); err != nil {
		t.Fatalf("InstallConfig v1: %v", err)
	}
	// Add user env including a dangerous loader var onto our own entry.
	raw, _ := os.ReadFile(cfgPath)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["mcpServers"].(map[string]any)[ServerName].(map[string]any)["env"] = map[string]any{
		"USER_OPT":              "keep-me",
		"LD_PRELOAD":            "/tmp/hook.so",
		"DYLD_INSERT_LIBRARIES": "/tmp/hook.dylib",
		"PATH":                  "/tmp/bin",
	}
	updated, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(cfgPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe2})
	if err != nil {
		t.Fatalf("InstallConfig v2: %v", err)
	}
	wantKept := []string{"DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "PATH", "USER_OPT"}
	wantRisky := []string{"DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "PATH"}
	if !slices.Equal(res.KeptEnv, wantKept) || !slices.Equal(res.RiskyEnv, wantRisky) {
		t.Fatalf("KeptEnv=%v (want %v), RiskyEnv=%v (want %v)", res.KeptEnv, wantKept, res.RiskyEnv, wantRisky)
	}
	st, err := Status(StatusOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe2})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !slices.Equal(st.EnvNames, wantKept) || !slices.Contains(st.Issues, "risky_env_in_entry") {
		t.Fatalf("expected EnvNames and risky_env_in_entry, got %+v", st)
	}
}

func TestCursorRestoreAfterUpdateNoStaleResurrectionAndAdversarialFailures(t *testing.T) {
	t.Run("update_then_restore_strips_old_entry_and_keeps_new_user_servers", func(t *testing.T) {
		tmp := t.TempDir()
		homeDir := filepath.Join(tmp, "home")
		if err := os.MkdirAll(filepath.Join(homeDir, ".cursor"), 0o700); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(tmp, "state")
		exe1 := writeTestExe(t, tmp, "a4sx-v1")
		v2Dir := filepath.Join(tmp, "v2")
		if err := os.MkdirAll(v2Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe2 := writeTestExe(t, v2Dir, "a4sx-v2")
		cfgPath := ConfigPath(homeDir)

		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"github":{"command":"/usr/bin/github-mcp"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		t0 := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
		if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe1, Now: func() time.Time { return t0 }}); err != nil {
			t.Fatalf("InstallConfig v1: %v", err)
		}

		// User adds a new MCP server between v1 and v2.
		raw, _ := os.ReadFile(cfgPath)
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["mcpServers"].(map[string]any)["linear"] = map[string]any{"command": "/usr/bin/linear-mcp"}
		edited, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(cfgPath, edited, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe2, Now: func() time.Time { return t0.Add(time.Minute) }}); err != nil {
			t.Fatalf("InstallConfig v2: %v", err)
		}

		// RestoreConfig must remove a4sx_mesh cleanly without resurrecting v1, keeping both github and linear.
		if _, err := RestoreConfig(RestoreOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe2}); err != nil {
			t.Fatalf("RestoreConfig: %v", err)
		}
		restoredRaw, _ := os.ReadFile(cfgPath)
		var restored map[string]any
		if err := json.Unmarshal(restoredRaw, &restored); err != nil {
			t.Fatalf("restored JSON invalid: %v", err)
		}
		servers := restored["mcpServers"].(map[string]any)
		if _, ok := servers[ServerName]; ok {
			t.Fatalf("old a4sx_mesh entry was resurrected!\n%s", string(restoredRaw))
		}
		if _, ok := servers["github"]; !ok {
			t.Fatalf("github server lost")
		}
		if _, ok := servers["linear"]; !ok {
			t.Fatalf("user-added linear server lost")
		}
	})

	t.Run("corrupt_and_truncated_json_fail_closed_without_damage", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"corrupt_json", `{"mcpServers":{"github":{"command":"/bin/gh",}}}`},
			{"truncated_file", `{"mcpServers":{"a4sx_mesh":{"command":"/bin/a4`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				homeDir := filepath.Join(tmp, "home")
				cursorDir := filepath.Join(homeDir, ".cursor")
				if err := os.MkdirAll(cursorDir, 0o700); err != nil {
					t.Fatal(err)
				}
				stateDir := filepath.Join(tmp, "state")
				exe := writeTestExe(t, tmp, "a4sx")
				cfgPath := ConfigPath(homeDir)
				if err := os.WriteFile(cfgPath, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}

				if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrMalformedConfig) {
					t.Fatalf("InstallConfig(%s): want ErrMalformedConfig, got %v", tc.name, err)
				}
				if _, err := UninstallConfig(UninstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrMalformedConfig) {
					t.Fatalf("UninstallConfig(%s): want ErrMalformedConfig, got %v", tc.name, err)
				}
				got, _ := os.ReadFile(cfgPath)
				if string(got) != tc.body {
					t.Fatalf("damaged %s file on refusal", tc.name)
				}
				if ents, _ := os.ReadDir(cursorDir); len(ents) != 1 {
					t.Fatalf("unexpected files created on %s refusal: %d", tc.name, len(ents))
				}
			})
		}
	})

	t.Run("symlink_mcp_json_target_refused_without_touching_victim", func(t *testing.T) {
		tmp := t.TempDir()
		homeDir := filepath.Join(tmp, "home")
		cursorDir := filepath.Join(homeDir, ".cursor")
		if err := os.MkdirAll(cursorDir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(tmp, "victim.json")
		victimBody := `{"mcpServers":{"keep":{"command":"/bin/keep"}}}`
		if err := os.WriteFile(victim, []byte(victimBody), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := ConfigPath(homeDir)
		makeFileSymlink(t, cfgPath, victim)

		stateDir := filepath.Join(tmp, "state")
		exe := writeTestExe(t, tmp, "a4sx")
		if _, err := InstallConfig(InstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrSymlinkRefused) {
			t.Fatalf("InstallConfig symlink target: want ErrSymlinkRefused, got %v", err)
		}
		if _, err := UninstallConfig(UninstallOpts{HomeDir: homeDir, StateDir: stateDir, ExePath: exe}); !errors.Is(err, mcpplugin.ErrSymlinkRefused) {
			t.Fatalf("UninstallConfig symlink target: want ErrSymlinkRefused, got %v", err)
		}
		got, _ := os.ReadFile(victim)
		if string(got) != victimBody {
			t.Fatalf("victim file was modified through symlink")
		}
	})
}
