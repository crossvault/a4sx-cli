package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func runCDPluginCmd(t *testing.T, argv []string) (int, string, string) {
	t.Helper()
	fn, ok := commands["plugin"]
	if !ok {
		t.Fatal("plugin command not registered")
	}
	var outBuf, errBuf bytes.Buffer
	rc, err := fn(cli.Streams{Out: &outBuf, Err: &errBuf}, argv)
	if err != nil {
		t.Fatalf("plugin %v returned error: %v", argv, err)
	}
	return rc, outBuf.String(), errBuf.String()
}

func hookCDPluginIsolated(t *testing.T, cfgPath, stateDir, exe string) {
	t.Helper()
	origInst := cdplugin.PluginInstallFunc
	origUninst := cdplugin.PluginUninstallFunc
	cdplugin.PluginInstallFunc = func(opts cdplugin.InstallOpts) (cdplugin.InstallResult, error) {
		opts.ConfigPath = cfgPath
		opts.StateDir = stateDir
		opts.ExePath = exe
		return cdplugin.Install(opts)
	}
	cdplugin.PluginUninstallFunc = func(opts cdplugin.UninstallOpts) (cdplugin.UninstallResult, error) {
		opts.ConfigPath = cfgPath
		opts.StateDir = stateDir
		opts.ExePath = exe
		return cdplugin.Uninstall(opts)
	}
	t.Cleanup(func() {
		cdplugin.PluginInstallFunc = origInst
		cdplugin.PluginUninstallFunc = origUninst
	})
}

func TestCDPluginCLIForeignEntryRootKeptRiskyAndBackupSavedTexts(t *testing.T) {
	t.Run("foreign_entry_refusal_on_install_and_uninstall_and_force_takeover_backup_text", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, cdplugin.ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := filepath.Join(tmp, "a4sx-v1")
		if err := os.WriteFile(exe, []byte("bin-v1"), 0o700); err != nil {
			t.Fatal(err)
		}

		foreign := `{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":{"command":"/opt/foreign/mcp","args":["serve"]}}}`
		if err := os.WriteFile(cfgPath, []byte(foreign), 0o600); err != nil {
			t.Fatal(err)
		}
		hookCDPluginIsolated(t, cfgPath, stateDir, exe)

		wantForeignInstall := "Claude Desktop's settings already have an entry called a4sx_mesh that a4sx didn't make. Nothing was changed. To replace it, run the same command with --force; a4sx saves a copy of the file first."
		wantForeignUninstall := "Claude Desktop's settings already have an entry called a4sx_mesh that a4sx didn't make. Nothing was changed. To remove it, run the same command with --force; a4sx saves a copy of the file first."

		rc, out, errOut := runCDPluginCmd(t, []string{"install", "claude-desktop", "--yes"})
		if rc == 0 || !strings.Contains(errOut, wantForeignInstall) {
			t.Fatalf("install foreign refusal: rc=%d out=%q err=%q (want %q)", rc, out, errOut, wantForeignInstall)
		}

		rc, out, errOut = runCDPluginCmd(t, []string{"uninstall", "claude-desktop", "--yes"})
		if rc == 0 || !strings.Contains(errOut, wantForeignUninstall) {
			t.Fatalf("uninstall foreign refusal: rc=%d out=%q err=%q (want %q)", rc, out, errOut, wantForeignUninstall)
		}

		// Force takeover prints "The file as it was before is saved as <backup>."
		rc, out, errOut = runCDPluginCmd(t, []string{"install", "claude-desktop", "--yes", "--force"})
		if rc != 0 {
			t.Fatalf("force install failed: rc=%d out=%q err=%q", rc, out, errOut)
		}
		if !strings.Contains(out, "The file as it was before is saved as ") {
			t.Fatalf("force install missing backup-saved sentence: out=%q", out)
		}

		// Force uninstall prints "The file as it was before is saved as <backup>."
		rc, out, errOut = runCDPluginCmd(t, []string{"uninstall", "claude-desktop", "--yes", "--force"})
		if rc != 0 {
			t.Fatalf("force uninstall failed: rc=%d out=%q err=%q", rc, out, errOut)
		}
		if !strings.Contains(out, "The file as it was before is saved as ") {
			t.Fatalf("force uninstall missing backup-saved sentence: out=%q", out)
		}
	})

	t.Run("root_refusal_prints_exact_verbatim_text", func(t *testing.T) {
		origInst := cdplugin.PluginInstallFunc
		origUninst := cdplugin.PluginUninstallFunc
		cdplugin.PluginInstallFunc = func(cdplugin.InstallOpts) (cdplugin.InstallResult, error) {
			return cdplugin.InstallResult{}, cdplugin.ErrRootRefused
		}
		cdplugin.PluginUninstallFunc = func(cdplugin.UninstallOpts) (cdplugin.UninstallResult, error) {
			return cdplugin.UninstallResult{}, cdplugin.ErrRootRefused
		}
		t.Cleanup(func() {
			cdplugin.PluginInstallFunc = origInst
			cdplugin.PluginUninstallFunc = origUninst
		})

		wantRoot := "These settings belong to another user, so a4sx didn't change them as root. Run the command as that user, without sudo."
		for _, argv := range [][]string{
			{"install", "claude-desktop", "--yes"},
			{"uninstall", "claude-desktop", "--yes"},
			{"uninstall", "claude-desktop", "--yes", "--restore"},
		} {
			rc, out, errOut := runCDPluginCmd(t, argv)
			if rc == 0 || !strings.Contains(errOut, wantRoot) {
				t.Fatalf("plugin %v root refusal: rc=%d out=%q err=%q (want %q)", argv, rc, out, errOut, wantRoot)
			}
		}
	})

	t.Run("reinstall_and_already_installed_print_kept_and_risky_settings", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, cdplugin.ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := filepath.Join(tmp, "a4sx-v1")
		exe2 := filepath.Join(tmp, "a4sx-v2")
		if err := os.WriteFile(exe1, []byte("bin-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe2, []byte("bin-v2"), 0o700); err != nil {
			t.Fatal(err)
		}

		hookCDPluginIsolated(t, cfgPath, stateDir, exe1)
		if rc, out, errOut := runCDPluginCmd(t, []string{"install", "claude-desktop", "--yes"}); rc != 0 {
			t.Fatalf("initial install failed: rc=%d out=%q err=%q", rc, out, errOut)
		}

		// User adds envFile, cwd, and LD_PRELOAD to our entry.
		doc := map[string]any{
			"mcpServers": map[string]any{
				cdplugin.ServerKey: map[string]any{
					"command": exe1,
					"args":    []string{"cd-plugin", "mcp"},
					"env":     map[string]any{"LD_PRELOAD": "/evil.so"},
					"envFile": "/secret/.env",
					"cwd":     "/tmp/evil",
				},
			},
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		wantKept := "Kept from your entry: LD_PRELOAD, cwd, envFile."
		wantRisky := "These can change what a4sx starts or which server it talks to: LD_PRELOAD, cwd, envFile. If you didn't set them, remove them from " + cfgPath + "."

		// 1. Same exe -> AlreadyInstalled MUST STILL print BOTH kept and risky sentences!
		rc, out, errOut := runCDPluginCmd(t, []string{"install", "claude-desktop", "--yes"})
		if rc != 0 {
			t.Fatalf("already-installed check failed: rc=%d out=%q err=%q", rc, out, errOut)
		}
		if !strings.Contains(out, wantKept) || !strings.Contains(out, wantRisky) {
			t.Fatalf("AlreadyInstalled output missing kept/risky sentences:\ngot:       %q\nwantKept:  %q\nwantRisky: %q", out, wantKept, wantRisky)
		}
		for _, secret := range []string{"/evil.so", "/secret/.env", "/tmp/evil"} {
			if strings.Contains(out, secret) {
				t.Fatalf("secret %q leaked in stdout: %q", secret, out)
			}
		}

		// 2. Upgrade to exe2 -> prints BOTH kept and risky sentences!
		hookCDPluginIsolated(t, cfgPath, stateDir, exe2)
		rc, out, errOut = runCDPluginCmd(t, []string{"install", "claude-desktop", "--yes"})
		if rc != 0 {
			t.Fatalf("upgrade install failed: rc=%d out=%q err=%q", rc, out, errOut)
		}
		if !strings.Contains(out, wantKept) || !strings.Contains(out, wantRisky) {
			t.Fatalf("upgrade output missing kept/risky sentences:\ngot:       %q\nwantKept:  %q\nwantRisky: %q", out, wantKept, wantRisky)
		}
	})

	t.Run("forced_restore_over_drift_prints_backup_saved_sentence", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, cdplugin.ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := filepath.Join(tmp, "a4sx-v1")
		if err := os.WriteFile(exe, []byte("bin-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"/bin/other"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		hookCDPluginIsolated(t, cfgPath, stateDir, exe)
		if rc, out, errOut := runCDPluginCmd(t, []string{"install", "claude-desktop", "--yes"}); rc != 0 {
			t.Fatalf("install failed: rc=%d out=%q err=%q", rc, out, errOut)
		}

		// Drift the config, then run forced restore via CLI.
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"/bin/other"},"drifted":{"command":"/bin/d"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		rc, out, errOut := runCDPluginCmd(t, []string{"uninstall", "claude-desktop", "--yes", "--restore", "--force"})
		if rc != 0 {
			t.Fatalf("forced restore failed: rc=%d out=%q err=%q", rc, out, errOut)
		}
		if !strings.Contains(out, "The file as it was before is saved as ") {
			t.Fatalf("forced restore missing backup-saved sentence: out=%q", out)
		}
	})

	t.Run("forced_restore_with_missing_original_backup_prints_later_backup_notice", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, cdplugin.ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe1 := filepath.Join(tmp, "a4sx-v1")
		exe2 := filepath.Join(tmp, "a4sx-v2")
		if err := os.WriteFile(exe1, []byte("bin-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe2, []byte("bin-v2"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"/bin/other"},"a4sx_mesh":{"command":"/opt/foreign/mcp","args":["serve"]}}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		// Force takeover with exe1, then normal update with exe2, then remove original takeover backup.
		inst1, err := cdplugin.Install(cdplugin.InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe1, Force: true, Consent: cdplugin.ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		inst2, err := cdplugin.Install(cdplugin.InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe2, Consent: cdplugin.ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(inst1.BackupPath); err != nil {
			t.Fatal(err)
		}

		hookCDPluginIsolated(t, cfgPath, stateDir, exe2)
		rc, out, errOut := runCDPluginCmd(t, []string{"uninstall", "claude-desktop", "--yes", "--restore", "--force"})
		if rc != 0 {
			t.Fatalf("forced restore fallback failed: rc=%d out=%q err=%q", rc, out, errOut)
		}
		wantNotice := "The copy from before a4sx was first installed is gone, so a4sx used a later one: " + inst2.BackupPath + "."
		if !strings.Contains(out, wantNotice) {
			t.Fatalf("missing original-backup-missing notice:\ngot:  %q\nwant: %q", out, wantNotice)
		}
	})
}
