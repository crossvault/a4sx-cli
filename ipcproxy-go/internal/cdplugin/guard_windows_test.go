//go:build windows

package cdplugin

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func makeWindowsJunction(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetDir).CombinedOutput()
	if err != nil {
		t.Fatalf("cmd /c mklink /J %q %q failed: %v (%s)", linkPath, targetDir, err, string(out))
	}
}

func TestCDWindowsProfileJunctionAncestorAllowedAndLastFolderRefused(t *testing.T) {
	t.Run("ancestor_junction_succeeds_for_install_restore_and_uninstall", func(t *testing.T) {
		tmp := t.TempDir()
		realProfile := filepath.Join(tmp, "real-profile")
		realClaude := filepath.Join(realProfile, "AppData", "Roaming", "Claude")
		if err := os.MkdirAll(realClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		junctionProfile := filepath.Join(tmp, "profile-junction")
		makeWindowsJunction(t, junctionProfile, realProfile)

		cfgPath := filepath.Join(junctionProfile, "AppData", "Roaming", "Claude", ConfigFileName)
		realCfg := filepath.Join(realClaude, ConfigFileName)
		stateDir := filepath.Join(junctionProfile, "AppData", "Local", "state")
		exe := writeFakeExeFile(t, tmp, "a4sx.exe", "bin-v1")

		orig := `{"mcpServers":{"other":{"command":"C:\\bin\\other.exe"}}}`
		if err := os.WriteFile(realCfg, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. Install succeeds when reached through a profile/ancestor directory junction.
		inst, err := Install(InstallOpts{
			GOOS:       "windows",
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatalf("Install through Windows profile junction failed: %v", err)
		}
		if inst.BackupPath == "" {
			t.Fatalf("expected backup path from Install")
		}

		// 2. Restore succeeds through the junction.
		if _, err := Restore(RestoreOpts{
			GOOS:       "windows",
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Restore through Windows profile junction failed: %v", err)
		}
		if got, _ := os.ReadFile(realCfg); string(got) != orig {
			t.Fatalf("config mismatch after Restore: got %q want %q", string(got), orig)
		}

		// 3. Re-install and Uninstall both succeed through the junction.
		if _, err := Install(InstallOpts{
			GOOS:       "windows",
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("re-Install through Windows profile junction failed: %v", err)
		}
		unres, err := Uninstall(UninstallOpts{
			GOOS:       "windows",
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatalf("Uninstall through Windows profile junction failed: %v", err)
		}
		if !unres.Removed {
			t.Fatalf("expected Uninstall Removed=true, got %+v", unres)
		}
	})

	t.Run("last_folder_junction_still_refused", func(t *testing.T) {
		tmp := t.TempDir()
		realClaude := filepath.Join(tmp, "real-claude")
		if err := os.MkdirAll(realClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		linkClaude := filepath.Join(tmp, "Claude")
		makeWindowsJunction(t, linkClaude, realClaude)

		cfgPath := filepath.Join(linkClaude, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx.exe", "bin-v1")

		if _, err := Install(InstallOpts{
			GOOS:       "windows",
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("Install with junction at last folder Claude: want ErrSymlinkRefused, got %v", err)
		}
	})
}
