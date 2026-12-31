//go:build !windows

package cdplugin

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCDRootRefusesMutatingNonRootOwnedConfigOrDir(t *testing.T) {
	origEuid := geteuidFunc
	origUID := fileUIDFunc
	t.Cleanup(func() {
		geteuidFunc = origEuid
		fileUIDFunc = origUID
	})

	t.Run("fresh_install_into_non_root_parent_dir_refused_before_mkdir", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude") // does not exist yet; tmp is owned by UID 1000
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }

		_, err := Install(InstallOpts{
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Force:      true,
			Consent:    ConsentOpts{Yes: true},
		})
		if !errors.Is(err, ErrRootRefused) {
			t.Fatalf("expected ErrRootRefused on fresh install into non-root dir, got %v", err)
		}
		if _, statErr := os.Lstat(claudeDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("root refusal must not create Claude directory: statErr=%v", statErr)
		}
		if _, statErr := os.Lstat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("root refusal must not create state directory: statErr=%v", statErr)
		}
	})

	t.Run("install_uninstall_restore_refused_on_non_root_existing_file_without_backups_or_temps", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		// Perform a normal non-root install first so config + backup + manifest exist.
		geteuidFunc = func() int { return 1000 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }

		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"/bin/other"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := Install(InstallOpts{
			ConfigPath: cfgPath,
			StateDir:   stateDir,
			ExePath:    exe,
			Consent:    ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatalf("setup non-root Install: %v", err)
		}
		beforeCfg, _ := os.ReadFile(cfgPath)
		beforeFiles := listDirNamesExcept(t, claudeDir, ConfigFileName)

		// Now switch to euid == 0 against UID 1000 owned files.
		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Install as root on non-root file: want ErrRootRefused, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Uninstall as root on non-root file: want ErrRootRefused, got %v", err)
		}
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Restore as root on non-root file: want ErrRootRefused, got %v", err)
		}

		afterCfg, _ := os.ReadFile(cfgPath)
		if string(afterCfg) != string(beforeCfg) {
			t.Fatalf("root refusal modified config file")
		}
		afterFiles := listDirNamesExcept(t, claudeDir, ConfigFileName)
		if len(afterFiles) != len(beforeFiles) || (len(afterFiles) == 1 && afterFiles[0] != filepath.Base(inst.BackupPath)) {
			t.Fatalf("root refusal created extra files: before=%v after=%v", beforeFiles, afterFiles)
		}
	})

	t.Run("root_allowed_when_dir_and_file_are_root_owned", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 0, true }

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		}); err != nil {
			t.Fatalf("Install as root on root-owned dir should succeed, got %v", err)
		}
	})

	t.Run("uninstall_refused_as_root_on_non_root_file", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")
		orig := `{"mcpServers":{"a4sx_mesh":{"command":` + mustJSON(exe) + `,"args":["cd-plugin","mcp"]}}}`
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }

		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Uninstall as root: want ErrRootRefused, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != orig {
			t.Fatalf("Uninstall root refusal mutated config")
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("Uninstall root refusal created backup/temp files: %v", extra)
		}
	})

	t.Run("restore_refused_as_root_on_non_root_file", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		geteuidFunc = func() int { return 1000 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"/bin/other"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		beforeCfg, _ := os.ReadFile(cfgPath)

		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Restore as root: want ErrRootRefused, got %v", err)
		}
		if afterCfg, _ := os.ReadFile(cfgPath); string(afterCfg) != string(beforeCfg) {
			t.Fatalf("Restore root refusal mutated config")
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 1 || extra[0] != filepath.Base(inst.BackupPath) {
			t.Fatalf("Restore root refusal created extra files: %v", extra)
		}
	})

	t.Run("pre_write_writeConfigAtomicChecked_refused_as_root_and_cleans_up_temp", func(t *testing.T) {
		tmp := t.TempDir()
		claudeDir := filepath.Join(tmp, "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		orig := []byte(`{"mcpServers":{}}`)
		if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}

		// 1. Direct refusal before creating temp file.
		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }
		if err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"changed":true}`), true, orig); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("writeConfigAtomicChecked as root: want ErrRootRefused, got %v", err)
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("writeConfigAtomicChecked root refusal left files: %v", extra)
		}

		// 2. Ownership changes between temp creation and replace -> refused and temp cleaned up.
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 0, true }
		onceBeforeReplace(t, func() {
			fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }
		})
		if err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"changed":true}`), true, orig); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("writeConfigAtomicChecked mid-write owner flip: want ErrRootRefused, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != string(orig) {
			t.Fatalf("writeConfigAtomicChecked modified config on mid-write root refusal")
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("writeConfigAtomicChecked left temp file after mid-write root refusal: %v", extra)
		}
	})

	t.Run("non_root_ancestor_two_levels_up_refused_even_when_target_dir_and_file_are_root_owned", func(t *testing.T) {
		tmp := t.TempDir()
		dirA := filepath.Join(tmp, "a")
		claudeDir := filepath.Join(dirA, "b", "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		// Seed a valid install as non-root first so config, backup, and manifest exist.
		geteuidFunc = func() int { return 1000 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }
		if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"other":{"command":"/bin/other"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
		})
		if err != nil {
			t.Fatalf("setup non-root Install: %v", err)
		}
		beforeCfg, _ := os.ReadFile(cfgPath)

		aInfo, err := os.Lstat(dirA)
		if err != nil {
			t.Fatal(err)
		}

		// Now run as euid == 0 where ONLY ancestor `a` (2 levels above Claude) is owned by UID 1000,
		// while `b`, `Claude`, `claude_desktop_config.json`, and backup report UID 0!
		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
			if os.SameFile(fi, aInfo) {
				return 1000, true
			}
			return 0, true
		}

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Install with non-root ancestor 2 levels up: want ErrRootRefused, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Uninstall with non-root ancestor 2 levels up: want ErrRootRefused, got %v", err)
		}
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Restore with non-root ancestor 2 levels up: want ErrRootRefused, got %v", err)
		}
		if err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"changed":true}`), true, beforeCfg); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("writeConfigAtomicChecked with non-root ancestor 2 levels up: want ErrRootRefused, got %v", err)
		}
		if afterCfg, _ := os.ReadFile(cfgPath); string(afterCfg) != string(beforeCfg) {
			t.Fatalf("non-root ancestor refusal modified config")
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 1 || extra[0] != filepath.Base(inst.BackupPath) {
			t.Fatalf("non-root ancestor refusal created extra files: %v", extra)
		}
	})

	t.Run("non_root_ancestor_refused_even_when_child_swapped_to_root_owned_symlink_target", func(t *testing.T) {
		tmp := t.TempDir()
		dirA := filepath.Join(tmp, "a")
		if err := os.MkdirAll(dirA, 0o700); err != nil {
			t.Fatal(err)
		}
		rootTarget := filepath.Join(tmp, "root-target")
		rootClaude := filepath.Join(rootTarget, "Claude")
		if err := os.MkdirAll(rootClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		rootCfg := filepath.Join(rootClaude, ConfigFileName)
		orig := `{"mcpServers":{"root":{"command":"/sbin/root-mcp"}}}`
		if err := os.WriteFile(rootCfg, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		// User owns `a` and swaps `a/b` to a symlink pointing into a root-owned target tree.
		if err := os.Symlink(rootTarget, filepath.Join(dirA, "b")); err != nil {
			t.Fatal(err)
		}

		aInfo, err := os.Lstat(dirA)
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dirA, "b", "Claude", ConfigFileName)
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
			if os.SameFile(fi, aInfo) {
				return 1000, true
			}
			return 0, true
		}

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Install through non-root ancestor + symlink to root target: want ErrRootRefused, got %v", err)
		}
		if _, err := Uninstall(UninstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Uninstall through non-root ancestor + symlink to root target: want ErrRootRefused, got %v", err)
		}
		if _, err := Restore(RestoreOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Restore through non-root ancestor + symlink to root target: want ErrRootRefused, got %v", err)
		}
		if err := writeConfigAtomicChecked(filepath.Dir(cfgPath), cfgPath, []byte(`{"changed":true}`), true, []byte(orig)); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("writeConfigAtomicChecked through non-root ancestor + symlink: want ErrRootRefused, got %v", err)
		}
		if got, _ := os.ReadFile(rootCfg); string(got) != orig {
			t.Fatalf("root target config mutated: %q", string(got))
		}
		if extra := listDirNamesExcept(t, rootClaude, ConfigFileName); len(extra) != 0 {
			t.Fatalf("root target dir received backup/temp files: %v", extra)
		}
		if _, statErr := os.Lstat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("root refusal must not create stateDir: statErr=%v", statErr)
		}
	})

	t.Run("mid_write_ancestor_owner_flip_before_rename_refused_and_temp_cleaned", func(t *testing.T) {
		tmp := t.TempDir()
		dirA := filepath.Join(tmp, "a")
		claudeDir := filepath.Join(dirA, "b", "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		orig := []byte(`{"mcpServers":{}}`)
		if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		aInfo, err := os.Lstat(dirA)
		if err != nil {
			t.Fatal(err)
		}

		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 0, true }
		onceBeforeReplace(t, func() {
			fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
				if os.SameFile(fi, aInfo) {
					return 1000, true
				}
				return 0, true
			}
		})
		if err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"changed":true}`), true, orig); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("writeConfigAtomicChecked mid-write ancestor owner flip: want ErrRootRefused, got %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != string(orig) {
			t.Fatalf("config mutated on mid-write ancestor owner flip")
		}
		if extra := listDirNamesExcept(t, claudeDir, ConfigFileName); len(extra) != 0 {
			t.Fatalf("temp file left after mid-write ancestor owner flip: %v", extra)
		}
	})

	t.Run("root_refuses_non_root_users_ancestor_symlink", func(t *testing.T) {
		tmp := t.TempDir()
		realHome := filepath.Join(tmp, "real-home")
		if err := os.MkdirAll(filepath.Join(realHome, "Library", "Application Support", "Claude"), 0o700); err != nil {
			t.Fatal(err)
		}
		homeLink := filepath.Join(tmp, "home-link")
		if err := os.Symlink(realHome, homeLink); err != nil {
			t.Fatal(err)
		}
		linkInfo, err := os.Lstat(homeLink)
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(homeLink, "Library", "Application Support", "Claude", ConfigFileName)
		realCfg := filepath.Join(realHome, "Library", "Application Support", "Claude", ConfigFileName)
		orig := `{"mcpServers":{"other":{"command":"/bin/other"}}}`
		if err := os.WriteFile(realCfg, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(tmp, "state")
		exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

		// Even if every other path component is root-owned, a non-root user's ancestor symlink
		// MUST be refused with ErrRootRefused when running as root (euid == 0).
		geteuidFunc = func() int { return 0 }
		fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
			if os.SameFile(fi, linkInfo) {
				return 1000, true
			}
			return 0, true
		}

		if _, err := Install(InstallOpts{
			ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
		}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("Install as root through non-root user's ancestor symlink: want ErrRootRefused, got %v", err)
		}
		if got, _ := os.ReadFile(realCfg); string(got) != orig {
			t.Fatalf("root refusal through user ancestor symlink mutated config")
		}
		if _, statErr := os.Lstat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("root refusal through user ancestor symlink must not create stateDir: %v", statErr)
		}
	})
}

func TestCDUnixOrdinaryUserAncestorSymlinkOwnershipPolicy(t *testing.T) {
	origEuid := geteuidFunc
	origUID := fileUIDFunc
	t.Cleanup(func() {
		geteuidFunc = origEuid
		fileUIDFunc = origUID
	})

	t.Run("ordinary_user_own_owned_and_root_owned_ancestor_symlinks_succeed_for_install_uninstall_restore", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			linkUID uint32
		}{
			{name: "own_owned_home_symlink", linkUID: 1000},
			{name: "root_owned_home_symlink", linkUID: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				realHome := filepath.Join(tmp, "real-home")
				realClaude := filepath.Join(realHome, "Library", "Application Support", "Claude")
				if err := os.MkdirAll(realClaude, 0o700); err != nil {
					t.Fatal(err)
				}
				homeLink := filepath.Join(tmp, "home-link")
				if err := os.Symlink(realHome, homeLink); err != nil {
					t.Fatal(err)
				}
				linkInfo, err := os.Lstat(homeLink)
				if err != nil {
					t.Fatal(err)
				}
				cfgPath := filepath.Join(homeLink, "Library", "Application Support", "Claude", ConfigFileName)
				realCfg := filepath.Join(realClaude, ConfigFileName)
				stateDir := filepath.Join(homeLink, "state")
				exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

				orig := `{"mcpServers":{"other":{"command":"/bin/other"}}}`
				if err := os.WriteFile(realCfg, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}

				geteuidFunc = func() int { return 1000 }
				fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
					if os.SameFile(fi, linkInfo) {
						return tc.linkUID, true
					}
					return 1000, true
				}

				// 1. Install succeeds through own/root-owned ancestor symlink.
				inst, err := Install(InstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				})
				if err != nil {
					t.Fatalf("Install through %s failed: %v", tc.name, err)
				}
				if inst.BackupPath == "" {
					t.Fatalf("expected backup path from Install")
				}

				// 2. Restore succeeds through own/root-owned ancestor symlink.
				if _, err := Restore(RestoreOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				}); err != nil {
					t.Fatalf("Restore through %s failed: %v", tc.name, err)
				}
				if got, _ := os.ReadFile(realCfg); string(got) != orig {
					t.Fatalf("config mismatch after Restore: got %q want %q", string(got), orig)
				}

				// 3. Re-install and Uninstall succeeds through own/root-owned ancestor symlink.
				if _, err := Install(InstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				}); err != nil {
					t.Fatalf("re-Install through %s failed: %v", tc.name, err)
				}
				unres, err := Uninstall(UninstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Consent: ConsentOpts{Yes: true},
				})
				if err != nil {
					t.Fatalf("Uninstall through %s failed: %v", tc.name, err)
				}
				if !unres.Removed {
					t.Fatalf("expected Uninstall Removed=true, got %+v", unres)
				}
			})
		}
	})

	t.Run("foreign_owned_or_unreadable_ancestor_symlink_refused_without_writes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			uid  uint32
			ok   bool
		}{
			{name: "other_account_uid_2000", uid: 2000, ok: true},
			{name: "unreadable_owner", uid: 0, ok: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				victim := filepath.Join(tmp, "victim")
				victimClaude := filepath.Join(victim, "b", "Claude")
				if err := os.MkdirAll(victimClaude, 0o700); err != nil {
					t.Fatal(err)
				}
				victimCfg := filepath.Join(victimClaude, ConfigFileName)
				orig := `{"mcpServers":{"other":{"command":"/bin/other"}}}`
				if err := os.WriteFile(victimCfg, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}

				linkA := filepath.Join(tmp, "a")
				if err := os.Symlink(victim, linkA); err != nil {
					t.Fatal(err)
				}
				linkInfo, err := os.Lstat(linkA)
				if err != nil {
					t.Fatal(err)
				}
				cfgPath := filepath.Join(linkA, "b", "Claude", ConfigFileName)
				stateDir := filepath.Join(tmp, "state")
				exe := writeFakeExeFile(t, tmp, "a4sx-v1", "bin-v1")

				geteuidFunc = func() int { return 1000 }
				fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
					if os.SameFile(fi, linkInfo) {
						return tc.uid, tc.ok
					}
					return 1000, true
				}

				if _, err := Install(InstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrSymlinkRefused) {
					t.Fatalf("Install through foreign ancestor symlink (%s): want ErrSymlinkRefused, got %v", tc.name, err)
				}
				if _, err := Uninstall(UninstallOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrSymlinkRefused) {
					t.Fatalf("Uninstall through foreign ancestor symlink (%s): want ErrSymlinkRefused, got %v", tc.name, err)
				}
				if _, err := Restore(RestoreOpts{
					ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe, Force: true, Consent: ConsentOpts{Yes: true},
				}); !errors.Is(err, ErrSymlinkRefused) {
					t.Fatalf("Restore through foreign ancestor symlink (%s): want ErrSymlinkRefused, got %v", tc.name, err)
				}
				if err := writeConfigAtomicChecked(filepath.Dir(cfgPath), cfgPath, []byte(`{"replaced":true}`), true, []byte(orig)); !errors.Is(err, ErrSymlinkRefused) {
					t.Fatalf("writeConfigAtomicChecked through foreign ancestor symlink (%s): want ErrSymlinkRefused, got %v", tc.name, err)
				}
				st, err := CheckStatus(StatusOpts{ConfigPath: cfgPath, StateDir: stateDir, ExePath: exe})
				if err != nil {
					t.Fatalf("CheckStatus: %v", err)
				}
				if !st.SymlinkDetected || !slices.Contains(st.Issues, "symlink_refused") {
					t.Fatalf("expected symlink_refused in CheckStatus, got %+v", st)
				}
				if got, _ := os.ReadFile(victimCfg); string(got) != orig {
					t.Fatalf("victim config mutated through foreign ancestor symlink: %q", string(got))
				}
				if extra := listDirNamesExcept(t, victimClaude, ConfigFileName); len(extra) != 0 {
					t.Fatalf("unexpected files created in victimClaude: %v", extra)
				}
				if _, statErr := os.Lstat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("foreign ancestor symlink refusal must not create stateDir: %v", statErr)
				}
			})
		}
	})

	t.Run("pre_rename_swap_to_foreign_owned_ancestor_symlink_refused", func(t *testing.T) {
		tmp := t.TempDir()
		dirA := filepath.Join(tmp, "a")
		claudeDir := filepath.Join(dirA, "b", "Claude")
		if err := os.MkdirAll(claudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(claudeDir, ConfigFileName)
		orig := []byte(`{"mcpServers":{"other":{"command":"/bin/other"}}}`)
		if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}

		victimA := filepath.Join(tmp, "victim-a")
		victimClaude := filepath.Join(victimA, "b", "Claude")
		if err := os.MkdirAll(victimClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		victimCfg := filepath.Join(victimClaude, ConfigFileName)
		if err := os.WriteFile(victimCfg, orig, 0o600); err != nil {
			t.Fatal(err)
		}

		geteuidFunc = func() int { return 1000 }
		fileUIDFunc = func(os.FileInfo) (uint32, bool) { return 1000, true }

		movedA := filepath.Join(tmp, "a-moved")
		onceBeforeReplace(t, func() {
			if err := os.Rename(dirA, movedA); err != nil {
				t.Errorf("rename dirA -> movedA: %v", err)
				return
			}
			if err := os.Symlink(victimA, dirA); err != nil {
				t.Errorf("symlink dirA -> victimA: %v", err)
				return
			}
			linkInfo, err := os.Lstat(dirA)
			if err != nil {
				t.Errorf("lstat dirA: %v", err)
				return
			}
			fileUIDFunc = func(fi os.FileInfo) (uint32, bool) {
				if os.SameFile(fi, linkInfo) {
					return 2000, true
				}
				return 1000, true
			}
		})

		if err := writeConfigAtomicChecked(claudeDir, cfgPath, []byte(`{"replaced":true}`), true, orig); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("writeConfigAtomicChecked pre-rename foreign ancestor swap: want ErrSymlinkRefused, got %v", err)
		}
		if got, _ := os.ReadFile(victimCfg); string(got) != string(orig) {
			t.Fatalf("victim config modified via pre-rename foreign ancestor swap")
		}
		if extra := listDirNamesExcept(t, victimClaude, ConfigFileName); len(extra) != 0 {
			t.Fatalf("unexpected files created in victimClaude: %v", extra)
		}
	})
}
