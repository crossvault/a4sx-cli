package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
)

func makeAgyTestSourceExe(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, ExeName())
	if err := os.WriteFile(p, []byte("fake-a4sx-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInstallRefreshesAgyGuardHookAndMCPFromDownloadFolder(t *testing.T) {
	tmp := t.TempDir()
	downloads := filepath.Join(tmp, "downloads")
	dlExe := makeAgyTestSourceExe(t, downloads)
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. User runs `plugin install antigravity` from download folder.
	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: dlExe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
	mcpPath := filepath.Join(plugRes.PluginDir, "mcp_config.json")

	// Add unrelated hooks that must be preserved byte-for-byte.
	origRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	foreignSnippet := `{  "PreToolUse": [ {"matcher":"*","hooks":[{"type":"command","command":"echo foreign"}]} ] }`
	trimmed := strings.TrimSpace(string(origRaw))
	withForeign := trimmed[:len(trimmed)-1] + ",\n  \"a4sx-mesh-guard-2\": " + foreignSnippet + ",\n  \"other-guard\": " + foreignSnippet + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(withForeign), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. User runs `a4sx install` from dlExe.
	instDir := filepath.Join(tmp, "native-install")
	instRes, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     dlExe,
		SkipStartMenu: true,
		AgyHomeDir:    home,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}

	gotRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotRaw)
	wantExe := instRes.ExePath
	if runtime.GOOS == "windows" {
		wantExe = strings.ReplaceAll(wantExe, "\\", "/")
	}
	var doc map[string]any
	if err := json.Unmarshal(gotRaw, &doc); err != nil {
		t.Fatalf("invalid hooks.json: %v", err)
	}
	group, _ := doc["a4sx-mesh-guard"].(map[string]any)
	if _, hasPre := group["PreToolUse"]; hasPre {
		t.Fatalf("hooks.json must not retain PreToolUse after install:\n%s", got)
	}
	ss, _ := group["SessionStart"].([]any)
	h, _ := ss[0].(map[string]any)
	if _, hasWrapper := h["hooks"]; hasWrapper {
		t.Fatalf("hooks.json SessionStart must be flat:\n%s", got)
	}
	cmdStr, _ := h["command"].(string)
	wantCmd := `"` + wantExe + `" agy-plugin hook session-start`
	if cmdStr != wantCmd {
		t.Fatalf("hooks.json SessionStart command = %q, want %q", cmdStr, wantCmd)
	}
	if strings.Contains(got, "downloads") {
		t.Fatalf("hooks.json still references old download folder:\n%s", got)
	}
	if !strings.Contains(got, `"a4sx-mesh-guard-2": `+foreignSnippet) {
		t.Fatalf("a4sx-mesh-guard-2 not preserved byte-for-byte:\n%s", got)
	}
	if !strings.Contains(got, `"other-guard": `+foreignSnippet) {
		t.Fatalf("other-guard not preserved byte-for-byte:\n%s", got)
	}

	// Also verify mcp_config.json was refreshed to wantExe!
	mcpRaw, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	var mcpDoc map[string]any
	if err := json.Unmarshal(mcpRaw, &mcpDoc); err != nil {
		t.Fatal(err)
	}
	srvs, _ := mcpDoc["mcpServers"].(map[string]any)
	ours, _ := srvs["a4sx-mesh"].(map[string]any)
	if ours["command"] != wantExe {
		t.Fatalf("mcp_config.json command = %v, want %q", ours["command"], wantExe)
	}
}

func TestInstallIgnoresUnreadableOrOversizedAgyHooks(t *testing.T) {
	tmp := t.TempDir()
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
	home := filepath.Join(tmp, "home")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	broken := []byte("{broken json")
	if err := os.WriteFile(hooksPath, broken, 0o600); err != nil {
		t.Fatal(err)
	}

	instDir := filepath.Join(tmp, "native-install")
	if _, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     dlExe,
		SkipStartMenu: true,
		AgyHomeDir:    home,
	}); err != nil {
		t.Fatalf("Install should not fail on invalid hooks.json: %v", err)
	}
	got, err := os.ReadFile(hooksPath)
	if err != nil || !bytes.Equal(got, broken) {
		t.Fatalf("invalid hooks.json was altered: err=%v got=%q", err, string(got))
	}
}

func TestUninstallRefusedPreconditionLeavesGuardHookIntact(t *testing.T) {
	tmp := t.TempDir()
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	instDir := filepath.Join(tmp, "native-install")
	instRes, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     dlExe,
		SkipStartMenu: true,
		AgyHomeDir:    home,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
	origHooks, _ := os.ReadFile(hooksPath)

	// Refusal during StopProxies (e.g. launched cell running -> "Nothing was removed") MUST leave hooks.json completely untouched!
	sentinelErr := errors.New("launched_proxy_running")
	_, err = Uninstall(UninstallOptions{
		Reg:         newMemReg(),
		InstallDir:  instDir,
		StopProxies: func() error { return sentinelErr },
		AgyHomeDir:  home,
	})
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	gotHooks, _ := os.ReadFile(hooksPath)
	if !bytes.Equal(gotHooks, origHooks) {
		t.Fatalf("hooks.json was mutated despite StopProxies refusal!")
	}
	if _, err := os.Stat(instRes.ExePath); err != nil {
		t.Fatalf("a4sx binary should still exist: %v", err)
	}
}

func TestUninstallPostHookFailureRollbackAllThreeCases(t *testing.T) {
	// Case (a): fails while a4sx binary is STILL on disk -> guard restored cleanly!
	t.Run("a_exe_still_on_disk_guard_restored", func(t *testing.T) {
		tmp := t.TempDir()
		dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
		home := filepath.Join(tmp, "home")
		instDir := filepath.Join(tmp, "native-install")
		instRes, err := Install(InstallOptions{InstallDir: instDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
		if err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
		origHooks, _ := os.ReadFile(hooksPath)

		wdErr := errors.New("watchdog_stop_failed")
		_, err = Uninstall(UninstallOptions{
			Reg:             newMemReg(),
			InstallDir:      instDir,
			SkipStopProxies: true,
			StopWatchdog: func() error {
				// Confirm hook WAS removed before StopWatchdog ran!
				mid, _ := os.ReadFile(hooksPath)
				if strings.Contains(string(mid), `"a4sx-mesh-guard"`) {
					t.Errorf("expected guard hook already removed before StopWatchdog")
				}
				return wdErr
			},
			AgyHomeDir: home,
		})
		if !errors.Is(err, wdErr) {
			t.Fatalf("expected wdErr, got %v", err)
		}
		var rf *AgyHookRestoreFailedError
		if errors.As(err, &rf) {
			t.Fatalf("expected clean restore without AgyHookRestoreFailedError, got %v", err)
		}
		gotAfter, _ := os.ReadFile(hooksPath)
		if !bytes.Equal(gotAfter, origHooks) {
			t.Fatalf("guard hook was NOT restored cleanly after failure while exe still on disk!")
		}
	})

	// Case (b): fails while a4sx binary is STILL on disk AND hooks.json changed concurrently -> AgyHookRestoreFailedError!
	t.Run("b_exe_still_on_disk_restore_fails_emits_notice", func(t *testing.T) {
		tmp := t.TempDir()
		dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
		home := filepath.Join(tmp, "home")
		instDir := filepath.Join(tmp, "native-install")
		instRes, err := Install(InstallOptions{InstallDir: instDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
		if err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
		concurrentEdit := `{"edited-concurrently": true}` + "\n"

		wdErr := errors.New("watchdog_stop_failed")
		_, err = Uninstall(UninstallOptions{
			Reg:             newMemReg(),
			InstallDir:      instDir,
			SkipStopProxies: true,
			StopWatchdog: func() error {
				// Simulate concurrent edit to hooks.json before rollback runs!
				_ = os.WriteFile(hooksPath, []byte(concurrentEdit), 0o600)
				return wdErr
			},
			AgyHomeDir: home,
		})
		var rf *AgyHookRestoreFailedError
		if !errors.As(err, &rf) || !errors.Is(err, wdErr) {
			t.Fatalf("expected AgyHookRestoreFailedError wrapping wdErr, got %v", err)
		}
		// Concurrent edit must NOT be clobbered!
		got, _ := os.ReadFile(hooksPath)
		if string(got) != concurrentEdit {
			t.Fatalf("concurrent edit clobbered: got=%q want=%q", string(got), concurrentEdit)
		}
	})

	// Case (c): fails AFTER a4sx binary was ALREADY deleted -> guard NOT restored AND AgyHookRestoreFailedError NOT returned!
	t.Run("c_after_exe_deleted_no_restore_no_notice", func(t *testing.T) {
		tmp := t.TempDir()
		dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
		home := filepath.Join(tmp, "home")
		instDir := filepath.Join(tmp, "native-install")
		instRes, err := Install(InstallOptions{InstallDir: instDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
		if err != nil {
			t.Fatal(err)
		}
		hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")

		// Make Step 6 (DeleteKeys) fail AFTER Step 5 already deleted instRes.ExePath by pointing CellsFile at a directory!
		badCellsDir := filepath.Join(tmp, "not-a-file")
		if err := os.MkdirAll(badCellsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(badCellsDir, "child"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err = Uninstall(UninstallOptions{
			Reg:               newMemReg(),
			InstallDir:        instDir,
			SkipStopProxies:   true,
			KeepPlugin:        true,
			DeleteKeys:        true,
			ConfirmDeleteKeys: func() (bool, error) { return true, nil },
			CellsFile:         badCellsDir, // os.Remove fails on non-empty dir AFTER m.ExePath is deleted!
			AgyHomeDir:        home,
		})
		if err == nil {
			t.Fatalf("expected error removing non-empty dir as CellsFile")
		}
		var rf *AgyHookRestoreFailedError
		if errors.As(err, &rf) {
			t.Fatalf("must NOT return AgyHookRestoreFailedError after a4sx binary was already deleted: %v", err)
		}
		// Binary is gone AND guard MUST NOT be put back!
		if _, statErr := os.Stat(instRes.ExePath); !os.IsNotExist(statErr) {
			t.Fatalf("expected a4sx binary already deleted, statErr=%v", statErr)
		}
		gotHooks, _ := os.ReadFile(hooksPath)
		if strings.Contains(string(gotHooks), `"a4sx-mesh-guard"`) {
			t.Fatalf("guard hook was wrongly restored after a4sx binary was already deleted:\n%s", gotHooks)
		}
	})
}

func TestUninstallBlockedByBadAgyHooksRemovesZeroBinariesAndSucceedsAfterManualFix(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, hooksPath string)
		fix   func(t *testing.T, hooksPath string)
	}{
		{
			name: "oversized_over_32mib",
			setup: func(t *testing.T, hooksPath string) {
				big := append([]byte(`{"a4sx-mesh-guard":{},"pad":"`), bytes.Repeat([]byte("x"), agyplugin.MaxHooksLifecycleFileSize+128)...)
				big = append(big, []byte(`"}`)...)
				if err := os.WriteFile(hooksPath, big, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "read_only",
			setup: func(t *testing.T, hooksPath string) {
				if err := os.Chmod(hooksPath, 0o400); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.Chmod(hooksPath, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(hooksPath, []byte(`{"other-guard":{}}`+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "invalid_json",
			setup: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte(`{"a4sx-mesh-guard": bad`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			fix: func(t *testing.T, hooksPath string) {
				if err := os.WriteFile(hooksPath, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
			home := filepath.Join(tmp, "home")
			instDir := filepath.Join(tmp, "native-install")
			instRes, err := Install(InstallOptions{
				InstallDir:    instDir,
				SourceExe:     dlExe,
				SkipStartMenu: true,
				AgyHomeDir:    home,
			})
			if err != nil {
				t.Fatalf("Install: %v", err)
			}
			plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
			if err != nil {
				t.Fatalf("InstallAntigravity: %v", err)
			}
			hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
			tc.setup(t, hooksPath)
			defer func() { _ = os.Chmod(hooksPath, 0o600) }()

			wdStopped := false
			_, err = Uninstall(UninstallOptions{
				Reg:             newMemReg(),
				InstallDir:      instDir,
				SkipStopProxies: true,
				StopWatchdog: func() error {
					wdStopped = true
					return nil
				},
				AgyHomeDir: home,
			})
			var blocked *agyplugin.HookUpdateBlockedError
			if !errors.As(err, &blocked) || blocked.File != hooksPath {
				t.Fatalf("expected HookUpdateBlockedError(%s), got %v", hooksPath, err)
			}
			if wdStopped {
				t.Fatalf("StopWatchdog should NOT run when hooks.json update is blocked")
			}
			if _, err := os.Stat(instRes.ExePath); err != nil {
				t.Fatalf("a4sx binary was removed despite blocked hooks.json: %v", err)
			}
			if _, err := os.Stat(instRes.ManifestPath); err != nil {
				t.Fatalf("manifest was removed despite blocked hooks.json: %v", err)
			}

			tc.fix(t, hooksPath)
			if _, err := Uninstall(UninstallOptions{
				Reg:             newMemReg(),
				InstallDir:      instDir,
				SkipStopProxies: true,
				AgyHomeDir:      home,
			}); err != nil {
				t.Fatalf("second Uninstall after manual fix failed: %v", err)
			}
			if _, err := os.Stat(instRes.ExePath); !os.IsNotExist(err) {
				t.Fatalf("expected a4sx binary removed after manual fix, err=%v", err)
			}
		})
	}
}

func TestUninstallTwoCopiesIsolation(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))

	oldDir := filepath.Join(tmp, "copy-old")
	newDir := filepath.Join(tmp, "copy-new")
	oldRes, err := Install(InstallOptions{InstallDir: oldDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	newRes, err := Install(InstallOptions{InstallDir: newDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	// Antigravity plugin belongs to the NEWER copy!
	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: newRes.ExePath})
	if err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
	origHooks, _ := os.ReadFile(hooksPath)

	// 1. Uninstall OLDER copy -> newer copy's hook AND plugin MUST stay completely untouched!
	uOld, err := Uninstall(UninstallOptions{Reg: newMemReg(), InstallDir: oldDir, SkipStopProxies: true, AgyHomeDir: home})
	if err != nil {
		t.Fatalf("Uninstall(old): %v", err)
	}
	if uOld.AgyHookRemoved || uOld.AgyPluginRemoved {
		t.Fatalf("uninstalling old copy must NOT remove new copy's hook or plugin: %+v", uOld)
	}
	if _, err := os.Stat(oldRes.ExePath); !os.IsNotExist(err) {
		t.Fatalf("old copy exe should be removed")
	}
	gotHooks, _ := os.ReadFile(hooksPath)
	if !bytes.Equal(gotHooks, origHooks) {
		t.Fatalf("uninstalling old copy altered new copy's hooks.json!")
	}
	if _, err := os.Stat(filepath.Join(plugRes.PluginDir, "plugin.json")); err != nil {
		t.Fatalf("uninstalling old copy deleted new copy's plugin.json: %v", err)
	}

	// 2. Uninstall NEWER copy -> removes newer copy's hook AND plugin cleanly!
	uNew, err := Uninstall(UninstallOptions{Reg: newMemReg(), InstallDir: newDir, SkipStopProxies: true, AgyHomeDir: home})
	if err != nil {
		t.Fatalf("Uninstall(new): %v", err)
	}
	if !uNew.AgyHookRemoved || !uNew.AgyPluginRemoved {
		t.Fatalf("expected both AgyHookRemoved and AgyPluginRemoved on new copy uninstall; got %+v", uNew)
	}
	if _, err := os.Stat(plugRes.PluginDir); !os.IsNotExist(err) {
		t.Fatalf("expected plugin dir removed after uninstalling new copy, err=%v", err)
	}
}

func TestUninstallBrokenMCPConfigContinuesWithKept(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
	instDir := filepath.Join(tmp, "native-install")
	instRes, err := Install(InstallOptions{InstallDir: instDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
	if err != nil {
		t.Fatal(err)
	}
	mcpPath := filepath.Join(plugRes.PluginDir, "mcp_config.json")
	broken := []byte("{broken mcp json")
	if err := os.WriteFile(mcpPath, broken, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Uninstall(UninstallOptions{Reg: newMemReg(), InstallDir: instDir, SkipStopProxies: true, AgyHomeDir: home})
	if err != nil {
		t.Fatalf("uninstall should continue when mcp_config.json is broken: %v", err)
	}
	if !res.AgyHookRemoved || res.AgyPluginRemoved {
		t.Fatalf("expected AgyHookRemoved=true AgyPluginRemoved=false when mcp_config.json kept; got %+v", res)
	}
	gotMCP, _ := os.ReadFile(mcpPath)
	if !bytes.Equal(gotMCP, broken) {
		t.Fatalf("broken mcp_config.json should be preserved")
	}
}

func TestUninstallKeepPluginRemovesOnlyGuardHookAndPreservesOtherFilesAndHooks(t *testing.T) {
	tmp := t.TempDir()
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
	home := filepath.Join(tmp, "home")
	instDir := filepath.Join(tmp, "native-install")
	instRes, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     dlExe,
		SkipStartMenu: true,
		AgyHomeDir:    home,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: instRes.ExePath})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
	origRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	foreignSnippet := `{   "PreToolUse": [ {"matcher":"*","hooks":[{"type":"command","command":"echo keep"}]} ] }`
	trimmed := strings.TrimSpace(string(origRaw))
	withForeign := trimmed[:len(trimmed)-1] + ",\n  \"a4sx-mesh-guard-2\": " + foreignSnippet + ",\n  \"other-guard\": " + foreignSnippet + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(withForeign), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Uninstall(UninstallOptions{
		Reg:             newMemReg(),
		InstallDir:      instDir,
		SkipStopProxies: true,
		KeepPlugin:      true,
		AgyHomeDir:      home,
	})
	if err != nil {
		t.Fatalf("Uninstall(--keep-plugin): %v", err)
	}
	if !res.AgyHookRemoved || res.AgyHooksFile != hooksPath || res.AgyPluginRemoved {
		t.Fatalf("unexpected uninstall result: %+v", res)
	}

	gotHooks, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotHooks), `"a4sx-mesh-guard":`) {
		t.Fatalf("a4sx-mesh-guard still present:\n%s", gotHooks)
	}
	if !strings.Contains(string(gotHooks), `"a4sx-mesh-guard-2": `+foreignSnippet) {
		t.Fatalf("a4sx-mesh-guard-2 not preserved byte-for-byte:\n%s", gotHooks)
	}
	if !strings.Contains(string(gotHooks), `"other-guard": `+foreignSnippet) {
		t.Fatalf("other-guard not preserved byte-for-byte:\n%s", gotHooks)
	}

	for _, rel := range []string{"plugin.json", "mcp_config.json", "rules/AGENTS.md", "skills/a4sx-mesh/SKILL.md", "a4sx-install.json"} {
		if _, err := os.Stat(filepath.Join(plugRes.PluginDir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected kept plugin file %s to remain untouched: %v", rel, err)
		}
	}
}

func TestDownloadPluginInstallThenInstallKeepDownloadThenUninstallRemovesPluginCleanly(t *testing.T) {
	// Reproduces the review BLOCK #3:
	// 1. plugin install antigravity from download folder
	// 2. a4sx install from the same download folder (KEEPING the download binary on disk!)
	// 3. a4sx uninstall -> MUST remove BOTH guard hook AND plugin directory cleanly!
	tmp := t.TempDir()
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "downloads"))
	home := filepath.Join(tmp, "home")

	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: dlExe})
	if err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}

	instDir := filepath.Join(tmp, "native-install")
	instRes, err := Install(InstallOptions{
		InstallDir:    instDir,
		SourceExe:     dlExe,
		SkipStartMenu: true,
		AgyHomeDir:    home,
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	// Download exe intentionally remains alive on disk!
	if _, err := os.Stat(dlExe); err != nil {
		t.Fatalf("expected dlExe still on disk: %v", err)
	}

	uRes, err := Uninstall(UninstallOptions{
		Reg:             newMemReg(),
		InstallDir:      instDir,
		SkipStopProxies: true,
		AgyHomeDir:      home,
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if !uRes.AgyHookRemoved || !uRes.AgyPluginRemoved {
		t.Fatalf("expected BOTH AgyHookRemoved and AgyPluginRemoved true, got %+v", uRes)
	}
	if _, err := os.Stat(instRes.ExePath); !os.IsNotExist(err) {
		t.Fatalf("expected installed exe removed, err=%v", err)
	}
	if _, err := os.Stat(plugRes.PluginDir); !os.IsNotExist(err) {
		t.Fatalf("expected Antigravity plugin folder completely removed, err=%v", err)
	}
	// Download exe stays untouched!
	if _, err := os.Stat(dlExe); err != nil {
		t.Fatalf("download exe should remain untouched: %v", err)
	}
}

type failingMemReg struct {
	failDelete error
	vals       map[string]string
}

func (r *failingMemReg) SetString(k, n, v string) error {
	if r.vals == nil {
		r.vals = map[string]string{}
	}
	r.vals[k+"\\"+n] = v
	return nil
}

func (r *failingMemReg) GetString(k, n string) (string, bool, error) {
	v, ok := r.vals[k+"\\"+n]
	return v, ok, nil
}

func (r *failingMemReg) DeleteValue(_, _ string) error { return r.failDelete }

type failingTaskRunner struct {
	created    map[string][]byte
	failDelete error
}

func (r *failingTaskRunner) CreateFromXML(taskName string, xmlUTF16LE []byte) error {
	if r.created == nil {
		r.created = map[string][]byte{}
	}
	r.created[taskName] = append([]byte(nil), xmlUTF16LE...)
	return nil
}
func (r *failingTaskRunner) QueryXML(taskName string) ([]byte, bool, error) {
	x, ok := r.created[taskName]
	return x, ok, nil
}
func (r *failingTaskRunner) Delete(_ string) error { return r.failDelete }

func TestUninstallStepByStepFailureRollbackEachStep(t *testing.T) {
	// Verify clean rollback / intact hooks.json and binary state
	// when uninstall fails after EACH individual step.
	setup := func(t *testing.T, withAutostart, withShortcut bool) (instDir, home, hooksPath string, origHooks []byte, res *InstallResult, reg *failingMemReg, tr *failingTaskRunner) {
		t.Helper()
		tmp := t.TempDir()
		dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
		home = filepath.Join(tmp, "home")
		instDir = filepath.Join(tmp, "R&D Max", "native-install")
		reg = &failingMemReg{}
		tr = &failingTaskRunner{}
		opts := InstallOptions{
			InstallDir:         instDir,
			SourceExe:          dlExe,
			SkipStartMenu:      !withShortcut,
			EnableAutostart:    withAutostart,
			EnableWatchdogTask: withAutostart,
			TaskUserID:         "test-user",
			Reg:                reg,
			TaskRunner:         tr,
			AgyHomeDir:         home,
		}
		if withShortcut {
			opts.StartMenuDir = filepath.Join(tmp, "startmenu")
			opts.CreateShortcut = func(lnk, target string) error {
				if err := os.MkdirAll(filepath.Dir(lnk), 0o700); err != nil {
					return err
				}
				return os.WriteFile(lnk, []byte(target), 0o600)
			}
		}
		var err error
		res, err = Install(opts)
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: res.ExePath})
		if err != nil {
			t.Fatalf("InstallAntigravity: %v", err)
		}
		hooksPath = filepath.Join(plugRes.PluginDir, "hooks.json")
		origHooks, err = os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		return instDir, home, hooksPath, origHooks, res, reg, tr
	}

	// Step 1 failure: StopProxies fails -> hook NEVER removed, binary intact.
	t.Run("step1_stop_proxies_fails", func(t *testing.T) {
		instDir, home, hooksPath, origHooks, instRes, _, _ := setup(t, false, false)
		boom := errors.New("stop_proxies_boom")
		_, err := Uninstall(UninstallOptions{
			Reg:         newMemReg(),
			InstallDir:  instDir,
			StopProxies: func() error { return boom },
			AgyHomeDir:  home,
		})
		if !errors.Is(err, boom) {
			t.Fatalf("expected boom, got %v", err)
		}
		if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, origHooks) {
			t.Fatalf("hooks.json changed despite Step 1 refusal")
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("exe removed: %v", err)
		}
	})

	// Step 2 failure: Reg.DeleteValue fails -> guard restored, binary intact.
	t.Run("step2_registry_delete_fails", func(t *testing.T) {
		instDir, home, hooksPath, origHooks, instRes, reg, tr := setup(t, true, false)
		boom := errors.New("reg_delete_boom")
		reg.failDelete = boom
		_, err := Uninstall(UninstallOptions{
			InstallDir:      instDir,
			SkipStopProxies: true,
			Reg:             reg,
			TaskRunner:      tr,
			AgyHomeDir:      home,
		})
		if !errors.Is(err, boom) {
			t.Fatalf("expected boom, got %v", err)
		}
		if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, origHooks) {
			t.Fatalf("guard hook not restored after Step 2 failure")
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("exe removed: %v", err)
		}
	})

	// Step 2b failure (1): TaskRunner.Delete fails -> guard restored, binary intact.
	t.Run("step2b_task_delete_fails", func(t *testing.T) {
		instDir, home, hooksPath, origHooks, instRes, reg, tr := setup(t, true, false)
		boom := errors.New("task_delete_boom")
		tr.failDelete = boom
		_, err := Uninstall(UninstallOptions{
			InstallDir:      instDir,
			SkipStopProxies: true,
			Reg:             reg,
			TaskRunner:      tr,
			AgyHomeDir:      home,
		})
		if !errors.Is(err, boom) {
			t.Fatalf("expected boom, got %v", err)
		}
		if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, origHooks) {
			t.Fatalf("guard hook not restored after Step 2b task failure")
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("exe removed: %v", err)
		}
	})

	// Step 2b failure (2): StopWatchdog fails -> guard restored, binary intact.
	t.Run("step2b_stop_watchdog_fails", func(t *testing.T) {
		instDir, home, hooksPath, origHooks, instRes, _, _ := setup(t, false, false)
		boom := errors.New("stop_watchdog_boom")
		_, err := Uninstall(UninstallOptions{
			Reg:             newMemReg(),
			InstallDir:      instDir,
			SkipStopProxies: true,
			StopWatchdog:    func() error { return boom },
			AgyHomeDir:      home,
		})
		if !errors.Is(err, boom) {
			t.Fatalf("expected boom, got %v", err)
		}
		if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, origHooks) {
			t.Fatalf("guard hook not restored after Step 2b StopWatchdog failure")
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("exe removed: %v", err)
		}
	})

	// Step 3 failure: Shortcut removal fails (non-empty dir planted at shortcut path) -> guard restored, binary intact.
	t.Run("step3_shortcut_delete_fails", func(t *testing.T) {
		instDir, home, hooksPath, origHooks, instRes, _, _ := setup(t, false, true)
		smDir := filepath.Dir(instRes.Manifest.ShortcutPath)
		_ = os.Remove(instRes.Manifest.ShortcutPath)
		if err := os.MkdirAll(filepath.Join(instRes.Manifest.ShortcutPath, "child"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Uninstall(UninstallOptions{
			Reg:             newMemReg(),
			InstallDir:      instDir,
			StartMenuDir:    smDir,
			SkipStopProxies: true,
			AgyHomeDir:      home,
		})
		if err == nil {
			t.Fatalf("expected shortcut removal error")
		}
		if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, origHooks) {
			t.Fatalf("guard hook not restored after Step 3 shortcut failure")
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("exe removed: %v", err)
		}
	})

	// Step 6 failure AFTER Step 5 already deleted exe -> guard NOT restored, NO AgyHookRestoreFailedError!
	t.Run("step6_after_exe_deleted_no_restore", func(t *testing.T) {
		instDir, home, hooksPath, _, instRes, _, _ := setup(t, false, false)
		nonEmptyDir := filepath.Join(t.TempDir(), "nonempty")
		if err := os.MkdirAll(filepath.Join(nonEmptyDir, "child"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Uninstall(UninstallOptions{
			Reg:               newMemReg(),
			InstallDir:        instDir,
			SkipStopProxies:   true,
			KeepPlugin:        true,
			DeleteKeys:        true,
			ConfirmDeleteKeys: func() (bool, error) { return true, nil },
			CellsFile:         nonEmptyDir,
			AgyHomeDir:        home,
		})
		if err == nil {
			t.Fatalf("expected Step 6 error")
		}
		var rf *AgyHookRestoreFailedError
		if errors.As(err, &rf) {
			t.Fatalf("must not emit AgyHookRestoreFailedError after exe deleted")
		}
		if _, err := os.Stat(instRes.ExePath); !os.IsNotExist(err) {
			t.Fatalf("expected exe already deleted")
		}
		if got, _ := os.ReadFile(hooksPath); strings.Contains(string(got), `"a4sx-mesh-guard"`) {
			t.Fatalf("guard wrongly restored after exe deleted")
		}
	})
}

func TestInstallFromInstalledCopyLeavesOriginalHookUntouched(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))

	copy1Dir := filepath.Join(tmp, "copy1")
	copy2Dir := filepath.Join(tmp, "copy2")
	copy1Res, err := Install(InstallOptions{InstallDir: copy1Dir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
	if err != nil {
		t.Fatalf("Install copy1: %v", err)
	}
	plugRes, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{HomeDir: home, ExePath: copy1Res.ExePath})
	if err != nil {
		t.Fatalf("InstallAntigravity copy1: %v", err)
	}
	hooksPath := filepath.Join(plugRes.PluginDir, "hooks.json")
	mcpPath := filepath.Join(plugRes.PluginDir, "mcp_config.json")
	origHooks, _ := os.ReadFile(hooksPath)
	origMCP, _ := os.ReadFile(mcpPath)

	// Install copy 2 using copy 1's ALREADY-INSTALLED binary (with ManifestFileName beside it).
	if _, err := Install(InstallOptions{InstallDir: copy2Dir, SourceExe: copy1Res.ExePath, SkipStartMenu: true, AgyHomeDir: home}); err != nil {
		t.Fatalf("Install copy2 from copy1: %v", err)
	}
	if got, _ := os.ReadFile(hooksPath); !bytes.Equal(got, origHooks) {
		t.Fatalf("hooks.json was overwritten when installing copy 2 from already-installed copy 1!\ngot:\n%s\nwant:\n%s", got, origHooks)
	}
	if got, _ := os.ReadFile(mcpPath); !bytes.Equal(got, origMCP) {
		t.Fatalf("mcp_config.json was overwritten when installing copy 2 from already-installed copy 1!\ngot:\n%s\nwant:\n%s", got, origMCP)
	}

	// macOS .app bundle copy check: Contents/MacOS/a4sx with Contents/Info.plist is NOT treated as a replaced download.
	macMacOSDir := filepath.Join(tmp, "a4sx Mesh.app", "Contents", "MacOS")
	if err := os.MkdirAll(macMacOSDir, 0o700); err != nil {
		t.Fatal(err)
	}
	macExe := filepath.Join(macMacOSDir, "a4sx")
	if err := os.WriteFile(macExe, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(macMacOSDir), "Info.plist"), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := replacedExesForInstall(macExe); len(got) != 0 {
		t.Fatalf("expected nil replacedExes for macOS .app bundle source, got %v", got)
	}
}
