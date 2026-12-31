//go:build windows

package install

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func createTestWinJunction(t *testing.T, linkPath, targetPath string) {
	t.Helper()
	cmdExe := os.Getenv("ComSpec")
	if cmdExe == "" {
		cmdExe = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	}
	cmd := exec.Command(cmdExe, "/c", "mklink", "/J", linkPath, targetPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink /J %s -> %s failed: %v (%s)", linkPath, targetPath, err, string(out))
	}
}

func TestUninstallWindowsJunctionThreeStepAndTOCTOU(t *testing.T) {
	// Full install.Uninstall end-to-end tests on Windows with real `mklink /J`:
	// 1. 3-step uninstall circle broken for all 3 junction placements (plugin_dir, intermediate_dir, gemini_dir),
	//    leaving static plugin files behind junction completely untouched!
	for _, placement := range []string{"plugin_dir", "intermediate_dir", "gemini_dir"} {
		t.Run("3step_"+placement, func(t *testing.T) {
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

			outside := filepath.Join(tmp, "outside")
			var targetPluginDir, linkDir string
			switch placement {
			case "plugin_dir":
				targetPluginDir = outside
				pluginsParent := filepath.Join(home, ".gemini", "config", "plugins")
				if err := os.MkdirAll(pluginsParent, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := pf.MkdirAllPrivate(targetPluginDir); err != nil {
					t.Fatal(err)
				}
				linkDir = filepath.Join(pluginsParent, "a4sx-mesh")
				createTestWinJunction(t, linkDir, outside)
			case "intermediate_dir":
				targetPluginDir = filepath.Join(outside, "a4sx-mesh")
				cfgParent := filepath.Join(home, ".gemini", "config")
				if err := os.MkdirAll(cfgParent, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := pf.MkdirAllPrivate(targetPluginDir); err != nil {
					t.Fatal(err)
				}
				linkDir = filepath.Join(cfgParent, "plugins")
				createTestWinJunction(t, linkDir, outside)
			case "gemini_dir":
				targetPluginDir = filepath.Join(outside, "config", "plugins", "a4sx-mesh")
				if err := pf.MkdirAllPrivate(targetPluginDir); err != nil {
					t.Fatal(err)
				}
				linkDir = filepath.Join(home, ".gemini")
				createTestWinJunction(t, linkDir, outside)
			}

			// Install Antigravity plugin into targetPluginDir so static files + a4sx-install.json exist behind junction.
			if _, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{PluginRoot: targetPluginDir, ExePath: instRes.ExePath}); err != nil {
				t.Fatalf("InstallAntigravity: %v", err)
			}
			hooksTarget := filepath.Join(targetPluginDir, "hooks.json")
			origHooks, _ := os.ReadFile(hooksTarget)
			trimmed := strings.TrimSpace(string(origHooks))
			withForeign := trimmed[:len(trimmed)-1] + ",\n  \"other-guard\": {\"keep\": true}\n}\n"
			if err := os.WriteFile(hooksTarget, []byte(withForeign), 0o600); err != nil {
				t.Fatal(err)
			}
			pluginJSONPath := filepath.Join(targetPluginDir, "plugin.json")
			origPluginJSON, _ := os.ReadFile(pluginJSONPath)

			// Step 1: Uninstall blocked with HookJunctionBlockedError naming linkDir; zero binaries removed!
			_, err = Uninstall(UninstallOptions{
				Reg:             newMemReg(),
				InstallDir:      instDir,
				SkipStopProxies: true,
				AgyHomeDir:      home,
			})
			var jb *agyplugin.HookJunctionBlockedError
			if !errors.As(err, &jb) {
				t.Fatalf("step 1: expected *HookJunctionBlockedError, got %v", err)
			}
			if !strings.EqualFold(filepath.Clean(jb.Dir), filepath.Clean(linkDir)) {
				t.Fatalf("step 1: jb.Dir = %q, want %q", jb.Dir, linkDir)
			}
			if _, err := os.Stat(instRes.ExePath); err != nil {
				t.Fatalf("step 1: binary removed despite junction block: %v", err)
			}

			// Step 2: User deletes "a4sx-mesh-guard" by hand leaving foreign entry.
			afterManual := "{\n  \"other-guard\": {\"keep\": true}\n}\n"
			if err := os.WriteFile(hooksTarget, []byte(afterManual), 0o600); err != nil {
				t.Fatal(err)
			}

			// Step 3: Uninstall succeeds cleanly, deletes a4sx.exe, and NEVER touches static plugin files behind junction!
			if _, err := Uninstall(UninstallOptions{
				Reg:             newMemReg(),
				InstallDir:      instDir,
				SkipStopProxies: true,
				AgyHomeDir:      home,
			}); err != nil {
				t.Fatalf("step 3: expected uninstall success after manual guard removal, got %v", err)
			}
			if _, err := os.Stat(instRes.ExePath); !os.IsNotExist(err) {
				t.Fatalf("step 3: expected a4sx.exe removed, err=%v", err)
			}
			if got, _ := os.ReadFile(hooksTarget); string(got) != afterManual {
				t.Fatalf("step 3: hooks.json behind junction altered!")
			}
			if got, _ := os.ReadFile(pluginJSONPath); !bytes.Equal(got, origPluginJSON) {
				t.Fatalf("step 3: static plugin.json behind junction altered or deleted!")
			}
		})
	}

	// Test 4a (TOCTOU): junction target swapped between initial pre-check and first binary deletion -> STOPS!
	t.Run("toctou_junction_target_swapped", func(t *testing.T) {
		tmp := t.TempDir()
		dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
		home := filepath.Join(tmp, "home")
		instDir := filepath.Join(tmp, "native-install")
		instRes, err := Install(InstallOptions{InstallDir: instDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		outsideClean := filepath.Join(tmp, "outside-clean")
		outsideEvil := filepath.Join(tmp, "outside-evil")
		for _, d := range []string{outsideClean, outsideEvil} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(outsideClean, "hooks.json"), []byte(`{"other":{}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		normExe := strings.ReplaceAll(instRes.ExePath, "\\", "/")
		evilHooks := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n}\n"
		if err := os.WriteFile(filepath.Join(outsideEvil, "hooks.json"), []byte(evilHooks), 0o600); err != nil {
			t.Fatal(err)
		}

		pluginsParent := filepath.Join(home, ".gemini", "config", "plugins")
		if err := os.MkdirAll(pluginsParent, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(pluginsParent, "a4sx-mesh")
		createTestWinJunction(t, linkDir, outsideClean)

		_, err = Uninstall(UninstallOptions{
			Reg:             newMemReg(),
			InstallDir:      instDir,
			SkipStopProxies: true,
			StopWatchdog: func() error {
				// Swap junction target right between initial pre-check and Step 5 binary deletion!
				if rerr := os.Remove(linkDir); rerr != nil {
					return rerr
				}
				createTestWinJunction(t, linkDir, outsideEvil)
				return nil
			},
			AgyHomeDir: home,
		})
		var jb *agyplugin.HookJunctionBlockedError
		if !errors.As(err, &jb) {
			t.Fatalf("expected *HookJunctionBlockedError on TOCTOU junction swap, got %v", err)
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("binary was deleted despite TOCTOU junction swap: %v", err)
		}
	})

	// Test 4b (TOCTOU): hooks.json modified behind junction to re-add our a4sx entry before first binary deletion -> STOPS!
	t.Run("toctou_hooks_modified_to_add_entry", func(t *testing.T) {
		tmp := t.TempDir()
		dlExe := makeAgyTestSourceExe(t, filepath.Join(tmp, "dl"))
		home := filepath.Join(tmp, "home")
		instDir := filepath.Join(tmp, "native-install")
		instRes, err := Install(InstallOptions{InstallDir: instDir, SourceExe: dlExe, SkipStartMenu: true, AgyHomeDir: home})
		if err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		hooksTarget := filepath.Join(outside, "hooks.json")
		if err := os.WriteFile(hooksTarget, []byte(`{"other":{}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pluginsParent := filepath.Join(home, ".gemini", "config", "plugins")
		if err := os.MkdirAll(pluginsParent, 0o700); err != nil {
			t.Fatal(err)
		}
		createTestWinJunction(t, filepath.Join(pluginsParent, "a4sx-mesh"), outside)

		normExe := strings.ReplaceAll(instRes.ExePath, "\\", "/")
		addedHooks := "{\n  \"a4sx-mesh-guard\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n}\n"

		_, err = Uninstall(UninstallOptions{
			Reg:             newMemReg(),
			InstallDir:      instDir,
			SkipStopProxies: true,
			StopWatchdog: func() error {
				return os.WriteFile(hooksTarget, []byte(addedHooks), 0o600)
			},
			AgyHomeDir: home,
		})
		var jb *agyplugin.HookJunctionBlockedError
		if !errors.As(err, &jb) {
			t.Fatalf("expected *HookJunctionBlockedError on TOCTOU hooks edit, got %v", err)
		}
		if _, err := os.Stat(instRes.ExePath); err != nil {
			t.Fatalf("binary was deleted despite TOCTOU hooks edit: %v", err)
		}
	})
}
