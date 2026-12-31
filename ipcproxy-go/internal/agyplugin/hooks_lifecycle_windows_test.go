//go:build windows

package agyplugin

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsJunctionThreePlacementsReadOnlyInspectionAndGuards(t *testing.T) {
	// Test 1 + Test 7: real Windows `mklink /J` for ALL 3 junction placements:
	//   (i) plugin/antigravity dir (a4sx-mesh)
	//   (ii) intermediate parent dir (plugins)
	//   (iii) .gemini dir
	// 3-step lifecycle:
	//   Step 1: blocked with *HookJunctionBlockedError naming {dir} and {file}
	//   Step 2: user deletes "a4sx-mesh-guard" by hand (foreign entries + static plugin files remain)
	//   Step 3: RemoveGuardHook succeeds cleanly with BehindLink=true and leaves ALL files untouched!
	for _, placement := range []string{"plugin_dir", "intermediate_dir", "gemini_dir"} {
		t.Run(placement, func(t *testing.T) {
			tmp := t.TempDir()
			instDir := filepath.Join(tmp, "installed")
			if err := os.MkdirAll(instDir, 0o700); err != nil {
				t.Fatal(err)
			}
			exe := makeFakeExe(t, instDir)

			outside := filepath.Join(tmp, "outside")
			home := filepath.Join(tmp, "home")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}

			var targetPluginDir, linkDir string
			switch placement {
			case "plugin_dir":
				targetPluginDir = outside
				pluginsParent := filepath.Join(home, ".gemini", "config", "plugins")
				if err := os.MkdirAll(pluginsParent, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(targetPluginDir, 0o700); err != nil {
					t.Fatal(err)
				}
				linkDir = filepath.Join(pluginsParent, agyPluginName)
				createDirLinkOrJunction(t, linkDir, outside)
			case "intermediate_dir":
				targetPluginDir = filepath.Join(outside, agyPluginName)
				cfgParent := filepath.Join(home, ".gemini", "config")
				if err := os.MkdirAll(cfgParent, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(targetPluginDir, 0o700); err != nil {
					t.Fatal(err)
				}
				linkDir = filepath.Join(cfgParent, "plugins")
				createDirLinkOrJunction(t, linkDir, outside)
			case "gemini_dir":
				targetPluginDir = filepath.Join(outside, "config", "plugins", agyPluginName)
				if err := os.MkdirAll(targetPluginDir, 0o700); err != nil {
					t.Fatal(err)
				}
				linkDir = filepath.Join(home, ".gemini")
				createDirLinkOrJunction(t, linkDir, outside)
			}

			// Seed static plugin files + hooks.json with our guard AND a foreign entry.
			staticFile := filepath.Join(targetPluginDir, "plugin.json")
			staticBody := []byte(`{"name":"a4sx-mesh","keep":"intact"}` + "\n")
			if err := os.WriteFile(staticFile, staticBody, 0o600); err != nil {
				t.Fatal(err)
			}
			hooksTarget := filepath.Join(targetPluginDir, "hooks.json")
			origHooks := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + ",\n  \"other-guard\": {\"keep\": true}\n}\n"
			if err := os.WriteFile(hooksTarget, []byte(origHooks), 0o600); err != nil {
				t.Fatal(err)
			}
			wantHooksPath := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName, "hooks.json")

			// Step 1: blocked with *HookJunctionBlockedError (Uncheckable=false) naming linkDir and hooks.json!
			_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
			var jb *HookJunctionBlockedError
			if !errors.As(err, &jb) || jb.Uncheckable {
				t.Fatalf("step 1: expected *HookJunctionBlockedError(Uncheckable=false), got %v", err)
			}
			if !strings.EqualFold(filepath.Clean(jb.Dir), filepath.Clean(linkDir)) {
				t.Fatalf("step 1: jb.Dir = %q, want %q", jb.Dir, linkDir)
			}
			if !strings.EqualFold(filepath.Clean(jb.File), filepath.Clean(wantHooksPath)) {
				t.Fatalf("step 1: jb.File = %q, want %q", jb.File, wantHooksPath)
			}
			// Nothing behind the junction modified!
			if got, _ := os.ReadFile(hooksTarget); string(got) != origHooks {
				t.Fatalf("step 1: hooks.json behind junction was modified!")
			}

			// Step 2: user deletes "a4sx-mesh-guard" by hand leaving foreign entry!
			afterManual := "{\n  \"other-guard\": {\"keep\": true}\n}\n"
			if err := os.WriteFile(hooksTarget, []byte(afterManual), 0o600); err != nil {
				t.Fatal(err)
			}

			// Step 3: RemoveGuardHook succeeds cleanly, BehindLink=true, Recheck!=nil, static files untouched!
			res, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
			if err != nil {
				t.Fatalf("step 3: expected clean proceed after manual guard removal, got %v", err)
			}
			if !res.BehindLink || res.Removed || res.Recheck == nil {
				t.Fatalf("step 3: unexpected result %+v", res)
			}
			if err := res.Recheck.VerifyUnchanged(); err != nil {
				t.Fatalf("step 3: VerifyUnchanged failed: %v", err)
			}
			if got, _ := os.ReadFile(hooksTarget); string(got) != afterManual {
				t.Fatalf("step 3: hooks.json behind junction was altered!")
			}
			if got, _ := os.ReadFile(staticFile); !bytes.Equal(got, staticBody) {
				t.Fatalf("step 3: static plugin file behind junction was altered!")
			}
		})
	}
}

func TestWindowsJunctionRenamedEntriesBehindLink(t *testing.T) {
	// Test 2: multiple renamed entries running our a4sx behind a junction -> names first, then next!
	tmp := t.TempDir()
	instDir := filepath.Join(tmp, "installed")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, instDir)
	normExe := strings.ReplaceAll(exe, "\\", "/")

	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(tmp, "home")
	pluginsDir := filepath.Join(home, ".gemini", "config", "plugins")
	if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	createDirLinkOrJunction(t, filepath.Join(pluginsDir, agyPluginName), outside)

	hooksTarget := filepath.Join(outside, "hooks.json")
	both := "{\n" +
		"  \"first-renamed\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]},\n" +
		"  \"second-renamed\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n" +
		"}\n"
	if err := os.WriteFile(hooksTarget, []byte(both), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
	var sr *HookEntryStillRunsError
	if !errors.As(err, &sr) || sr.EntryName != "first-renamed" {
		t.Fatalf("expected HookEntryStillRunsError(first-renamed), got %v", err)
	}

	// Remove first-renamed -> second run names second-renamed!
	onlySecond := "{\n  \"second-renamed\": {\"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-tool-guard\"}]}]}\n}\n"
	if err := os.WriteFile(hooksTarget, []byte(onlySecond), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
	if !errors.As(err, &sr) || sr.EntryName != "second-renamed" {
		t.Fatalf("expected HookEntryStillRunsError(second-renamed), got %v", err)
	}
}

func TestWindowsJunctionBadHooksBehindLinkRefused(t *testing.T) {
	// Test 3: hooks.json behind junction is broken JSON, a directory, > 32 MiB, or a junction/reparse itself.
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, outside, hooksTarget string)
	}{
		{
			name: "broken_json",
			setup: func(t *testing.T, _, hooksTarget string) {
				if err := os.WriteFile(hooksTarget, []byte("{broken json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "directory",
			setup: func(t *testing.T, _, hooksTarget string) {
				if err := os.MkdirAll(hooksTarget, 0o700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "over_32_mib",
			setup: func(t *testing.T, _, hooksTarget string) {
				big := append([]byte(`{"other":"`), bytes.Repeat([]byte("a"), MaxHooksLifecycleFileSize+64)...)
				big = append(big, []byte(`"}`)...)
				if err := os.WriteFile(hooksTarget, big, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "reparse_point_at_hooks_json",
			setup: func(t *testing.T, outside, hooksTarget string) {
				otherDir := filepath.Join(filepath.Dir(outside), "other-dir-for-reparse")
				if err := os.MkdirAll(otherDir, 0o700); err != nil {
					t.Fatal(err)
				}
				createDirLinkOrJunction(t, hooksTarget, otherDir)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			instDir := filepath.Join(tmp, "installed")
			if err := os.MkdirAll(instDir, 0o700); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(tmp, "outside")
			if err := os.MkdirAll(outside, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, outside, filepath.Join(outside, "hooks.json"))

			home := filepath.Join(tmp, "home")
			pluginsDir := filepath.Join(home, ".gemini", "config", "plugins")
			if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			createDirLinkOrJunction(t, filepath.Join(pluginsDir, agyPluginName), outside)

			_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
			var jb *HookJunctionBlockedError
			if !errors.As(err, &jb) || !jb.Uncheckable {
				t.Fatalf("%s: expected *HookJunctionBlockedError(Uncheckable=true), got %v", tc.name, err)
			}
		})
	}
}

func TestWindowsLinkMissingTargetEmptyDirChainsLoopsAndRooted(t *testing.T) {
	// 1a. Dangling link (target deleted) -> STOP with Uncheckable=true!
	t.Run("dangling_deleted_folder", func(t *testing.T) {
		tmp := t.TempDir()
		target := filepath.Join(tmp, "gone")
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(home, ".gemini")
		createDirLinkOrJunction(t, linkDir, target)
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || !jb.Uncheckable || !strings.EqualFold(filepath.Clean(jb.Dir), filepath.Clean(linkDir)) {
			t.Fatalf("expected uncheckable HookJunctionBlockedError(%s), got %v", linkDir, err)
		}
	})

	// 1b. Link to missing drive letter (via subst + un-subst) -> STOP with Uncheckable=true!
	t.Run("missing_drive", func(t *testing.T) {
		tmp := t.TempDir()
		drvBacking := filepath.Join(tmp, "drv")
		if err := os.MkdirAll(filepath.Join(drvBacking, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		substLetter := ""
		for c := byte('Z'); c >= byte('M'); c-- {
			cand := string(c) + ":"
			if _, err := os.Stat(cand + `\`); err != nil {
				if out, serr := exec.Command("subst", cand, drvBacking).CombinedOutput(); serr == nil {
					substLetter = cand
					break
				} else {
					_ = out
				}
			}
		}
		if substLetter == "" {
			t.Skip("could not map temporary subst drive")
		}
		t.Cleanup(func() { _ = exec.Command("subst", substLetter, "/D").Run() })

		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(home, ".gemini")
		createDirLinkOrJunction(t, linkDir, substLetter+`\sub`)
		if out, err := exec.Command("subst", substLetter, "/D").CombinedOutput(); err != nil {
			t.Fatalf("subst %s /D failed: %v (%s)", substLetter, err, string(out))
		}
		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || !jb.Uncheckable {
			t.Fatalf("expected uncheckable HookJunctionBlockedError for missing drive %s, got %v", substLetter, err)
		}
	})

	// 2. Link to an existing empty folder without hooks.json -> uninstall proceeds!
	t.Run("existing_empty_dir_proceeds", func(t *testing.T) {
		tmp := t.TempDir()
		emptyDir := filepath.Join(tmp, "empty-real")
		if err := os.MkdirAll(emptyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		createDirLinkOrJunction(t, filepath.Join(home, ".gemini"), emptyDir)
		res, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		if err != nil || !res.BehindLink || res.Recheck == nil {
			t.Fatalf("expected clean proceed for link to existing empty dir, got res=%+v err=%v", res, err)
		}
		if err := res.Recheck.VerifyUnchanged(); err != nil {
			t.Fatalf("VerifyUnchanged failed for existing empty dir: %v", err)
		}
	})

	// 3a. Two junctions in a row: .gemini -> second -> dot (containing our guard) -> STOP!
	t.Run("two_junctions_in_a_row", func(t *testing.T) {
		tmp := t.TempDir()
		instDir := filepath.Join(tmp, "installed")
		if err := os.MkdirAll(instDir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, instDir)
		dot := filepath.Join(tmp, "dot")
		plugDir := filepath.Join(dot, "config", "plugins", agyPluginName)
		if err := os.MkdirAll(plugDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(plugDir, "hooks.json"), []byte("{\n  \"a4sx-mesh-guard\": "+makeOurGuardJSON(exe)+"\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		second := filepath.Join(tmp, "second")
		createDirLinkOrJunction(t, second, dot)
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		createDirLinkOrJunction(t, filepath.Join(home, ".gemini"), second)

		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || jb.Uncheckable {
			t.Fatalf("expected HookJunctionBlockedError(Uncheckable=false) for chained junctions, got %v", err)
		}
	})

	// 3b. Link in a folder above the target: outer -> realOuter, .gemini -> outer\sub -> STOP!
	t.Run("link_in_folder_above_target", func(t *testing.T) {
		tmp := t.TempDir()
		instDir := filepath.Join(tmp, "installed")
		if err := os.MkdirAll(instDir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, instDir)
		realOuter := filepath.Join(tmp, "real-outer")
		plugDir := filepath.Join(realOuter, "sub", "config", "plugins", agyPluginName)
		if err := os.MkdirAll(plugDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(plugDir, "hooks.json"), []byte("{\n  \"a4sx-mesh-guard\": "+makeOurGuardJSON(exe)+"\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		outerLink := filepath.Join(tmp, "outer-link")
		createDirLinkOrJunction(t, outerLink, realOuter)
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		createDirLinkOrJunction(t, filepath.Join(home, ".gemini"), filepath.Join(outerLink, "sub"))

		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || jb.Uncheckable {
			t.Fatalf("expected HookJunctionBlockedError(Uncheckable=false) for link above target, got %v", err)
		}
	})

	// 3c. Junction circle: .gemini -> loopA -> loopB -> loopA -> STOP (Uncheckable=true)!
	t.Run("junction_circle", func(t *testing.T) {
		tmp := t.TempDir()
		loopA := filepath.Join(tmp, "loopA")
		loopB := filepath.Join(tmp, "loopB")
		linkA := filepath.Join(tmp, "loopA_link")
		linkB := filepath.Join(tmp, "loopB_link")
		if err := os.MkdirAll(loopA, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(loopB, 0o700); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		gemLink := filepath.Join(home, ".gemini")
		createDirLinkOrJunction(t, gemLink, loopA)
		createDirLinkOrJunction(t, linkA, loopB)
		createDirLinkOrJunction(t, linkB, loopA)
		if err := os.Remove(loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(loopB); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(linkA, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(linkB, loopB); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Remove(gemLink)
			_ = os.Remove(loopA)
			_ = os.Remove(loopB)
		})

		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || !jb.Uncheckable {
			t.Fatalf("expected uncheckable HookJunctionBlockedError for junction circle, got %v", err)
		}
	})

	// 4. Rooted \folder target with our entry -> STOP!
	t.Run("rooted_backslash_folder_target", func(t *testing.T) {
		tmp := t.TempDir()
		instDir := filepath.Join(tmp, "installed")
		if err := os.MkdirAll(instDir, 0o700); err != nil {
			t.Fatal(err)
		}
		exe := makeFakeExe(t, instDir)
		dot := filepath.Join(tmp, "rooted-dot")
		plugDir := filepath.Join(dot, "config", "plugins", agyPluginName)
		if err := os.MkdirAll(plugDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(plugDir, "hooks.json"), []byte("{\n  \"a4sx-mesh-guard\": "+makeOurGuardJSON(exe)+"\n}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if len(dot) < 3 || dot[1] != ':' || dot[2] != '\\' {
			t.Skipf("unexpected temp dir format: %s", dot)
		}
		rootedTarget := dot[2:] // starts with `\Users\...`
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		// Run mklink /J with cwd on dot's drive so a rooted `\Users\...` target resolves to dot even when go test runs from another drive (e.g. D:\).
		linkPath := filepath.Join(home, ".gemini")
		cmd := exec.Command("cmd", "/c", "mklink", "/J", linkPath, rootedTarget)
		cmd.Dir = dot[:3]
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s -> %s failed: %v (%s)", linkPath, rootedTarget, err, string(out))
		}

		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || jb.Uncheckable {
			t.Fatalf("expected HookJunctionBlockedError(Uncheckable=false) for rooted target %q, got %v", rootedTarget, err)
		}
	})

	// 5. Foreign-owned link -> STOP with Uncheckable=true wrapping errForeignSymlink!
	t.Run("foreign_owner_uncheckable", func(t *testing.T) {
		tmp := t.TempDir()
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "hooks.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(tmp, "home")
		pluginsDir := filepath.Join(home, ".gemini", "config", "plugins")
		if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		createDirLinkOrJunction(t, filepath.Join(pluginsDir, agyPluginName), outside)

		origOwner := winSymlinkOwnerCheckFunc
		winSymlinkOwnerCheckFunc = func(_ string, _ string, _ map[string]bool) bool { return false }
		t.Cleanup(func() { winSymlinkOwnerCheckFunc = origOwner })

		_, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: tmp})
		var jb *HookJunctionBlockedError
		if !errors.As(err, &jb) || !jb.Uncheckable || !errors.Is(err, errForeignSymlink) {
			t.Fatalf("expected uncheckable HookJunctionBlockedError wrapping errForeignSymlink, got %v", err)
		}
	})
}
