package status

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func createBundledSiblingDir(t *testing.T, dir, goos string, cliBytes, proxyBytes, wdBytes []byte) (appExe, sibCLI, sibProxy, sibWD string, pins BundledPins) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, dir)
	appExe = filepath.Join(dir, exeNameForOS("a4sx-mesh", goos))
	sibCLI = filepath.Join(dir, exeNameForOS("a4sx", goos))
	sibProxy = filepath.Join(dir, exeNameForOS("a4sx-ipc-proxy", goos))
	sibWD = filepath.Join(dir, exeNameForOS("a4sx-watchdog", goos))
	for _, pair := range []struct {
		p string
		b []byte
	}{
		{appExe, []byte("desktop-app-binary")},
		{sibCLI, cliBytes},
		{sibProxy, proxyBytes},
		{sibWD, wdBytes},
	} {
		if err := os.WriteFile(pair.p, pair.b, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pins = BundledPins{
		CLI:      sha256Hex(cliBytes),
		Proxy:    sha256Hex(proxyBytes),
		Watchdog: sha256Hex(wdBytes),
	}
	return appExe, sibCLI, sibProxy, sibWD, pins
}

func createInstalledCLIDir(t *testing.T, dir string, payload []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, dir)
	exe := filepath.Join(dir, nativeExeName())
	if err := os.WriteFile(exe, payload, 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
		"v":           installManifestVersion,
		"install_dir": dir,
		"exe_path":    exe,
		"files":       []string{exe},
		"sha256":      sha256Hex(payload),
	})
	return exe
}

func TestBundledSiblingResolutionFreshUnzippedFolder(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	for _, goos := range []string{"windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			if runtime.GOOS == "windows" && goos == "linux" {
				// validateExeSecurity accepts extensionless files on Windows when goos=="linux".
			}
			base := t.TempDir()
			appDir := filepath.Join(base, "a4sx-mesh-unzipped")
			appExe, sibCLI, _, _, pins := createBundledSiblingDir(
				t, appDir, goos,
				[]byte("bundled-a4sx-1.0.1-"+goos),
				[]byte("bundled-proxy-1.0.1-"+goos),
				[]byte("bundled-watchdog-1.0.1-"+goos),
			)

			// Zero DefaultInstallDir, zero PATH, zero .mcp.json.
			got := findCLIWithPins(
				"",
				filepath.Join(base, "empty-state"),
				filepath.Join(base, "empty-install"),
				goos,
				func() (string, error) { return appExe, nil },
				nil,
				pins,
			)
			if !sameCleanPath(got.Bin, sibCLI) {
				t.Fatalf("findCLIWithPins(%s) Bin = %q, want %q", goos, got.Bin, sibCLI)
			}
			res := got.ResolutionInfo()
			if res.Source != CLIOriginBundled {
				t.Fatalf("ResolutionInfo.Source = %q, want %q", res.Source, CLIOriginBundled)
			}
			if !sameCleanPath(res.Path, sibCLI) {
				t.Fatalf("ResolutionInfo.Path = %q, want %q", res.Path, sibCLI)
			}
			if res.Warning != "" || res.WarningCode != "" || res.WarningURL != "" || res.Note != "" {
				t.Fatalf("expected clean ResolutionInfo without warnings/notes, got %+v", res)
			}
		})
	}
}

func TestBundledSiblingRefusesWrongChecksumAndMissingCompanions(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	t.Run("foreign_a4sx_wrong_sha256_refused_with_texts_desktop_cli_2", func(t *testing.T) {
		base := t.TempDir()
		appDir := filepath.Join(base, "downloads-folder")
		appExe, _, _, _, pins := createBundledSiblingDir(
			t, appDir, goos,
			[]byte("genuine-a4sx-1.0.1"),
			[]byte("genuine-proxy-1.0.1"),
			[]byte("genuine-watchdog-1.0.1"),
		)
		// Replace a4sx with a foreign binary that still passes validateExeSecurity (private dir, user-owned).
		sibCLI := filepath.Join(appDir, exeNameForOS("a4sx", goos))
		if err := os.WriteFile(sibCLI, []byte("foreign-stray-a4sx-binary"), 0o700); err != nil {
			t.Fatal(err)
		}

		// When no installed CLI exists, foreign sibling is refused with texts-desktop-cli-2 + download URL
		// and falls back to Python amdx.py (or none) while preserving the refusal warning.
		stateDir := filepath.Join(base, "state")
		amdxPy := filepath.Join(stateDir, "amdx.py")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(amdxPy, []byte("# stub"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(stateDir, "claude-code-plugin", "a4sx-mesh", ".mcp.json"), map[string]any{
			"mcpServers": map[string]any{
				"a4sx_mesh": map[string]any{
					"command": "python3",
					"args":    []string{amdxPy, "mcp"},
				},
			},
		})

		got := findCLIWithPins(
			"",
			stateDir,
			filepath.Join(base, "no-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.IsNative() || got.CLIOrigin() != CLIOriginNone {
			t.Fatalf("expected no Python fallback (origin=none) with complete pins in 0.1.8, got %+v", got)
		}
		res := got.ResolutionInfo()
		if res.Source != CLIOriginNone {
			t.Fatalf("Source = %q, want %q", res.Source, CLIOriginNone)
		}
		if res.Warning != MsgBundledCLIMismatch {
			t.Fatalf("Warning = %q, want verbatim texts-desktop-cli-2 %q", res.Warning, MsgBundledCLIMismatch)
		}
		if res.WarningCode != CLISiblingWarnMismatch {
			t.Fatalf("WarningCode = %q, want %q", res.WarningCode, CLISiblingWarnMismatch)
		}
		if res.WarningURL != DefaultDownloadPageURL {
			t.Fatalf("WarningURL = %q, want %q", res.WarningURL, DefaultDownloadPageURL)
		}

		// When a verified installed CLI exists in DefaultInstallDir, installed CLI wins cleanly with ZERO sibling warnings.
		installDir := filepath.Join(base, "installed")
		installedCLI := createInstalledCLIDir(t, installDir, []byte("installed-a4sx-1.0.0"))
		gotInstalled := findCLIWithPins(
			"",
			stateDir,
			installDir,
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if !sameCleanPath(gotInstalled.Bin, installedCLI) {
			t.Fatalf("expected installed CLI %q to win, got %+v", installedCLI, gotInstalled)
		}
		resInstalled := gotInstalled.ResolutionInfo()
		if resInstalled.Source != CLIOriginInstalled || resInstalled.Warning != "" || resInstalled.WarningURL != "" || resInstalled.Note != "" {
			t.Fatalf("installed CLI must win with zero sibling warnings/notes, got %+v", resInstalled)
		}
	})

	t.Run("missing_proxy_or_watchdog_refused_with_texts_desktop_cli_2", func(t *testing.T) {
		for _, dropName := range []string{"a4sx-ipc-proxy", "a4sx-watchdog"} {
			t.Run("missing_"+dropName, func(t *testing.T) {
				base := t.TempDir()
				appDir := filepath.Join(base, "incomplete-bundle")
				appExe, _, _, _, pins := createBundledSiblingDir(
					t, appDir, goos,
					[]byte("a4sx-bytes"),
					[]byte("proxy-bytes"),
					[]byte("watchdog-bytes"),
				)
				if err := os.Remove(filepath.Join(appDir, exeNameForOS(dropName, goos))); err != nil {
					t.Fatal(err)
				}
				got := findCLIWithPins(
					"",
					filepath.Join(base, "empty-state"),
					filepath.Join(base, "no-install"),
					goos,
					func() (string, error) { return appExe, nil },
					nil,
					pins,
				)
				if got.OK() || got.Bin != "" {
					t.Fatalf("expected refusal when %s is missing, got %+v", dropName, got)
				}
				res := got.ResolutionInfo()
				if res.Warning != MsgBundledCLIMismatch || res.WarningURL != DefaultDownloadPageURL {
					t.Fatalf("expected texts-desktop-cli-2 warning + URL, got %+v", res)
				}
			})
		}
	})
}

func TestBundledSiblingRefusesNonPrivateFolderAndSurfacesInstalledFallback(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	t.Run("world_writable_folder_emits_texts_desktop_cli_1_when_no_installed_cli", func(t *testing.T) {
		base := t.TempDir()
		appDir := filepath.Join(base, "shared-tools")
		appExe, _, _, _, pins := createBundledSiblingDir(
			t, appDir, goos,
			[]byte("a4sx-shared-bytes"),
			[]byte("proxy-shared-bytes"),
			[]byte("watchdog-shared-bytes"),
		)
		makeWorldWritableTestDir(t, appDir)

		stateDir := filepath.Join(base, "state")
		amdxPy := filepath.Join(stateDir, "amdx.py")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(amdxPy, []byte("# stub"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(stateDir, "claude-code-plugin", "a4sx-mesh", ".mcp.json"), map[string]any{
			"mcpServers": map[string]any{
				"a4sx_mesh": map[string]any{
					"command": "python3",
					"args":    []string{amdxPy, "mcp"},
				},
			},
		})

		got := findCLIWithPins(
			"",
			stateDir,
			filepath.Join(base, "no-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.IsNative() || got.CLIOrigin() != CLIOriginNone {
			t.Fatalf("expected no Python fallback (origin=none) with complete pins in 0.1.8, got %+v", got)
		}
		res := got.ResolutionInfo()
		if res.Source != CLIOriginNone {
			t.Fatalf("expected origin=none with no Python fallback, got %+v", res)
		}
		if res.Warning != MsgBundledCLIUntrustedFolder {
			t.Fatalf("Warning = %q, want verbatim texts-desktop-cli-1 %q", res.Warning, MsgBundledCLIUntrustedFolder)
		}
		if res.WarningCode != CLISiblingWarnUntrustedFolder {
			t.Fatalf("WarningCode = %q, want %q", res.WarningCode, CLISiblingWarnUntrustedFolder)
		}
		if res.WarningURL != "" {
			t.Fatalf("expected empty WarningURL for untrusted folder, got %q", res.WarningURL)
		}

		// When a verified installed CLI exists, installed CLI wins cleanly with ZERO sibling warnings.
		installDir := filepath.Join(base, "installed")
		installedCLI := createInstalledCLIDir(t, installDir, []byte("installed-1.0.0"))
		gotInstalled := findCLIWithPins(
			"",
			stateDir,
			installDir,
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if !sameCleanPath(gotInstalled.Bin, installedCLI) {
			t.Fatalf("expected installed CLI %q to win, got %+v", installedCLI, gotInstalled)
		}
		resInstalled := gotInstalled.ResolutionInfo()
		if resInstalled.Source != CLIOriginInstalled || !sameCleanPath(resInstalled.Path, installedCLI) {
			t.Fatalf("expected installed CLI source+path, got %+v", resInstalled)
		}
		if resInstalled.Warning != "" || resInstalled.WarningCode != "" || resInstalled.Note != "" {
			t.Fatalf("installed CLI must not emit sibling warnings/notes, got %+v", resInstalled)
		}
	})

	t.Run("world_writable_sibling_file_emits_texts_desktop_cli_1", func(t *testing.T) {
		base := t.TempDir()
		appDir := filepath.Join(base, "priv-dir-bad-file")
		appExe, _, sibProxy, _, pins := createBundledSiblingDir(
			t, appDir, goos,
			[]byte("a4sx-bytes"),
			[]byte("proxy-bytes"),
			[]byte("watchdog-bytes"),
		)
		makeWorldWritableTestFile(t, sibProxy)

		got := findCLIWithPins(
			"",
			filepath.Join(base, "empty-state"),
			filepath.Join(base, "no-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.OK() || got.Bin != "" {
			t.Fatalf("world-writable sibling proxy must be refused, got %+v", got)
		}
		res := got.ResolutionInfo()
		if res.Warning != MsgBundledCLIUntrustedFolder {
			t.Fatalf("Warning = %q, want verbatim texts-desktop-cli-1 %q", res.Warning, MsgBundledCLIUntrustedFolder)
		}
	})
}

func TestBundledSiblingRefusesSymlinkOrReparse(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	base := t.TempDir()
	appDir := filepath.Join(base, "app")
	appExe, sibCLI, _, _, pins := createBundledSiblingDir(
		t, appDir, goos,
		[]byte("real-a4sx-bytes"),
		[]byte("real-proxy-bytes"),
		[]byte("real-watchdog-bytes"),
	)

	target := filepath.Join(base, "target-"+exeNameForOS("a4sx", goos))
	if err := os.WriteFile(target, []byte("real-a4sx-bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sibCLI); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, sibCLI); err == nil {
		got := findCLIWithPins(
			"",
			filepath.Join(base, "empty-state"),
			filepath.Join(base, "no-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.OK() || got.Bin != "" {
			t.Fatalf("symlink sibling a4sx must be refused, got %+v", got)
		}
		if res := got.ResolutionInfo(); res.Warning != MsgBundledCLIMismatch {
			t.Fatalf("expected texts-desktop-cli-2 for symlink sibling, got %+v", res)
		}
		return
	}

	// Windows without SeCreateSymbolicLinkPrivilege: exercise reparse/symlink hook directly.
	if err := os.WriteFile(sibCLI, []byte("real-a4sx-bytes"), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := isReparseOrSymlinkFn
	t.Cleanup(func() { isReparseOrSymlinkFn = orig })
	isReparseOrSymlinkFn = func(p string) bool { return sameCleanPath(p, sibCLI) }

	got := findCLIWithPins(
		"",
		filepath.Join(base, "empty-state"),
		filepath.Join(base, "no-install"),
		goos,
		func() (string, error) { return appExe, nil },
		nil,
		pins,
	)
	if got.OK() || got.Bin != "" {
		t.Fatalf("reparse-point sibling a4sx must be refused, got %+v", got)
	}
	if res := got.ResolutionInfo(); res.Warning != MsgBundledCLIMismatch {
		t.Fatalf("expected texts-desktop-cli-2 for reparse sibling, got %+v", res)
	}
}

func TestBundledSiblingDevBuildEmptyPinsDisabled(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	base := t.TempDir()
	appDir := filepath.Join(base, "dev-app")
	appExe, _, _, _, fullPins := createBundledSiblingDir(
		t, appDir, goos,
		[]byte("dev-a4sx"),
		[]byte("dev-proxy"),
		[]byte("dev-watchdog"),
	)
	installDir := filepath.Join(base, "installed")
	installedCLI := createInstalledCLIDir(t, installDir, []byte("installed-cli"))

	for _, tc := range []struct {
		name string
		pins BundledPins
	}{
		{"all_empty", BundledPins{}},
		{"missing_cli_pin", BundledPins{Proxy: fullPins.Proxy, Watchdog: fullPins.Watchdog}},
		{"missing_proxy_pin", BundledPins{CLI: fullPins.CLI, Watchdog: fullPins.Watchdog}},
		{"missing_watchdog_pin", BundledPins{CLI: fullPins.CLI, Proxy: fullPins.Proxy}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Without an installed CLI, dev build refuses sibling and records dev-build note.
			gotNoInstall := findCLIWithPins(
				"",
				filepath.Join(base, "empty-state"),
				filepath.Join(base, "no-install"),
				goos,
				func() (string, error) { return appExe, nil },
				nil,
				tc.pins,
			)
			if gotNoInstall.OK() || gotNoInstall.Bin != "" {
				t.Fatalf("dev build (%s) without installed CLI must never pick sibling, got %+v", tc.name, gotNoInstall)
			}
			resNoInstall := gotNoInstall.ResolutionInfo()
			if resNoInstall.Source != CLIOriginNone {
				t.Fatalf("Source = %q, want %q", resNoInstall.Source, CLIOriginNone)
			}
			if resNoInstall.Note != MsgDevBuildBundledSiblingDisabled {
				t.Fatalf("Note = %q, want %q", resNoInstall.Note, MsgDevBuildBundledSiblingDisabled)
			}
			if resNoInstall.Warning != "" {
				t.Fatalf("dev build should emit Note rather than refusal Warning, got %+v", resNoInstall)
			}

			// With a verified installed CLI, installed CLI wins cleanly with zero sibling notes/warnings.
			gotInstalled := findCLIWithPins(
				"",
				filepath.Join(base, "empty-state"),
				installDir,
				goos,
				func() (string, error) { return appExe, nil },
				nil,
				tc.pins,
			)
			if !sameCleanPath(gotInstalled.Bin, installedCLI) {
				t.Fatalf("dev build (%s) with installed CLI should pick installed %q, got %+v", tc.name, installedCLI, gotInstalled)
			}
			resInstalled := gotInstalled.ResolutionInfo()
			if resInstalled.Source != CLIOriginInstalled || resInstalled.Note != "" || resInstalled.Warning != "" {
				t.Fatalf("installed CLI must win with zero sibling notes/warnings, got %+v", resInstalled)
			}
		})
	}
}

func TestBundledSiblingResolutionOrderAndNeverUsesCWDOrPostRename(t *testing.T) {
	base := t.TempDir()
	makePrivateTestDir(t, base)
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	// Build all 6 tiers:
	// 1. --a4sx-bin (explicit)
	// 2. A4SX_CLI_BIN (env)
	// 3. DefaultInstallDir (installed)
	// 4. bundled sibling
	// 5. non-Windows PATH (path)
	// 6. Python amdx.py (python)
	explicitDir := filepath.Join(base, "explicit")
	envDir := filepath.Join(base, "env")
	bundleDir := filepath.Join(base, "bundle")
	installDir := filepath.Join(base, "installed")
	pathDir := filepath.Join(base, "pathbin")
	stateDir := filepath.Join(base, "state")
	for _, d := range []string{explicitDir, envDir, pathDir, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, d)
	}

	explicitBin := filepath.Join(explicitDir, exeNameForOS("a4sx", goos))
	envBin := filepath.Join(envDir, exeNameForOS("a4sx", goos))
	pathBin := filepath.Join(pathDir, exeNameForOS("a4sx", goos))
	amdxPy := filepath.Join(stateDir, "amdx.py")
	for _, p := range []string{explicitBin, envBin, pathBin, amdxPy} {
		if err := os.WriteFile(p, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	appExe, sibCLI, _, _, pins := createBundledSiblingDir(
		t, bundleDir, goos,
		[]byte("bundled-cli"),
		[]byte("bundled-proxy"),
		[]byte("bundled-watchdog"),
	)
	installedBin := createInstalledCLIDir(t, installDir, []byte("installed-cli"))
	writeJSONFile(t, filepath.Join(stateDir, "claude-code-plugin", "a4sx-mesh", ".mcp.json"), map[string]any{
		"mcpServers": map[string]any{
			"a4sx_mesh": map[string]any{
				"command": "python3",
				"args":    []string{amdxPy, "mcp"},
			},
		},
	})

	exeFn := func() (string, error) { return appExe, nil }
	lookPath := func(name string) (string, error) {
		if name == exeNameForOS("a4sx", goos) {
			return pathBin, nil
		}
		return "", errors.New("not found")
	}

	// Tier 1: --a4sx-bin beats everything.
	t.Setenv("A4SX_CLI_BIN", envBin)
	got := findCLIWithPins(explicitBin, stateDir, installDir, goos, exeFn, lookPath, pins)
	if !sameCleanPath(got.Bin, explicitBin) || got.CLIOrigin() != CLIOriginExplicit {
		t.Fatalf("tier 1 expected explicit %q, got %+v", explicitBin, got)
	}

	// Tier 2: A4SX_CLI_BIN beats installed, bundled sibling, PATH, python.
	got = findCLIWithPins("", stateDir, installDir, goos, exeFn, lookPath, pins)
	if !sameCleanPath(got.Bin, envBin) || got.CLIOrigin() != CLIOriginEnv {
		t.Fatalf("tier 2 expected env %q, got %+v", envBin, got)
	}

	// Tier 3: Installed manifest-verified CLI in DefaultInstallDir beats bundled sibling, PATH, python.
	t.Setenv("A4SX_CLI_BIN", "")
	got = findCLIWithPins("", stateDir, installDir, goos, exeFn, lookPath, pins)
	if !sameCleanPath(got.Bin, installedBin) || got.CLIOrigin() != CLIOriginInstalled {
		t.Fatalf("tier 3 expected installed %q, got %+v", installedBin, got)
	}
	if res := got.ResolutionInfo(); res.Warning != "" || res.Note != "" {
		t.Fatalf("tier 3 installed CLI must emit zero sibling warnings/notes, got %+v", res)
	}

	// Tier 4: SHA-256-verified bundled sibling beats PATH and python when no installed CLI exists.
	got = findCLIWithPins("", stateDir, filepath.Join(base, "no-install"), goos, exeFn, lookPath, pins)
	if !sameCleanPath(got.Bin, sibCLI) || got.CLIOrigin() != CLIOriginBundled {
		t.Fatalf("tier 4 expected bundled %q, got %+v", sibCLI, got)
	}

	// Tier 5: Non-Windows PATH beats python when neither installed nor bundled sibling exists (Windows never uses PATH).
	noSibDir := filepath.Join(base, "no-sib-app")
	if err := os.MkdirAll(noSibDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, noSibDir)
	noSibExe := filepath.Join(noSibDir, exeNameForOS("a4sx-mesh", goos))
	linuxPathBin := filepath.Join(pathDir, "a4sx")
	if err := os.WriteFile(linuxPathBin, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	linuxLookPath := func(name string) (string, error) {
		if name == "a4sx" {
			return linuxPathBin, nil
		}
		return "", errors.New("not found")
	}
	got = findCLIWithPins("", stateDir, filepath.Join(base, "no-install"), "linux", func() (string, error) { return noSibExe, nil }, linuxLookPath, pins)
	if !sameCleanPath(got.Bin, linuxPathBin) || got.CLIOrigin() != CLIOriginPath {
		t.Fatalf("tier 5 (linux) expected PATH %q, got %+v", linuxPathBin, got)
	}
	gotWinNoPath := findCLIWithPins("", stateDir, filepath.Join(base, "no-install"), "windows", func() (string, error) { return noSibExe, nil }, lookPath, pins)
	if gotWinNoPath.CLIOrigin() != CLIOriginNone {
		t.Fatalf("tier 5 (windows) must skip PATH and not fall back to python with complete pins, got %+v", gotWinNoPath)
	}

	// Tier 6: Release builds (complete pins) never fall back to python amdx.py when PATH is nil.
	got = findCLIWithPins("", stateDir, filepath.Join(base, "no-install"), goos, func() (string, error) { return noSibExe, nil }, nil, pins)
	if got.CLIOrigin() != CLIOriginNone {
		t.Fatalf("tier 6 expected origin=none (no Python fallback), got %+v", got)
	}

	// Never uses CWD: even if we chdir into bundleDir (which has valid SHA-256-matched siblings),
	// resolving with exeFn pointing to noSibExe MUST NOT pick bundleDir's sibling!
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(bundleDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	gotNoCWD := findCLIWithPins("", filepath.Join(base, "empty-state"), filepath.Join(base, "no-install"), goos, func() (string, error) { return noSibExe, nil }, nil, pins)
	if gotNoCWD.OK() || gotNoCWD.Bin != "" {
		t.Fatalf("must NEVER resolve bundled sibling from CWD, got %+v", gotNoCWD)
	}

	// Uses initial startup path (simulating InitialDesktopExecPath captured before an in-place rename):
	// renaming appExe after initial capture still resolves siblings from initialExe's directory.
	movedDir := filepath.Join(base, "moved-away")
	if err := os.MkdirAll(movedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	renamedAppExe := filepath.Join(movedDir, filepath.Base(appExe)+".old.0123456789abcdef")
	if err := os.Rename(appExe, renamedAppExe); err != nil {
		t.Fatal(err)
	}
	// InitialDesktopExecPath returns the original startup path (appExe), not renamedAppExe.
	gotInitial := findCLIWithPins("", filepath.Join(base, "empty-state"), filepath.Join(base, "no-install"), goos, func() (string, error) { return appExe, nil }, nil, pins)
	if !sameCleanPath(gotInitial.Bin, sibCLI) || gotInitial.CLIOrigin() != CLIOriginBundled {
		t.Fatalf("expected resolution from initial startup exec path %q, got %+v", sibCLI, gotInitial)
	}
}

func TestBundledSiblingReverifiesBeforeRunOnSizeOrMtimeChange(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	base := t.TempDir()
	appDir := filepath.Join(base, "app")
	appExe, sibCLI, sibProxy, _, pins := createBundledSiblingDir(
		t, appDir, goos,
		[]byte("pinned-a4sx-bytes-v1"),
		[]byte("pinned-proxy-bytes-v1"),
		[]byte("pinned-watchdog-bytes-v1"),
	)

	cli := findCLIWithPins(
		"",
		filepath.Join(base, "empty-state"),
		filepath.Join(base, "no-install"),
		goos,
		func() (string, error) { return appExe, nil },
		nil,
		pins,
	)
	if cli.CLIOrigin() != CLIOriginBundled || !sameCleanPath(cli.Bin, sibCLI) {
		t.Fatalf("expected bundled CLI, got %+v", cli)
	}

	// 1. Unchanged files pass VerifyBeforeRun cleanly.
	if err := cli.VerifyBeforeRun(); err != nil {
		t.Fatalf("VerifyBeforeRun (unchanged) = %v, want nil", err)
	}

	// 2. Touching mtime without changing bytes re-hashes and succeeds.
	future := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(sibCLI, future, future); err != nil {
		t.Fatal(err)
	}
	if err := cli.VerifyBeforeRun(); err != nil {
		t.Fatalf("VerifyBeforeRun (touched mtime, same bytes) = %v, want nil", err)
	}

	// 3. Tampering with sibling a4sx bytes (changing size/mtime) MUST fail closed before Run/exec.
	if err := os.WriteFile(sibCLI, []byte("TAMPERED-EVIL-PAYLOAD-LONGER"), 0o700); err != nil {
		t.Fatal(err)
	}
	logged := catchInternalLog(t)
	if err := cli.VerifyBeforeRun(); !errors.Is(err, ErrBundledCLITampered) {
		t.Fatalf("VerifyBeforeRun (tampered a4sx) = %v, want ErrBundledCLITampered", err)
	} else if err.Error() != MsgBundledCLIMismatch {
		t.Fatalf("a person sees %q, want only what to do: %q", err, MsgBundledCLIMismatch)
	}
	if len(*logged) != 1 || (*logged)[0] != "bundled sibling CLI verification failed: "+MsgBundledCLIMismatch {
		t.Fatalf("logged %q, want the raw text", *logged)
	}
	if _, err := cli.Run(time.Second, "--version"); !errors.Is(err, ErrBundledCLITampered) {
		t.Fatalf("Amdx.Run (tampered a4sx) = %v, want ErrBundledCLITampered", err)
	}
	runner := NewActionRunner(cli)
	if _, err := runner.execDirectWithCLI(context.Background(), cli, []string{"--version"}); !errors.Is(err, ErrBundledCLITampered) {
		t.Fatalf("execDirectWithCLI (tampered a4sx) = %v, want ErrBundledCLITampered", err)
	}
	if _, err := runner.execStreamDirect(context.Background(), []string{"login"}, nil); !errors.Is(err, ErrBundledCLITampered) {
		t.Fatalf("execStreamDirect (tampered a4sx) = %v, want ErrBundledCLITampered", err)
	}
	if res := cli.ResolutionInfo(); res.Warning != MsgBundledCLIMismatch || res.WarningURL != DefaultDownloadPageURL {
		t.Fatalf("expected runtime tamper warning texts-desktop-cli-2, got %+v", res)
	}

	// 4. Restore a4sx, tamper with sibling a4sx-ipc-proxy -> ALSO fails closed!
	if err := os.WriteFile(sibCLI, []byte("pinned-a4sx-bytes-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sibProxy, []byte("TAMPERED-PROXY-PAYLOAD"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.VerifyBeforeRun(); !errors.Is(err, ErrBundledCLITampered) {
		t.Fatalf("VerifyBeforeRun (tampered proxy) = %v, want ErrBundledCLITampered", err)
	}

	// 5. Restore proxy, make appDir world-writable and bump mtime -> fails closed with texts-desktop-cli-1!
	if err := os.WriteFile(sibProxy, []byte("pinned-proxy-bytes-v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	future2 := time.Now().Add(4 * time.Minute)
	if err := os.Chtimes(sibProxy, future2, future2); err != nil {
		t.Fatal(err)
	}
	makeWorldWritableTestDir(t, appDir)
	if err := cli.VerifyBeforeRun(); !errors.Is(err, ErrBundledCLITampered) {
		t.Fatalf("VerifyBeforeRun (world-writable appDir) = %v, want ErrBundledCLITampered", err)
	}
	if res := cli.ResolutionInfo(); res.Warning != MsgBundledCLIUntrustedFolder {
		t.Fatalf("expected runtime untrusted folder warning texts-desktop-cli-1, got %+v", res)
	}
}

func TestBundledSiblingCoexistenceWithInstalledCLI(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	goos := runtime.GOOS
	if goos != "windows" {
		goos = "linux"
	}

	cases := []struct {
		name             string
		installedVersion string
		bundledVersion   string
		runningProxyVer  string
	}{
		{
			name:             "installed_1.0.0_with_bundled_1.0.1",
			installedVersion: "1.0.0",
			bundledVersion:   "1.0.1",
			runningProxyVer:  "1.0.0",
		},
		{
			name:             "installed_1.0.1_with_bundled_1.0.0",
			installedVersion: "1.0.1",
			bundledVersion:   "1.0.0",
			runningProxyVer:  "1.0.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			installDir := filepath.Join(base, "installed")
			installedCLI := createInstalledCLIDir(t, installDir, []byte("installed-a4sx-"+tc.installedVersion))

			bundleDir := filepath.Join(base, "bundle")
			appExe, sibCLI, _, _, pins := createBundledSiblingDir(
				t, bundleDir, goos,
				[]byte("bundled-a4sx-"+tc.bundledVersion),
				[]byte("bundled-proxy-"+tc.bundledVersion),
				[]byte("bundled-watchdog-"+tc.bundledVersion),
			)

			// 1. When both installed CLI and bundled sibling exist, installed CLI wins cleanly with zero
			// sibling warnings (even if installed 1.0.0 is older than packaged 1.0.1); when no installed
			// CLI exists, the bundled sibling wins cleanly.
			cliInstalled := findCLIWithPins(
				"",
				filepath.Join(base, "empty-state"),
				installDir,
				goos,
				func() (string, error) { return appExe, nil },
				nil,
				pins,
			)
			if !sameCleanPath(cliInstalled.Bin, installedCLI) || cliInstalled.CLIOrigin() != CLIOriginInstalled {
				t.Fatalf("expected installed CLI %q to win over bundled sibling, got %+v", installedCLI, cliInstalled)
			}
			if res := cliInstalled.ResolutionInfo(); res.Warning != "" || res.WarningURL != "" || res.Note != "" {
				t.Fatalf("installed CLI must win with zero sibling warnings/notes, got %+v", res)
			}

			cliBundled := findCLIWithPins(
				"",
				filepath.Join(base, "empty-state"),
				filepath.Join(base, "no-install"),
				goos,
				func() (string, error) { return appExe, nil },
				nil,
				pins,
			)
			if !sameCleanPath(cliBundled.Bin, sibCLI) || cliBundled.CLIOrigin() != CLIOriginBundled {
				t.Fatalf("expected bundled sibling %q when no installed CLI exists, got %+v", sibCLI, cliBundled)
			}

			// 2. Live running cell proxy stays untouched during Snapshot + UpdateCheck + HostStatus
			// for BOTH active CLI configurations (installed winning when present, bundled when absent).
			const tok = "tok_coexist_test"
			var proxyHits int
			var proxyMu sync.Mutex
			proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/status" {
					t.Errorf("unexpected non-GET /v1/status request to running cell proxy: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if r.Header.Get("Authorization") != "Bearer "+tok {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				proxyMu.Lock()
				proxyHits++
				proxyMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"cell":           "cell-coexist",
					"mesh_id":        "msh_coexist01",
					"mesh_name":      "CoexistMesh",
					"instance_id":    "ins_coexist01",
					"impl":           "go",
					"version":        tc.runningProxyVer,
					"client_version": tc.runningProxyVer,
					"inbox":          true,
					"mesh":           "up",
					"watchers":       1,
					"bound":          true,
					"watching":       true,
					"links":          1,
				})
			}))
			defer proxySrv.Close()

			a4sxDir := filepath.Join(base, "state")
			claudeDir := filepath.Join(base, "claude")
			if err := os.MkdirAll(claudeDir, 0o700); err != nil {
				t.Fatal(err)
			}
			writeJSONFile(t, filepath.Join(a4sxDir, "attach", "cells", "ins_coexist01.json"), map[string]any{
				"v":           1,
				"pid":         os.Getpid(),
				"port":        serverPort(t, proxySrv),
				"token":       tok,
				"cell":        "cell-coexist",
				"mesh_id":     "msh_coexist01",
				"instance_id": "ins_coexist01",
			})

			// Track every CLI command issued during Snapshot + UpdateCheck + HostStatus.
			var cliCallsMu sync.Mutex
			var cliCalls [][]string
			origSnapJSON := snapshotJSONFn
			origSnapHarnesses := snapshotHarnessesFn
			origSnapWatchdog := snapshotWatchdogFn
			t.Cleanup(func() {
				snapshotJSONFn = origSnapJSON
				snapshotHarnessesFn = origSnapHarnesses
				snapshotWatchdogFn = origSnapWatchdog
			})
			snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo { return nil }
			snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus {
				return WatchdogStatus{Enabled: true, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
			}
			snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
				if !sameCleanPath(a.Bin, installedCLI) {
					t.Errorf("snapshot used CLI %q, want installed CLI %q", a.Bin, installedCLI)
				}
				cliCallsMu.Lock()
				cliCalls = append(cliCalls, append([]string(nil), args...))
				cliCallsMu.Unlock()
				switch {
				case len(args) >= 2 && args[0] == "mesh" && args[1] == "cells":
					return map[string]any{"cells": []any{map[string]any{
						"name": "cell-coexist", "instance_id": "ins_coexist01",
						"local": map[string]any{"state": "running", "pid": os.Getpid()},
					}}}, nil
				case len(args) >= 2 && args[0] == "mesh" && args[1] == "me":
					return map[string]any{"email": "user@example.com"}, nil
				default:
					return map[string]any{}, nil
				}
			}

			snap := TakeInDir(cliInstalled, a4sxDir, claudeDir, proxySrv.Client())
			if snap.CLI == nil || snap.CLI.Source != CLIOriginInstalled || !sameCleanPath(snap.CLI.Path, installedCLI) || snap.CLI.Warning != "" {
				t.Fatalf("Snapshot.CLI = %+v, want installed %q with zero warnings", snap.CLI, installedCLI)
			}
			ps, ok := snap.Proxies["cell-coexist"]
			if !ok || !ps.Reachable || ps.Version != tc.runningProxyVer {
				t.Fatalf("expected existing running proxy (v%s) to remain reachable, got ok=%v ps=%+v", tc.runningProxyVer, ok, ps)
			}

			// Update check + host-status report exact active installed CLI version, origin, and path with zero warnings.
			runner := &ActionRunner{
				CLI:        cliInstalled,
				InstallDir: installDir,
				RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
					cliCallsMu.Lock()
					cliCalls = append(cliCalls, append([]string(nil), args...))
					cliCallsMu.Unlock()
					if len(args) == 1 && args[0] == "--version" {
						return CommandOutput{Stdout: []byte("a4sx version " + tc.installedVersion + "\n")}, nil
					}
					if len(args) >= 1 && args[0] == "host-status" {
						return CommandOutput{Stdout: []byte(`{"orchestrator_running":true,"version":"` + tc.installedVersion + `"}`)}, nil
					}
					return CommandOutput{}, nil
				},
			}
			du := NewDesktopUpdater(func() string { return "0.1.3-beta" }, runner)
			du.GOOS = goos
			du.GOARCH = "amd64"
			du.ExecPathFn = func() (string, error) { return appExe, nil }
			du.CheckFunc = func(ctx context.Context) (DesktopCheckResult, error) {
				return DesktopCheckResult{Available: false, SchemaVersion: 2}, nil
			}
			ust := du.Check(context.Background())
			if ust.CLIVersion != tc.installedVersion || ust.CLIOrigin != CLIOriginInstalled || !sameCleanPath(ust.CLIPath, installedCLI) || ust.CLISiblingWarning != "" {
				t.Fatalf("UpdateState = %+v, want CLIVersion=%q CLIOrigin=%q CLIPath=%q and empty warning", ust, tc.installedVersion, CLIOriginInstalled, installedCLI)
			}
			if res := runner.HostStatus(context.Background()); !res.OK {
				t.Fatalf("HostStatus failed: %+v", res)
			}

			// Assert ZERO mutating CLI calls (no stop, kill, attach, install, update, proxy replacement) occurred!
			cliCallsMu.Lock()
			recorded := append([][]string(nil), cliCalls...)
			cliCallsMu.Unlock()
			for _, argv := range recorded {
				joined := strings.ToLower(strings.Join(argv, " "))
				for _, forbidden := range []string{"stop", "kill", "attach", "install", "update", "replace", "restart"} {
					if strings.Contains(joined, forbidden) {
						t.Fatalf("coexistence violated: unexpected mutating CLI invocation %q", joined)
					}
				}
			}

			// 3. WatchdogManager single-writer invariant: toggling watchdog still delegates strictly to the
			// single canonical manifest-verified installed CLI (never creating a second watchdog/autostart).
			var wdUsedExe string
			var wdArgs [][]string
			wdMgr := &WatchdogManager{
				CLI:         cliInstalled,
				ManifestDir: installDir,
				GOOS:        goos,
				EUIDFn:      func() int { return 501 },
				QueryFn: func(ctx context.Context) WatchdogStatus {
					return WatchdogStatus{Enabled: true, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
				},
				RunCLIFn: func(ctx context.Context, exe string, args []string) (string, error) {
					wdUsedExe = exe
					wdArgs = append(wdArgs, append([]string(nil), args...))
					return "ok\n", nil
				},
			}
			wdSt := wdMgr.Set(context.Background(), true)
			if wdSt.Error != "" || !sameCleanPath(wdUsedExe, installedCLI) {
				t.Fatalf("WatchdogManager.Set must delegate to single manifest-verified CLI %q, got exe=%q st=%+v", installedCLI, wdUsedExe, wdSt)
			}
			if !reflect.DeepEqual(wdArgs, [][]string{{"install", "--autostart", "--yes"}}) {
				t.Fatalf("unexpected watchdog CLI args: %#v", wdArgs)
			}
		})
	}
}

func TestBundledSiblingDarwinTwoPinMode(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	const goos = "darwin"

	makeDarwinDir := func(t *testing.T, cliBytes, proxyBytes []byte) (appDir, appExe, sibCLI string, pins BundledPins) {
		t.Helper()
		appDir = filepath.Join(t.TempDir(), "darwin-bundle-bin")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, appDir)
		appExe = filepath.Join(appDir, "a4sx-mesh")
		sibCLI = filepath.Join(appDir, "a4sx")
		sibProxy := filepath.Join(appDir, "a4sx-ipc-proxy")
		for _, pair := range []struct {
			p string
			b []byte
		}{
			{appExe, []byte("darwin-desktop-binary")},
			{sibCLI, cliBytes},
			{sibProxy, proxyBytes},
		} {
			if err := os.WriteFile(pair.p, pair.b, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		pins = BundledPins{
			CLI:   sha256Hex(cliBytes),
			Proxy: sha256Hex(proxyBytes),
			// Watchdog intentionally empty on darwin (LaunchAgent KeepAlive is used instead).
		}
		return appDir, appExe, sibCLI, pins
	}

	t.Run("resolves_with_cli_and_proxy_pins_only", func(t *testing.T) {
		_, appExe, sibCLI, pins := makeDarwinDir(t, []byte("darwin-a4sx-uni"), []byte("darwin-proxy-uni"))
		base := t.TempDir()
		got := findCLIWithPins(
			"",
			filepath.Join(base, "empty-state"),
			filepath.Join(base, "empty-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if !sameCleanPath(got.Bin, sibCLI) {
			t.Fatalf("findCLIWithPins(darwin 2-pin) Bin = %q, want %q", got.Bin, sibCLI)
		}
		res := got.ResolutionInfo()
		if res.Source != CLIOriginBundled || res.Warning != "" || res.Note != "" {
			t.Fatalf("unexpected ResolutionInfo: %+v", res)
		}
		if err := got.bundled.verifyBeforeRun(); err != nil {
			t.Fatalf("verifyBeforeRun failed on unmodified darwin 2-pin set: %v", err)
		}
	})

	t.Run("missing_proxy_or_wrong_sha_refused", func(t *testing.T) {
		appDir, appExe, _, pins := makeDarwinDir(t, []byte("darwin-a4sx-uni"), []byte("darwin-proxy-uni"))
		if err := os.Remove(filepath.Join(appDir, "a4sx-ipc-proxy")); err != nil {
			t.Fatal(err)
		}
		base := t.TempDir()
		got := findCLIWithPins(
			"",
			filepath.Join(base, "empty-state"),
			filepath.Join(base, "empty-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.OK() || got.ResolutionInfo().Warning != MsgBundledCLIMismatch {
			t.Fatalf("expected mismatch refusal when darwin proxy is missing, got %+v (res=%+v)", got, got.ResolutionInfo())
		}
	})

	t.Run("empty_cli_or_proxy_pin_is_dev_build", func(t *testing.T) {
		_, appExe, _, pins := makeDarwinDir(t, []byte("darwin-a4sx-uni"), []byte("darwin-proxy-uni"))
		pins.Proxy = ""
		base := t.TempDir()
		got := findCLIWithPins(
			"",
			filepath.Join(base, "empty-state"),
			filepath.Join(base, "empty-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.OK() || got.ResolutionInfo().Note != MsgDevBuildBundledSiblingDisabled {
			t.Fatalf("expected dev-build note when darwin proxy pin empty, got %+v (res=%+v)", got, got.ResolutionInfo())
		}
	})

	t.Run("malformed_optional_watchdog_pin_fails_closed", func(t *testing.T) {
		_, appExe, _, pins := makeDarwinDir(t, []byte("darwin-a4sx-uni"), []byte("darwin-proxy-uni"))
		pins.Watchdog = "not-a-valid-sha256"
		base := t.TempDir()
		got := findCLIWithPins(
			"",
			filepath.Join(base, "empty-state"),
			filepath.Join(base, "empty-install"),
			goos,
			func() (string, error) { return appExe, nil },
			nil,
			pins,
		)
		if got.OK() || got.ResolutionInfo().Warning != MsgBundledCLIMismatch {
			t.Fatalf("expected fail-closed mismatch on malformed darwin watchdog pin, got %+v (res=%+v)", got, got.ResolutionInfo())
		}
	})
}

func TestReleaseBuildNeverFallsBackToPython(t *testing.T) {
	t.Setenv("A4SX_CLI_BIN", "")
	base := t.TempDir()
	a4sxDir := filepath.Join(base, "state")
	mcpDir := filepath.Join(a4sxDir, "claude-code-plugin", "a4sx-mesh")
	if err := os.MkdirAll(mcpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pyScript := filepath.Join(base, "amdx.py")
	if err := os.WriteFile(pyScript, []byte("# mock python cli\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mcpJSON := `{"mcpServers":{"a4sx_mesh":{"command":"python","args":["` + filepath.ToSlash(pyScript) + `"]}}}`
	if err := os.WriteFile(filepath.Join(mcpDir, ".mcp.json"), []byte(mcpJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	appDir := filepath.Join(base, "app")
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, appDir)
	appExe := filepath.Join(appDir, exeNameForOS("a4sx-mesh", runtime.GOOS))
	if err := os.WriteFile(appExe, []byte("desktop"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Wrong bundled files so checksum verification fails.
	for _, n := range []string{"a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"} {
		if n == "a4sx-watchdog" && runtime.GOOS == "darwin" {
			continue
		}
		if err := os.WriteFile(filepath.Join(appDir, exeNameForOS(n, runtime.GOOS)), []byte("bad"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	releasePins := BundledPins{
		CLI:      strings.Repeat("a", 64),
		Proxy:    strings.Repeat("b", 64),
		Watchdog: strings.Repeat("c", 64),
	}
	gotRelease := findCLIWithPins(
		"",
		a4sxDir,
		filepath.Join(base, "empty-install"),
		runtime.GOOS,
		func() (string, error) { return appExe, nil },
		nil,
		releasePins,
	)
	if gotRelease.CLIOrigin() != CLIOriginNone || gotRelease.OK() {
		t.Fatalf("release build must never fall back to python, got %+v", gotRelease)
	}
	if gotRelease.SiblingWarning != MsgBundledCLIMismatch {
		t.Fatalf("release build must preserve sibling warning, got %q", gotRelease.SiblingWarning)
	}

	// Development build (empty pins) may still fall back to Python.
	gotDev := findCLIWithPins(
		"",
		a4sxDir,
		filepath.Join(base, "empty-install"),
		runtime.GOOS,
		func() (string, error) { return appExe, nil },
		nil,
		BundledPins{},
	)
	if gotDev.CLIOrigin() != CLIOriginPython || !gotDev.OK() {
		t.Fatalf("dev build should still fall back to python, got %+v", gotDev)
	}
}
