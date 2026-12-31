package mcpplugin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestB4ChatGPTWindowsUninstallLegacyOnlyReportsRemoved(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	appData := filepath.Join(tmp, "appdata")
	stateDir := filepath.Join(tmp, "state")
	exe := filepath.Join(tmp, "a4sx.exe")
	if err := os.WriteFile(exe, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(appData, "ChatGPT", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	// Install directly into legacy JSON path (simulating pre-shared Windows install).
	_, err := Install(InstallOpts{
		Target: Target{
			Harness:    HarnessChatGPT,
			ServerName: DefaultServerName,
			ConfigPath: legacyPath,
			StateDir:   stateDir,
			ExePath:    exe,
		},
	})
	if err != nil {
		t.Fatalf("seed legacy install: %v", err)
	}

	winEnv := func(k string) string {
		if k == "APPDATA" {
			return appData
		}
		return ""
	}
	// Uninstall chatgpt on Windows when config.toml does not exist, only legacy mcp.json exists.
	res, err := UninstallHarness(HarnessUninstallOpts{
		Harness:  HarnessChatGPT,
		HomeDir:  home,
		StateDir: stateDir,
		ExePath:  exe,
		GOOS:     "windows",
		Getenv:   winEnv,
	})
	if err != nil {
		t.Fatalf("UninstallHarness failed: %v", err)
	}
	if !res.Removed {
		t.Fatalf("expected Removed=true when legacy mcp.json entry was removed, got %+v", res)
	}
	if res.SharedWithCodex {
		t.Fatalf("expected SharedWithCodex=false when only legacy mcp.json was removed, got %+v", res)
	}
	raw, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "a4sx_mesh") {
		t.Fatalf("legacy mcp.json still contains a4sx_mesh: %s", string(raw))
	}
}

func TestB4ChatGPTWindowsExplicitTOMLNotSharedWithCodex(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	exe := filepath.Join(tmp, "a4sx.exe")
	if err := os.WriteFile(exe, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	customCfg := filepath.Join(tmp, "custom.toml")
	noEnv := func(string) string { return "" }

	res, err := InstallHarness(HarnessInstallOpts{
		Harness:    HarnessChatGPT,
		HomeDir:    home,
		ConfigPath: customCfg,
		StateDir:   stateDir,
		ExePath:    exe,
		GOOS:       "windows",
		Getenv:     noEnv,
	})
	if err != nil {
		t.Fatalf("install custom.toml: %v", err)
	}
	if res.SharedWithCodex {
		t.Fatalf("explicit --config custom.toml must not set SharedWithCodex=true")
	}

	unRes, err := UninstallHarness(HarnessUninstallOpts{
		Harness:    HarnessChatGPT,
		HomeDir:    home,
		ConfigPath: customCfg,
		StateDir:   stateDir,
		ExePath:    exe,
		GOOS:       "windows",
		Getenv:     noEnv,
	})
	if err != nil {
		t.Fatalf("uninstall custom.toml: %v", err)
	}
	if unRes.SharedWithCodex {
		t.Fatalf("explicit --config custom.toml uninstall must not set SharedWithCodex=true")
	}
}

func TestB4ChatGPTWindowsJSONCNotTOML(t *testing.T) {
	if chatGPTTargetIsCodexTOML("windows", `C:\tmp\mcp.jsonc`) {
		t.Fatalf("expected .jsonc config path not to be treated as Codex TOML")
	}
}

func TestB4ChatGPTWindowsUninstallLegacyErrorSurfaced(t *testing.T) {
	t.Run("primary_removed_legacy_kept", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		appData := filepath.Join(tmp, "appdata")
		stateDir := filepath.Join(tmp, "state")
		exe := filepath.Join(tmp, "a4sx.exe")
		if err := os.WriteFile(exe, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
		winEnv := func(k string) string {
			if k == "APPDATA" {
				return appData
			}
			return ""
		}

		// Install into shared Codex config.toml.
		if _, err := InstallHarness(HarnessInstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   winEnv,
		}); err != nil {
			t.Fatalf("install chatgpt: %v", err)
		}

		// Place malformed JSON in legacy ChatGPT mcp.json so cleanup fails.
		legacyPath := filepath.Join(appData, "ChatGPT", "mcp.json")
		if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyPath, []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := UninstallHarness(HarnessUninstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   winEnv,
		})
		if err == nil {
			t.Fatalf("expected error when legacy mcp.json cleanup fails, got res=%+v", res)
		}
		if !errors.Is(err, ErrMalformedConfig) {
			t.Fatalf("expected ErrMalformedConfig wrapped, got %v", err)
		}
		if res.Removed {
			t.Fatalf("expected pre-validation to leave primary Codex config untouched (Removed=false), got %+v", res)
		}
		msg := err.Error()
		if !strings.Contains(msg, "nothing was changed") || !strings.Contains(msg, "kept") || !strings.Contains(msg, "old ChatGPT settings file") {
			t.Fatalf("unexpected error message: %q", msg)
		}
	})

	t.Run("primary_absent_legacy_kept", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		appData := filepath.Join(tmp, "appdata")
		stateDir := filepath.Join(tmp, "state")
		exe := filepath.Join(tmp, "a4sx.exe")
		if err := os.WriteFile(exe, []byte("stub"), 0o700); err != nil {
			t.Fatal(err)
		}
		winEnv := func(k string) string {
			if k == "APPDATA" {
				return appData
			}
			return ""
		}

		legacyPath := filepath.Join(appData, "ChatGPT", "mcp.json")
		if err := os.MkdirAll(filepath.Dir(legacyPath), 0o700); err != nil {
			t.Fatal(err)
		}
		// Foreign a4sx_mesh entry causes Uninstall to refuse without --force.
		foreign := `{"mcpServers":{"a4sx_mesh":{"command":"other-tool","args":["serve"]}}}`
		if err := os.WriteFile(legacyPath, []byte(foreign), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := UninstallHarness(HarnessUninstallOpts{
			Harness:  HarnessChatGPT,
			HomeDir:  home,
			StateDir: stateDir,
			ExePath:  exe,
			GOOS:     "windows",
			Getenv:   winEnv,
		})
		if err == nil {
			t.Fatalf("expected error when legacy mcp.json cleanup fails, got res=%+v", res)
		}
		if !errors.Is(err, ErrForeignEntry) {
			t.Fatalf("expected ErrForeignEntry wrapped, got %v", err)
		}
		if res.Removed {
			t.Fatalf("expected Removed=false, got %+v", res)
		}
		msg := err.Error()
		if !strings.Contains(msg, "kept") || !strings.Contains(msg, "old ChatGPT settings file") {
			t.Fatalf("unexpected error message: %q", msg)
		}
	})
}
