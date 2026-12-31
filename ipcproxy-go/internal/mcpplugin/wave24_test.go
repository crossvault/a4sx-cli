package mcpplugin

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenCodeRejectsForeignEntryWhenManifestExists(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "opencode.json")
	exe := writeFakeExe(t, tmp, "a4sx.exe", "fake-binary-a4sx")
	foreignExe := writeFakeExe(t, tmp, "other-mcp.exe", "fake-binary-other")

	// Install our entry first so a valid manifest exists for cfgPath.
	if _, err := InstallHarness(HarnessInstallOpts{
		Harness:    HarnessOpenCode,
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
	}); err != nil {
		t.Fatalf("initial install: %v", err)
	}

	// Replace our entry with a foreign local server pointing at a different binary.
	foreign := map[string]any{
		"mcp": map[string]any{
			"servers": map[string]any{
				OpenCodeServerName: map[string]any{
					"type":    "local",
					"command": []string{foreignExe, "--serve"},
				},
			},
		},
	}
	rawForeign, err := json.MarshalIndent(foreign, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, rawForeign, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallHarness(HarnessInstallOpts{
		Harness:    HarnessOpenCode,
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
	}); !errors.Is(err, ErrForeignEntry) {
		t.Fatalf("Install over foreign entry: got %v, want ErrForeignEntry", err)
	}

	if _, err := UninstallHarness(HarnessUninstallOpts{
		Harness:    HarnessOpenCode,
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    exe,
	}); !errors.Is(err, ErrForeignEntry) {
		t.Fatalf("Uninstall over foreign entry: got %v, want ErrForeignEntry", err)
	}

	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(rawForeign) {
		t.Fatalf("foreign entry file was modified:\ngot:  %s\nwant: %s", after, rawForeign)
	}
}

func TestOpenCodeAndCodexStatusIgnoreMismatchedManifestConfigPath(t *testing.T) {
	for _, tc := range []struct {
		name     string
		harness  string
		fileA    string
		fileB    string
		contents string
	}{
		{
			name:     "opencode",
			harness:  HarnessOpenCode,
			fileA:    "opencode-a.json",
			fileB:    "opencode-b.json",
			contents: `{"mcp":{"servers":{}}}`,
		},
		{
			name:     "codex",
			harness:  HarnessCodex,
			fileA:    "config-a.toml",
			fileB:    "config-b.toml",
			contents: "# empty\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			stateDir := filepath.Join(tmp, "state")
			cfgDir := filepath.Join(tmp, "cfg")
			if err := os.MkdirAll(cfgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgA := filepath.Join(cfgDir, tc.fileA)
			cfgB := filepath.Join(cfgDir, tc.fileB)
			if err := os.WriteFile(cfgB, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			exe := writeFakeExe(t, tmp, "a4sx.exe", "fake-binary-a4sx")

			if _, err := InstallHarness(HarnessInstallOpts{
				Harness:    tc.harness,
				ConfigPath: cfgA,
				StateDir:   stateDir,
				ExePath:    exe,
			}); err != nil {
				t.Fatalf("install cfgA: %v", err)
			}

			st, err := CheckHarnessStatus(HarnessStatusOpts{
				Harness:    tc.harness,
				ConfigPath: cfgB,
				StateDir:   stateDir,
				ExePath:    exe,
			})
			if err != nil {
				t.Fatalf("status cfgB: %v", err)
			}
			if st.ManifestPresent {
				t.Fatalf("expected ManifestPresent=false for mismatched config path, got true (RecordedExe=%q)", st.RecordedExe)
			}
			if st.RecordedExe != "" || st.ConfigDigestMatches || st.CommandSHA256Matches {
				t.Fatalf("unexpected manifest fields leaked onto cfgB status: %+v", st)
			}
		})
	}
}

func TestRestoreTextConfigChecksConfigPathAndDrift(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgA := filepath.Join(cfgDir, "config-a.toml")
	cfgB := filepath.Join(cfgDir, "config-b.toml")
	origA := "# orig A\n"
	origB := "# orig B\n"
	if err := os.WriteFile(cfgA, []byte(origA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte(origB), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := writeFakeExe(t, tmp, "a4sx.exe", "fake-binary-a4sx")

	res, err := InstallHarness(HarnessInstallOpts{
		Harness:    HarnessCodex,
		ConfigPath: cfgA,
		StateDir:   stateDir,
		ExePath:    exe,
	})
	if err != nil {
		t.Fatalf("install cfgA: %v", err)
	}
	if res.BackupPath == "" {
		t.Fatal("expected backup path")
	}

	// 1. Restore against a different config file in the same directory must fail closed.
	if _, err := UninstallHarness(HarnessUninstallOpts{
		Harness:    HarnessCodex,
		ConfigPath: cfgB,
		StateDir:   stateDir,
		ExePath:    exe,
		Restore:    true,
	}); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("restore mismatched cfgB: got %v, want ErrNoBackup", err)
	}
	if gotB, err := os.ReadFile(cfgB); err != nil || string(gotB) != origB {
		t.Fatalf("cfgB was modified: got %q, err %v", gotB, err)
	}

	// 2. Restore when cfgA was deleted without Force must fail closed with ErrDriftDetected.
	if err := os.Remove(cfgA); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallHarness(HarnessUninstallOpts{
		Harness:    HarnessCodex,
		ConfigPath: cfgA,
		StateDir:   stateDir,
		ExePath:    exe,
		Restore:    true,
	}); !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("restore deleted cfgA: got %v, want ErrDriftDetected", err)
	}
	if _, err := os.Stat(cfgA); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected deleted cfgA to remain absent, stat err=%v", err)
	}

	// 3. Restore when manifest ConfigSHA256 is empty without Force must fail closed with ErrDriftDetected.
	if err := os.WriteFile(cfgA, []byte(origA), 0o600); err != nil {
		t.Fatal(err)
	}
	m, _, ok, err := ReadManifest(stateDir, HarnessCodex)
	if err != nil || !ok {
		t.Fatalf("ReadManifest: ok=%v err=%v", ok, err)
	}
	m.ConfigSHA256 = ""
	if _, err := WriteManifest(stateDir, HarnessCodex, *m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	if _, err := UninstallHarness(HarnessUninstallOpts{
		Harness:    HarnessCodex,
		ConfigPath: cfgA,
		StateDir:   stateDir,
		ExePath:    exe,
		Restore:    true,
	}); !errors.Is(err, ErrDriftDetected) {
		t.Fatalf("restore with empty ConfigSHA256: got %v, want ErrDriftDetected", err)
	}
}
