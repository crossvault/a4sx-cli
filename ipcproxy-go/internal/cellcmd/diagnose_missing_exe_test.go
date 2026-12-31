package cellcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestDiagnoseMissingA4sxExe(t *testing.T) {
	const wantMsg = "a4sx.exe is missing. A virus scanner may have removed it. Install it again to connect your chats."

	setupCell := func(t *testing.T) string {
		t.Helper()
		tmp := t.TempDir()
		t.Setenv("XDG_STATE_HOME", tmp)
		t.Setenv("LOCALAPPDATA", tmp)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
		t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
		t.Setenv("A4SX_MESH_SESSION", "")

		const cellName = "diagcell"
		const iid = "ins_DiagMissingExe01"
		const meshID = "msh_0123456789abcdef0123456789abcdef"

		keyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", cellName, "mesh", meshID)
		if err := cli.EnsurePrivateDir(keyDir, cli.StateHome()); err != nil {
			t.Fatalf("EnsurePrivateDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(keyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+iid+`","peers":[]}`), 0o600); err != nil {
			t.Fatalf("write peers.json: %v", err)
		}
		return cellName
	}

	writeManifest := func(t *testing.T, dir string, withExe bool) {
		t.Helper()
		exePath := filepath.Join(dir, "a4sx.exe")
		if withExe {
			if err := os.WriteFile(exePath, []byte("MZ"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		b, err := json.Marshal(map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exePath,
			"files":       []string{exePath},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "install-manifest.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("windows_missing_a4sx_exe_reported_in_json_and_text", func(t *testing.T) {
		cellName := setupCell(t)
		installDir := t.TempDir()
		writeManifest(t, installDir, false)

		origGOOS := diagGOOSFunc
		origDir := diagInstallDirFunc
		t.Cleanup(func() {
			diagGOOSFunc = origGOOS
			diagInstallDirFunc = origDir
		})
		diagGOOSFunc = func() string { return "windows" }
		diagInstallDirFunc = func() (string, error) { return installDir, nil }

		// JSON output
		var jout, jerr bytes.Buffer
		if code, err := Diagnose(cli.Streams{Out: &jout, Err: &jerr}, []string{"--cell", cellName, "--json"}); err != nil || code != 0 {
			t.Fatalf("Diagnose --json failed: code=%d err=%v stderr=%s", code, err, jerr.String())
		}
		var parsed struct {
			Diagnosis struct {
				MissingA4sxExe *struct {
					InstallDir string `json:"install_dir"`
					ExePath    string `json:"exe_path"`
					Message    string `json:"message"`
				} `json:"missing_a4sx_exe"`
			} `json:"diagnosis"`
		}
		if err := json.Unmarshal(jout.Bytes(), &parsed); err != nil {
			t.Fatalf("unmarshal json: %v\nraw:\n%s", err, jout.String())
		}
		if parsed.Diagnosis.MissingA4sxExe == nil {
			t.Fatalf("expected diagnosis.missing_a4sx_exe in JSON, got:\n%s", jout.String())
		}
		if parsed.Diagnosis.MissingA4sxExe.Message != wantMsg {
			t.Fatalf("missing_a4sx_exe.message = %q, want %q", parsed.Diagnosis.MissingA4sxExe.Message, wantMsg)
		}

		// Text output
		var tout, terr bytes.Buffer
		if code, err := Diagnose(cli.Streams{Out: &tout, Err: &terr}, []string{"--cell", cellName}); err != nil || code != 0 {
			t.Fatalf("Diagnose text failed: code=%d err=%v stderr=%s", code, err, terr.String())
		}
		if !strings.Contains(tout.String(), wantMsg) {
			t.Fatalf("Diagnose text output missing notice %q:\n%s", wantMsg, tout.String())
		}
		if strings.Contains(tout.String(), cli.DiagNothingFixText) {
			t.Fatalf("Diagnose text must not say %q when a4sx.exe is missing:\n%s", cli.DiagNothingFixText, tout.String())
		}
	})

	t.Run("windows_present_a4sx_exe_not_reported", func(t *testing.T) {
		cellName := setupCell(t)
		installDir := t.TempDir()
		writeManifest(t, installDir, true)

		origGOOS := diagGOOSFunc
		origDir := diagInstallDirFunc
		t.Cleanup(func() {
			diagGOOSFunc = origGOOS
			diagInstallDirFunc = origDir
		})
		diagGOOSFunc = func() string { return "windows" }
		diagInstallDirFunc = func() (string, error) { return installDir, nil }

		var jout bytes.Buffer
		if code, err := Diagnose(cli.Streams{Out: &jout, Err: &bytes.Buffer{}}, []string{"--cell", cellName, "--json"}); err != nil || code != 0 {
			t.Fatalf("Diagnose --json failed: code=%d err=%v", code, err)
		}
		if strings.Contains(jout.String(), "missing_a4sx_exe") {
			t.Fatalf("did not expect missing_a4sx_exe when a4sx.exe exists:\n%s", jout.String())
		}
	})

	t.Run("never_installed_and_non_windows_not_reported", func(t *testing.T) {
		cellName := setupCell(t)
		installDir := t.TempDir()

		origGOOS := diagGOOSFunc
		origDir := diagInstallDirFunc
		t.Cleanup(func() {
			diagGOOSFunc = origGOOS
			diagInstallDirFunc = origDir
		})

		// Never installed on Windows (no manifest)
		diagGOOSFunc = func() string { return "windows" }
		diagInstallDirFunc = func() (string, error) { return installDir, nil }
		var jout bytes.Buffer
		if code, err := Diagnose(cli.Streams{Out: &jout, Err: &bytes.Buffer{}}, []string{"--cell", cellName, "--json"}); err != nil || code != 0 {
			t.Fatalf("Diagnose --json failed: code=%d err=%v", code, err)
		}
		if strings.Contains(jout.String(), "missing_a4sx_exe") {
			t.Fatalf("did not expect missing_a4sx_exe when never installed:\n%s", jout.String())
		}

		// Non-Windows with missing a4sx.exe
		writeManifest(t, installDir, false)
		diagGOOSFunc = func() string { return "linux" }
		jout.Reset()
		if code, err := Diagnose(cli.Streams{Out: &jout, Err: &bytes.Buffer{}}, []string{"--cell", cellName, "--json"}); err != nil || code != 0 {
			t.Fatalf("Diagnose --json failed: code=%d err=%v", code, err)
		}
		if strings.Contains(jout.String(), "missing_a4sx_exe") {
			t.Fatalf("did not expect missing_a4sx_exe on linux:\n%s", jout.String())
		}
	})
}
