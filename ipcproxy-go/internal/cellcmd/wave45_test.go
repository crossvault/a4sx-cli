//go:build windows

package cellcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func TestWave45MissingInstalledCLIDiagReparseAndBoundedRead(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real-install")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	juncDir := filepath.Join(tmp, "junc-install")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncDir, realDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(juncDir) })

	writeManifest := func(dir string) {
		t.Helper()
		m := diagInstallManifest{
			V:          install.ManifestVersion,
			InstallDir: dir,
			ExePath:    filepath.Join(dir, "a4sx.exe"),
			Files:      []string{"a4sx.exe"},
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, install.ManifestFileName), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origGOOS := diagGOOSFunc
	origDir := diagInstallDirFunc
	t.Cleanup(func() {
		diagGOOSFunc = origGOOS
		diagInstallDirFunc = origDir
	})
	diagGOOSFunc = func() string { return "windows" }

	// Junction install dir must be ignored.
	writeManifest(juncDir)
	diagInstallDirFunc = func() (string, error) { return juncDir, nil }
	if got := missingInstalledCLIDiag(); got != nil {
		t.Fatalf("expected junction install dir to be rejected, got %v", got)
	}

	// Regular install dir with valid manifest and missing exe is reported.
	writeManifest(realDir)
	diagInstallDirFunc = func() (string, error) { return realDir, nil }
	if got := missingInstalledCLIDiag(); got == nil {
		t.Fatalf("expected missing a4sx.exe diagnostic for regular install dir")
	}

	// Oversized manifest (> 1 MiB) is rejected via bounded openRegular read.
	big := bytes.Repeat([]byte(" "), (1<<20)+10)
	if err := os.WriteFile(filepath.Join(realDir, install.ManifestFileName), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := missingInstalledCLIDiag(); got != nil {
		t.Fatalf("expected oversized manifest to be rejected, got %v", got)
	}
}
