package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUninstallRemovesHyphenFailedSidecars(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, ExeName())
	if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	failedHyphen := exe + ".failed-a1b2c3d4"
	if err := os.WriteFile(failedHyphen, []byte("old-failed"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		V:          ManifestVersion,
		InstallDir: dir,
		ExePath:    exe,
		Files:      []string{exe},
	}
	if err := WriteManifest(filepath.Join(dir, ManifestFileName), m); err != nil {
		t.Fatal(err)
	}

	_, err := Uninstall(UninstallOptions{
		InstallDir:      dir,
		SkipStopProxies: true,
		AgyHomeDir:      t.TempDir(),
		Reg:             newMemReg(),
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Lstat(failedHyphen); !os.IsNotExist(err) {
		t.Fatalf("expected hyphenated failed sidecar %s to be removed by Uninstall, lstat err=%v", failedHyphen, err)
	}
}
