package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWave53ReadManifestAndDesktopInstallBoundedNoFollow(t *testing.T) {
	dir := t.TempDir()

	// Oversized manifest and desktop-install files must fail with ErrManifestInvalid.
	big := make([]byte, maxManifestBytes+1)
	mPath := filepath.Join(dir, ManifestFileName)
	if err := os.WriteFile(mPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManifest(mPath); !errors.Is(err, ErrManifestInvalid) {
		t.Errorf("ReadManifest oversized: got %v, want ErrManifestInvalid", err)
	}

	dPath := filepath.Join(dir, DesktopInstallFileName)
	if err := os.WriteFile(dPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDesktopInstall(dPath); !errors.Is(err, ErrManifestInvalid) {
		t.Errorf("ReadDesktopInstall oversized: got %v, want ErrManifestInvalid", err)
	}

	// Trailing garbage must still be rejected.
	if err := os.WriteFile(mPath, []byte(`{"v":1,"install_dir":"x","exe_path":"y"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManifest(mPath); !errors.Is(err, ErrManifestInvalid) {
		t.Errorf("ReadManifest trailing delimiter: got %v, want ErrManifestInvalid", err)
	}
}
