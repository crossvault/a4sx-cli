package install

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWave42_ReadDesktopInstallNoFollowAndBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, DesktopInstallFileName)
	valid := []byte(`{"v":1}`)
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := ReadDesktopInstall(path)
	if err != nil {
		t.Fatalf("valid desktop-install.json failed: %v", err)
	}
	if d.V != DesktopInstallVersion {
		t.Fatalf("got version %d, want %d", d.V, DesktopInstallVersion)
	}

	// Symlink must be refused with ErrUnsafePath.
	link := filepath.Join(dir, "link-"+DesktopInstallFileName)
	if err := os.Symlink(path, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows host: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := ReadDesktopInstall(link); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink read got err=%v, want ErrUnsafePath", err)
	}
}
