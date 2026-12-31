package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunningInstallDir(t *testing.T) {
	root := t.TempDir()
	dir, bare := filepath.Join(root, "own", "a4sx"), filepath.Join(root, "bare")
	for _, d := range []string{dir, bare} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, ExeName()), []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(dir, ExeName())
	if err := WriteManifest(filepath.Join(dir, ManifestFileName), &Manifest{V: ManifestVersion, InstallDir: dir, ExePath: exe, Files: []string{exe}}); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := RunningInstallDir(exe); got != real {
		t.Errorf("got %q, want %q", got, real)
	}
	if canCreateTestSymlink(t) {
		link := filepath.Join(root, "link")
		if err := os.Symlink(exe, link); err != nil {
			t.Fatal(err)
		}
		if got := RunningInstallDir(link); got != real {
			t.Errorf("through a link: %q, want %q", got, real)
		}
	}
	for _, no := range []string{filepath.Join(bare, ExeName()), "", filepath.Join(root, "no")} {
		if got := RunningInstallDir(no); got != "" {
			t.Errorf("%q: %q", no, got)
		}
	}
}
