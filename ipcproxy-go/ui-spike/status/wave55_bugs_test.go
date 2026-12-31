//go:build windows

package status

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWave55VerifyFileSHA256RefusesJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(base, "junc")
	out, err := exec.Command("cmd", "/c", "mklink", "/J", junc, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })

	// Valid 64-hex digest format; must still fail because path is a junction/directory.
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if verifyFileSHA256(junc, want) {
		t.Fatalf("expected verifyFileSHA256 to refuse junction %s", junc)
	}
}

func TestWave55CheckInstalledNativeCLIRefusesJunctionManifest(t *testing.T) {
	base := t.TempDir()
	installDir := filepath.Join(base, "install")
	target := filepath.Join(base, "target")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(installDir, installManifestFileName)
	out, err := exec.Command("cmd", "/c", "mklink", "/J", junc, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })

	if exe, ok, missing := CheckInstalledNativeCLI(installDir); ok || missing || exe != "" {
		t.Fatalf("expected refusal for junction manifest, got exe=%q ok=%v missing=%v", exe, ok, missing)
	}
	if n := ReadMissingCLINoticeForAppDir(installDir, base, "windows"); n != nil {
		t.Fatalf("expected nil MissingCLINotice for junction manifest, got %+v", n)
	}
}
