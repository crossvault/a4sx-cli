//go:build windows

package logincmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWave55CopyEntryRawRefusesWindowsJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(base, "junc")
	out, err := exec.Command("cmd", "/c", "mklink", "/J", junc, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })

	dst := filepath.Join(base, "dst")
	if err := copyEntryRaw(junc, dst); err == nil {
		t.Fatalf("expected copyEntryRaw to refuse Windows junction %s", junc)
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatalf("expected dst not to be created when refusing junction, err=%v", err)
	}
}

func TestWave55FixModesSkipsWindowsJunction(t *testing.T) {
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

	if err := fixModes(junc); err != nil {
		t.Fatalf("fixModes on junction returned error: %v", err)
	}
}
