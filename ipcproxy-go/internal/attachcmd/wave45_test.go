//go:build windows

package attachcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func makeJunction(t *testing.T, link, target string) {
	t.Helper()
	cmd := exec.Command("cmd", "/c", "mklink", "/J", link, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func TestWave45KeyLinkRefusalRejectsJunction(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(tmp, "junc")
	makeJunction(t, junc, target)

	if msg := keyLinkRefusal(junc); msg == "" {
		t.Fatalf("expected keyLinkRefusal to reject Windows junction %q, got empty refusal", junc)
	}

	reg := filepath.Join(tmp, "plain.key")
	if err := os.WriteFile(reg, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := keyLinkRefusal(reg); msg != "" {
		t.Fatalf("expected regular file to pass keyLinkRefusal, got %q", msg)
	}
}

func TestWave45IsSafeTargetConfigDirRejectsJunction(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(tmp, "junc")
	makeJunction(t, junc, target)

	if _, ok := isSafeTargetConfigDir(junc); ok {
		t.Fatalf("expected isSafeTargetConfigDir to reject Windows junction %q", junc)
	}
	if got, ok := isSafeTargetConfigDir(target); !ok || got != target {
		t.Fatalf("expected real directory %q to pass, got (%q, %v)", target, got, ok)
	}
}
