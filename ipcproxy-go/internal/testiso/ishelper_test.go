package testiso

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsHelperRecognisesHelperWithoutPasswdEntry(t *testing.T) {
	orig := realHomeFn
	t.Cleanup(func() { realHomeFn = orig })

	// Helper HOME inside root: must be recognised even if realHomeFn echoes HOME
	// (as CGO_ENABLED=0 os/user.Current does when the UID has no /etc/passwd entry).
	r := t.TempDir()
	if err := os.WriteFile(filepath.Join(r, marker), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	insideHome := filepath.Join(r, "home")
	if err := os.MkdirAll(insideHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", insideHome)
	t.Setenv("USERPROFILE", insideHome)
	realHomeFn = func() string { return insideHome }
	if !isHelper(r) {
		t.Fatalf("isHelper(%q) = false when HOME is inside root and realHomeFn echoed HOME; want true", r)
	}

	// Helper HOME outside root when UID has no user-database entry (realHomeFn == ""):
	outsideHome := t.TempDir()
	t.Setenv("HOME", outsideHome)
	t.Setenv("USERPROFILE", outsideHome)
	realHomeFn = func() string { return "" }
	if !isHelper(r) {
		t.Fatalf("isHelper(%q) = false when UID has no passwd entry (realHome empty); want true", r)
	}

	// Leftover root in user's shell (HOME outside root and matches realHome): must still be rejected.
	realHomeFn = func() string { return outsideHome }
	if isHelper(r) {
		t.Fatalf("isHelper(%q) = true when HOME outside root equals realHome; want false", r)
	}
}
