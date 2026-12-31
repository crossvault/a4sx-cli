//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDoctorTargetAllowedRejectsJunction(t *testing.T) {
	base := t.TempDir()
	allowedRoot := filepath.Join(base, "allowed")
	realDir := filepath.Join(allowedRoot, "sub")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	junc := filepath.Join(base, "junc")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", junc, realDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })

	if doctorTargetAllowed(junc, []string{allowedRoot}) {
		t.Fatalf("doctorTargetAllowed(%q) = true, want false for NTFS junction", junc)
	}
	if !doctorTargetAllowed(realDir, []string{allowedRoot}) {
		t.Fatalf("doctorTargetAllowed(%q) = false, want true for real subdirectory", realDir)
	}
}
