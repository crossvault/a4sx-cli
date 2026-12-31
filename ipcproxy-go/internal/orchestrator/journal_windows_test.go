//go:build windows

package orchestrator

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestJournalWindowsJunctionRefusedFailClosed(t *testing.T) {
	installDir, targetExe, _, _, _, _ := setupFakeInstall(t)
	outside := t.TempDir()

	// Create an NTFS directory junction inside installDir (works without admin/SeCreateSymbolicLinkPrivilege).
	juncPrev := filepath.Join(installDir, "junction.prev")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", juncPrev, outside)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}

	if err := RestorePrevExe(installDir, targetExe, juncPrev); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("junction prev: got %v, want ErrSymlinkRefused", err)
	}

	// Junction as installDir itself must also be refused.
	juncDir := filepath.Join(t.TempDir(), "junc-install")
	cmd2 := exec.Command("cmd", "/c", "mklink", "/J", juncDir, installDir)
	if out, err := cmd2.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}
	if err := RestorePrevExe(juncDir, filepath.Join(juncDir, "a4sx.exe"), filepath.Join(juncDir, "a4sx.exe.prev")); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("junction installDir: got %v, want ErrSymlinkRefused", err)
	}
}
