package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDoctorTargetAllowedRefusesSymlinkRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test; Windows junctions are covered by doctor_junction_windows_test.go")
	}
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	sub := filepath.Join(outside, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	linkRoot := filepath.Join(base, "a4sx-root-link")
	if err := os.Symlink(outside, linkRoot); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if doctorTargetAllowed(outside, []string{linkRoot}) {
		t.Fatalf("doctorTargetAllowed must refuse outside directory reached only via symlinked root %q", linkRoot)
	}
	if doctorTargetAllowed(sub, []string{linkRoot}) {
		t.Fatalf("doctorTargetAllowed must refuse subdir %q reached only via symlinked root %q", sub, linkRoot)
	}
}

func TestDoctorTargetAllowedAcceptsRealSubdir(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "a4sx")
	sub := filepath.Join(root, "agents", "alpha")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if !doctorTargetAllowed(sub, []string{root}) {
		t.Fatalf("doctorTargetAllowed should accept real subdir %q inside %q", sub, root)
	}
}

func TestRelWithinOSWindowsCaseInsensitive(t *testing.T) {
	if !relWithinOS("windows", `C:\Users\Alice\.a4sx`, `c:\users\alice\.a4sx\agents\cell1`, true) {
		t.Fatal("expected Windows case-variant subpath to be within base")
	}
	if !relWithinOS("windows", `C:\Users\Alice\.a4sx`, `c:\users\alice\.a4sx`, true) {
		t.Fatal("expected Windows case-variant equal path to be within base when allowEqual=true")
	}
	if relWithinOS("windows", `C:\Users\Alice\.a4sx`, `c:\users\alice\.a4sx`, false) {
		t.Fatal("expected Windows case-variant equal path to be rejected when allowEqual=false")
	}
	if relWithinOS("windows", `C:\Users\Alice\.a4sx`, `c:\users\alice\.a4sx-other\foo`, true) {
		t.Fatal("expected sibling prefix directory to be rejected")
	}
	if relWithinOS("linux", "/home/alice/.a4sx", "/home/Alice/.a4sx/agents", true) {
		t.Fatal("expected POSIX comparison to remain case-sensitive")
	}
}
