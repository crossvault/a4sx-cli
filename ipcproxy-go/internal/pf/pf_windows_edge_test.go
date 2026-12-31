//go:build windows

package pf

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsPIDEdgeCasesAndSelfQuery(t *testing.T) {
	self := os.Getpid()
	badPIDs := []int{0, -1, -self, 0x7fffffff, math.MaxInt, (1 << 32) + self}
	for _, pid := range badPIDs {
		if _, err := ProcStart(pid); err == nil {
			t.Errorf("ProcStart(%d) = nil err, want error", pid)
		}
		if _, err := PPid(pid); err == nil {
			t.Errorf("PPid(%d) = nil err, want error", pid)
		}
		if _, err := ExePath(pid); err == nil {
			t.Errorf("ExePath(%d) = nil err, want error", pid)
		}
		if IsSelfOrDescendant(pid, self) {
			t.Errorf("IsSelfOrDescendant(%d, %d) = true, want false", pid, self)
		}
		if IsSelfOrDescendant(pid, pid) {
			t.Errorf("IsSelfOrDescendant(%d, %d) = true, want false", pid, pid)
		}
	}
	if start, err := ProcStart(self); err != nil || start == "" {
		t.Errorf("ProcStart(self) = %q, %v", start, err)
	}
	if ppid, err := PPid(self); err != nil || ppid <= 0 {
		t.Errorf("PPid(self) = %d, %v", ppid, err)
	}
	if exe, err := ExePath(self); err != nil || exe == "" {
		t.Errorf("ExePath(self) = %q, %v", exe, err)
	}
	if !IsSelfOrDescendant(self, self) {
		t.Errorf("IsSelfOrDescendant(self, self) = false, want true")
	}
	if IsSelfOrDescendant(self, 0) {
		t.Errorf("IsSelfOrDescendant(self, 0) = true, want false")
	}
}

func TestWindowsNilGuards(t *testing.T) {
	if got := InoOf(nil); got != 0 {
		t.Errorf("InoOf(nil) = %d, want 0", got)
	}
	if got := Ino(nil); got != 0 {
		t.Errorf("Ino(nil) = %d, want 0", got)
	}
	if why := CheckSecureDir(nil, `C:\nonexistent`); why == "" {
		t.Errorf("CheckSecureDir(nil) = empty, want refusal")
	}
	Terminate(nil) // must not panic
}

func TestOpenNoFollowAndRegularReadEdgeCases(t *testing.T) {
	if f, err := OpenNoFollow("", os.O_RDONLY, 0); err == nil {
		_ = f.Close()
		t.Errorf("OpenNoFollow(\"\") succeeded")
	}
	if f, err := OpenNoFollow("bad\x00name", os.O_RDONLY, 0); err == nil {
		_ = f.Close()
		t.Errorf("OpenNoFollow(NUL) succeeded")
	}

	dir := filepath.Join(t.TempDir(), "O'Connor Jörg Müller 田中太郎")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenNoFollow(dir, os.O_RDONLY, 0); err == nil {
		_ = f.Close()
		t.Errorf("OpenNoFollow(dir) succeeded")
	}
	if f, err := OpenRegularRead(dir); err == nil {
		_ = f.Close()
		t.Errorf("OpenRegularRead(dir) succeeded")
	}

	p := filepath.Join(dir, "note's Jörg 田中.txt")
	f, err := OpenNoFollow(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatalf("OpenNoFollow(create Unicode): %v", err)
	}
	if _, err := f.WriteString("hello"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// O_RDONLY | O_TRUNC must fail and leave contents intact.
	if rf, err := OpenNoFollow(p, os.O_RDONLY|os.O_TRUNC, 0); err == nil {
		_ = rf.Close()
		t.Errorf("OpenNoFollow(O_RDONLY|O_TRUNC) succeeded")
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "hello" {
		t.Fatalf("after failed O_RDONLY|O_TRUNC: %q, %v", got, err)
	}
	// OpenRegularRead succeeds on Unicode regular file.
	rf, err := OpenRegularRead(p)
	if err != nil {
		t.Fatalf("OpenRegularRead(Unicode): %v", err)
	}
	_ = rf.Close()
}

func TestRotateFileMissingSourcePreservesDestAndUnicode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "O'Connor Jörg Müller 田中太郎")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.log")
	dst := filepath.Join(dir, "keep.log.1")
	if err := os.WriteFile(dst, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RotateFile(missing, dst); err == nil {
		t.Fatal("RotateFile(missing, dst) succeeded, want error")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "precious" {
		t.Fatalf("RotateFile(missing, dst) clobbered dst: %q, %v", got, err)
	}

	src := filepath.Join(dir, "app.log")
	if err := os.WriteFile(src, []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RotateFile(src, dst); err != nil {
		t.Fatalf("RotateFile(Unicode): %v", err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "rotated" {
		t.Fatalf("dst after RotateFile = %q, %v", got, err)
	}
}

func TestDefaultRegistryFallbacks(t *testing.T) {
	t.Setenv("LOCALAPPDATA", "")
	t.Setenv("USERPROFILE", `C:\Users\O'Connor Jörg 田中`)
	reg, base := DefaultRegistry("isl-test")
	wantBase := `C:\Users\O'Connor Jörg 田中\AppData\Local\a4sx-run`
	if base != wantBase || reg != filepath.Join(wantBase, "a4sx-mesh", "isl-test") {
		t.Fatalf("DefaultRegistry(USERPROFILE) = %q, %q", reg, base)
	}
	t.Setenv("USERPROFILE", "")
	t.Setenv("HOMEDRIVE", "C:")
	t.Setenv("HOMEPATH", `\Users\Fallback`)
	_, base = DefaultRegistry("isl-test")
	if base != `C:\Users\Fallback\AppData\Local\a4sx-run` {
		t.Fatalf("DefaultRegistry(HOMEDRIVE+HOMEPATH) base = %q", base)
	}
}
