//go:build windows

package pf

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestUserSIDIsThisProcesss(t *testing.T) {
	me, err := UserSID()
	if err != nil || len(me) < 6 || me[:4] != "S-1-" {
		t.Fatalf("UserSID: %q %v", me, err)
	}
	got, err := ProcSID(os.Getpid())
	if err != nil || got != me {
		t.Fatalf("ProcSID(self) = %q %v, want %q", got, err, me)
	}
	if _, err := ProcSID(0); err == nil {
		t.Fatal("ProcSID(0) must fail")
	}
}

func TestMkdirPrivateIsPrivate(t *testing.T) {
	base := t.TempDir()
	d := filepath.Join(base, "a", "b", "c")
	if err := MkdirAllPrivate(d); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(base, "a"), filepath.Join(base, "a", "b"), d} {
		if !OwnedPrivatePath(p, 0o077) {
			t.Errorf("%s: not private after MkdirAllPrivate", p)
		}
	}
	if err := MkdirPrivate(d); !errors.Is(err, os.ErrExist) {
		t.Errorf("MkdirPrivate on an existing folder: %v, want ErrExist", err)
	}
	f, err := CreatePrivate(filepath.Join(d, "x.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("{}"))
	f.Close()
	if !OwnedPrivatePath(filepath.Join(d, "x.json"), 0o077) {
		t.Error("CreatePrivate's file is not private")
	}
	if _, err := CreatePrivate(filepath.Join(d, "x.json")); !errors.Is(err, os.ErrExist) {
		t.Errorf("CreatePrivate over an existing file: %v, want ErrExist", err)
	}
}

func TestEveryoneACEIsNotPrivate(t *testing.T) {
	me, _ := UserSID()
	d := filepath.Join(t.TempDir(), "open")
	if err := MkdirPrivate(d); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if OwnedPrivatePath(d, 0o077) {
		t.Error("a folder Everyone may read must not be private")
	}
	if !OwnedPrivatePath(d, 0o022) {
		t.Error("read for Everyone is no write access: private for the write-only check")
	}
	if err := MakePrivate(d, true); err != nil {
		t.Fatal(err)
	}
	if !OwnedPrivatePath(d, 0o077) {
		t.Error("MakePrivate did not make it private")
	}
}

func TestTempDirDefaultACL(t *testing.T) {
	// %TEMP% below the profile normally inherits the user's private ACL; whatever it is, ReadACL must read it
	owner, aces, null, err := ReadACL(t.TempDir())
	if err != nil || owner == "" || null || len(aces) == 0 {
		t.Fatalf("ReadACL(temp): owner=%q aces=%d null=%v err=%v", owner, len(aces), null, err)
	}
}
