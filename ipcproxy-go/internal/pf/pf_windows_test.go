//go:build windows

package pf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// W0b: every Windows SID/ACL access check fails closed on anything it can't read.
func TestWindowsAccessChecksFailClosed(t *testing.T) {
	if uid, err := Uid(); err != nil || uid != winSelfUid {
		t.Fatalf("Uid() = %d, %v", uid, err)
	}
	if _, _, err := PeerCred(nil); err == nil {
		t.Fatal("PeerCred(nil) must fail")
	}
	d := t.TempDir()
	fi, err := os.Lstat(d)
	if err != nil {
		t.Fatal(err)
	}
	if IsPrivateOwned(fi) {
		t.Fatal("IsPrivateOwned has no path on Windows: it must say no (IsPrivateOwnedAt decides)")
	}
	if FileUid(fi) != winFileUid {
		t.Fatal("FileUid must never look like a real owner")
	}
	t.Setenv("LOCALAPPDATA", d)
	reg, base := DefaultRegistry("isl")
	if base != filepath.Join(d, "a4sx-run") || reg != filepath.Join(base, "a4sx-mesh", "isl") {
		t.Fatalf("DefaultRegistry = %q, %q", reg, base)
	}
	if _, err := os.Lstat(base); !os.IsNotExist(err) {
		t.Fatalf("DefaultRegistry created %s (err %v)", base, err)
	}
}

// The placeholder ints Windows hands out are pairwise different, so no
// raw comparison (FileUid(fi) == uid, peerUid == me) can come out true by accident.
func TestUidPlaceholdersDiffer(t *testing.T) {
	self, _ := Uid()
	_, peer, _ := PeerCred(nil)
	file := FileUid(nil)
	if self == file || self == peer || peer == file {
		t.Fatalf("placeholders collide: Uid %d, PeerCred %d, FileUid %d", self, peer, file)
	}
	if self >= 0 || peer >= 0 || file >= 0 {
		t.Fatalf("a placeholder looks like a real uid: %d %d %d", self, peer, file)
	}
}

func TestCheckSecureDirOnWindows(t *testing.T) {
	base := t.TempDir()
	priv := filepath.Join(base, "priv")
	if err := MkdirPrivate(priv); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(priv)
	if why := CheckSecureDir(fi, priv); why != "" {
		t.Fatalf("a private dir of ours was refused: %s", why)
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	me, _ := UserSID()
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + me + ")(A;OICI;FR;;;WD)")
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(open, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	fi, _ = os.Lstat(open)
	if why := CheckSecureDir(fi, open); !strings.Contains(why, "not private to us") {
		t.Fatalf("a dir Everyone may read: %q", why)
	}
	if why := SettleOwnDir(open); !strings.Contains(why, "not a private directory of ours") {
		t.Fatalf("SettleOwnDir on a dir Everyone may read: %q", why)
	}
	if why := SettleOwnDir(priv); why != "" {
		t.Fatalf("SettleOwnDir on a private dir: %q", why)
	}
	f := filepath.Join(base, "file")
	_ = os.WriteFile(f, nil, 0o600)
	ffi, _ := os.Lstat(f)
	if why := CheckSecureDir(ffi, f); !strings.Contains(why, "not a real directory") {
		t.Fatalf("a file: %q", why)
	}
}
