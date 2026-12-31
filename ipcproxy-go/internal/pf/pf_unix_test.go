//go:build unix

package pf

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// foreignFI is a stat result of a directory owned by someone else (no root needed to test the owner check).
type foreignFI struct{ os.FileInfo }

func (f foreignFI) Sys() any {
	st := *f.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid = uint32(os.Getuid() + 4242)
	return &st
}

type plainFI struct {
	mode os.FileMode
}

func (plainFI) Name() string        { return "x" }
func (plainFI) Size() int64         { return 0 }
func (f plainFI) Mode() os.FileMode { return f.mode }
func (plainFI) ModTime() time.Time  { return time.Time{} }
func (f plainFI) IsDir() bool       { return f.mode.IsDir() }
func (plainFI) Sys() any            { return nil }

func dirWithMode(t *testing.T, mode os.FileMode) (string, os.FileInfo) {
	t.Helper()
	d := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(d)
	if err != nil {
		t.Fatal(err)
	}
	return d, fi
}

// F3: the POSIX ownership helpers refuse what they must (secure_dirs, pf_owned_private), on Linux and macOS.
func TestCheckSecureDir(t *testing.T) {
	d, fi := dirWithMode(t, 0o700)
	if why := CheckSecureDir(fi, d); why != "" {
		t.Fatalf("our own 0700 dir refused: %s", why)
	}
	d2, fi2 := dirWithMode(t, 0o755)
	if why, want := CheckSecureDir(fi2, d2), fmt.Sprintf("refusing %s: mode 0o755, must be 0o700", d2); why != want {
		t.Fatalf("0755 dir: got %q, want %q", why, want)
	}
	if why, want := CheckSecureDir(foreignFI{fi}, d),
		fmt.Sprintf(DirOwnerUidText, d, os.Getuid()+4242, os.Getuid()); why != want {
		t.Fatalf("foreign dir: got %q, want %q", why, want)
	}
}

func TestIsPrivateOwned(t *testing.T) {
	_, fi := dirWithMode(t, 0o700)
	if !IsPrivateOwned(fi) {
		t.Fatal("our own 0700 dir is private")
	}
	for _, m := range []os.FileMode{0o750, 0o705, 0o770, 0o777} {
		if _, fi := dirWithMode(t, m); IsPrivateOwned(fi) {
			t.Errorf("mode %o taken as private", m)
		}
	}
	if IsPrivateOwned(foreignFI{fi}) {
		t.Error("someone else's 0700 dir taken as ours")
	}
	if IsPrivateOwned(plainFI{mode: 0o600}) {
		t.Error("a file taken as a private dir")
	}
	if FileUid(plainFI{mode: os.ModeDir | 0o700}) != -1 {
		t.Error("a stat result without an owner must never look like ours")
	}
}

func TestUidIsOurs(t *testing.T) {
	if uid, err := Uid(); err != nil || uid != os.Getuid() {
		t.Fatalf("Uid() = %d, %v", uid, err)
	}
}
