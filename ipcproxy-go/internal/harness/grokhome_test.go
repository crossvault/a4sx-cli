//go:build !windows

package harness

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The --grok-home check: a private folder of ours, judged on the opened handle; a
// link, a file, a FIFO, group or other bits, and a user that can't be told are all refused.
func TestGrokHomePrivate(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "gh")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if !GrokHomePrivate(home) {
		t.Fatal("a 0700 folder of ours was refused")
	}
	for _, mode := range []os.FileMode{0o750, 0o705, 0o701, 0o770, 0o710} {
		if err := os.Chmod(home, mode); err != nil {
			t.Fatal(err)
		}
		if GrokHomePrivate(home) {
			t.Errorf("mode %o taken", mode)
		}
	}
	_ = os.Chmod(home, 0o700)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if GrokHomePrivate(link) {
		t.Error("a symlink to a private folder taken")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if GrokHomePrivate(file) {
		t.Error("a file taken")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if GrokHomePrivate(fifo) { // and never waited on (O_NONBLOCK)
		t.Error("a FIFO taken")
	}
	if GrokHomePrivate(filepath.Join(dir, "missing")) {
		t.Error("a missing path taken")
	}
	old := pfUid
	defer func() { pfUid = old }()
	pfUid = func() (int, error) { return os.Getuid(), errors.New("no uid") }
	if GrokHomePrivate(home) {
		t.Error("taken although the user can't be told (pf.Uid's error)")
	}
	pfUid = func() (int, error) { return os.Getuid() + 1, nil }
	if GrokHomePrivate(home) {
		t.Error("a folder of another uid taken")
	}
}

// isPrivateEntry (the Codex and ACP socket and key-file check) refuses on pf.Uid's error too.
func TestIsPrivateEntryRefusesOnUidError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(p)
	if !isPrivateEntry(fi) {
		t.Fatal("a 0600 file of ours refused")
	}
	old := pfUid
	defer func() { pfUid = old }()
	pfUid = func() (int, error) { return os.Getuid(), errors.New("no uid") }
	if isPrivateEntry(fi) {
		t.Fatal("taken on pf.Uid's error")
	}
}

// GrokLeaderWhy: leader.sock must be a socket of ours (grok_leader_why's st_uid check), refused on pf.Uid's error.
func TestGrokLeaderWhyOwner(t *testing.T) {
	home := filepath.Join(t.TempDir(), "gh")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if why := GrokLeaderWhy(home); why != "leader_missing" {
		t.Fatalf("no socket: %q", why)
	}
	ln, err := net.Listen("unix", filepath.Join(home, GrokLeaderSock))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if why := GrokLeaderWhy(home); why != "" {
		t.Fatalf("our socket: %q", why)
	}
	old := pfUid
	defer func() { pfUid = old }()
	pfUid = func() (int, error) { return os.Getuid() + 1, nil }
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Fatalf("another uid's socket: %q", why)
	}
	pfUid = func() (int, error) { return os.Getuid(), errors.New("no uid") }
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Fatalf("on pf.Uid's error: %q", why)
	}
}
