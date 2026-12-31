//go:build windows

package pf

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// W0b condition: the Windows helpers ignore their int arguments and decide from
// the connection or handle alone. Every case is checked with uids that are equal, unequal and the placeholders.
var uidPairs = [][2]int{{-1, -1}, {0, 0}, {-2, -1}, {1000, 1000}, {1000, 1001}}

func TestOwnedPrivateFileDecidesFromTheHandle(t *testing.T) {
	d := filepath.Join(t.TempDir(), "d")
	if err := MkdirPrivate(d); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(d, "k")
	f, err := CreatePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	open := filepath.Join(d, "open")
	if err := os.WriteFile(open, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	me, _ := UserSID()
	sd, _ := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)")
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(open, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	for _, u := range uidPairs {
		fp, _ := os.Open(priv)
		fo, _ := os.Open(open)
		fi, _ := fp.Stat()
		if !OwnedPrivateFile(fp, fi, u[0], 0o077) {
			t.Errorf("uids %v: a private file of ours was refused", u)
		}
		if OwnedPrivateFile(fo, fi, u[0], 0o077) {
			t.Errorf("uids %v: a file Everyone may read was taken as private", u)
		}
		if !OwnedPrivateFile(fo, fi, u[0], 0o022) {
			t.Errorf("uids %v: read for Everyone is no write access (mask 0o022)", u)
		}
		fp.Close()
		fo.Close()
	}
	if OwnedPrivateFile(nil, nil, 0, 0o077) {
		t.Error("no handle must be no")
	}
}

func TestPeerIsUsDecidesFromTheConnection(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Skipf("AF_UNIX not available: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", sock)
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
		}
	}()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, u := range uidPairs {
		if !PeerIsUs(c, u[0], u[1]) {
			t.Errorf("uids %v: our own process as the peer was refused", u)
		}
	}
	if PeerIsUs(nil, 0, 0) {
		t.Error("no connection must be no")
	}
}

func TestIsPrivateOwnedAtAndTheFileInfoHelpers(t *testing.T) {
	d := filepath.Join(t.TempDir(), "p")
	if err := MkdirPrivate(d); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(d)
	if !IsPrivateOwnedAt(d, fi) {
		t.Error("a private folder of ours was refused")
	}
	for _, u := range uidPairs {
		if FileOwnedBy(fi, u[0], 0) || FileOwnedBy(fi, u[0], 0o077) || FileOwnedByOrRoot(fi, u[0]) {
			t.Errorf("uids %v: a bare FileInfo was taken as ours on Windows", u)
		}
	}
}
