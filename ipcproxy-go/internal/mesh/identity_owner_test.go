//go:build !windows

package mesh

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// load() holds key.pem, cert.pem and cert.der to cli/ipc_proxy.py MeshIdentity's check (S_ISREG and
// pf_owned_private with mask 0o077): a regular file owned by this user with no group or other bits, so the
// "must be a regular file of ours with mode 600" text it gives is true. A pf.Uid error refuses.
func TestIdentityLoadChecksOwnerAndMode(t *testing.T) {
	d := t.TempDir()
	if _, err := LoadOrCreateIdentity(d); err != nil {
		t.Fatal(err)
	}
	want := func(p string) string { return fmt.Sprintf(KeyFileNotPrivateText, p) }
	for _, name := range []string{"key.pem", "cert.pem", "cert.der"} {
		p := filepath.Join(d, name)
		for _, m := range []os.FileMode{0o640, 0o604, 0o610, 0o601, 0o660, 0o644} {
			if err := os.Chmod(p, m); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadOrCreateIdentity(d); err == nil || err.Error() != want(p) {
				t.Fatalf("%s mode %o: got %v, want %q", name, m, err, want(p))
			}
		}
		for _, m := range []os.FileMode{0o600, 0o400} { // pf_owned_private(mask=0o077) takes 0400 too
			if err := os.Chmod(p, m); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadOrCreateIdentity(d); err != nil {
				t.Fatalf("%s mode %o refused: %v", name, m, err)
			}
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Another owner: this user's uid as pf sees it is not the files' owner.
	t.Cleanup(func() { selfUid = pf.Uid })
	me, err := pf.Uid()
	if err != nil {
		t.Fatal(err)
	}
	selfUid = func() (int, error) { return me + 1, nil }
	if _, err := LoadOrCreateIdentity(d); err == nil || err.Error() != want(filepath.Join(d, "key.pem")) {
		t.Fatalf("foreign owner: got %v", err)
	}
	// pf can't say who we are (Windows' pf.Uid): refuse, never guess, even when the uid it gives with the error
	// would match (on Windows both pf.Uid and pf.FileUid say -1).
	selfUid = func() (int, error) { return me, pf.ErrAccessUnverified }
	if _, err := LoadOrCreateIdentity(d); err == nil || err.Error() != want(filepath.Join(d, "key.pem")) {
		t.Fatalf("uid error: got %v", err)
	}
	selfUid = pf.Uid

	// A real chown where we can (root): a file of another uid is refused.
	if os.Getuid() == 0 {
		p := filepath.Join(d, "cert.der")
		if err := os.Lchown(p, 65534, -1); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateIdentity(d); err == nil || err.Error() != want(p) {
			t.Fatalf("chowned cert.der: got %v", err)
		}
		if err := os.Lchown(p, 0, -1); err != nil {
			t.Fatal(err)
		}
	}

	// A symlink to a private file of ours is still refused (lstat, as Python).
	real := filepath.Join(d, "cert.pem")
	moved := filepath.Join(d, "cert.pem.real")
	if err := os.Rename(real, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, real); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(d); err == nil || err.Error() != want(real) {
		t.Fatalf("symlinked cert.pem: got %v", err)
	}
}

// F6: a FIFO planted as a key file is refused at once (O_NONBLOCK: the open never waits for a writer), and a
// key.pem that isn't the certificate's key is refused (Python only finds that out when openssl signs).
func TestIdentityLoadRefusesFIFOAndForeignKey(t *testing.T) {
	d := t.TempDir()
	if _, err := LoadOrCreateIdentity(d); err != nil {
		t.Fatal(err)
	}
	der := filepath.Join(d, "cert.der")
	keep, err := os.ReadFile(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(der); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(der, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := LoadOrCreateIdentity(d); done <- err }()
	select {
	case err := <-done:
		if err == nil || err.Error() != fmt.Sprintf(KeyFileNotPrivateText, der) {
			t.Fatalf("FIFO cert.der: got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("load() waits on a FIFO")
	}
	if err := os.Remove(der); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(der, keep, 0o600); err != nil {
		t.Fatal(err)
	}

	// key.pem of another identity (same shape, ours, 0600): not the certificate's key.
	d2 := t.TempDir()
	if _, err := LoadOrCreateIdentity(d2); err != nil {
		t.Fatal(err)
	}
	k2, err := os.ReadFile(filepath.Join(d2, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "key.pem"), k2, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(d); err == nil || err.Error() != KeyCertMismatchText {
		t.Fatalf("foreign key.pem: got %v", err)
	}
}
