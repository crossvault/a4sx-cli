//go:build unix

package pf

import (
	"os"
	"path/filepath"
	"testing"
)

// The helpers are the comparisons the call sites made before W0a, exactly: owner == me and no bit of mask.
func TestOwnedPrivateFileIsTheOldComparison(t *testing.T) {
	me := os.Getuid()
	for _, mode := range []os.FileMode{0o600, 0o400, 0o700, 0o640, 0o604, 0o660, 0o666} {
		p := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // the umask must not decide
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := f.Stat()
		old := FileUid(fi) == me && fi.Mode().Perm()&0o077 == 0
		if got := OwnedPrivateFile(f, fi, me, 0o077); got != old {
			t.Errorf("mode %o: OwnedPrivateFile %v, the old check %v", mode, got, old)
		}
		if OwnedPrivateFile(f, fi, me+1, 0o077) {
			t.Errorf("mode %o: taken for another uid", mode)
		}
		f.Close()
	}
}

func TestPeerIsUsIsTheOldComparison(t *testing.T) {
	if !PeerIsUs(nil, 1000, 1000) || PeerIsUs(nil, 1000, 1001) || PeerIsUs(nil, -1, 1000) {
		t.Error("PeerIsUs is not peerUid == me")
	}
}

func TestIsPrivateOwnedAtIsIsPrivateOwned(t *testing.T) {
	for _, m := range []os.FileMode{0o700, 0o750, 0o755} {
		p, fi := dirWithMode(t, m)
		if IsPrivateOwnedAt(p, fi) != IsPrivateOwned(fi) {
			t.Errorf("mode %o: IsPrivateOwnedAt differs from IsPrivateOwned", m)
		}
	}
}
