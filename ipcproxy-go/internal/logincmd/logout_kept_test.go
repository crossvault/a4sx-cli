package logincmd

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Signing out removes the notes of uploads kept for later (amdx's push-later), with and without a stored sign-in,
// and nothing else.
func TestLogoutRemovesUploadsKeptForLater(t *testing.T) {
	isolate(t)
	d := filepath.Join(cli.StateA4sx(), "push-later")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	note, other := filepath.Join(d, strings.Repeat("a", 32)+".json"), filepath.Join(d, "send.lock")
	for _, p := range []string{note, other} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if rc, err := Logout(cli.Streams{Out: io.Discard, Err: io.Discard}, nil); rc != 0 || err != nil {
		t.Fatalf("logout = %d, %v", rc, err)
	}
	if lexists(note) || !lexists(other) {
		t.Fatalf("note there: %v, lock there: %v", lexists(note), lexists(other))
	}
}

func TestLogoutNeverFollowsALinkedNotesFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a right there")
	}
	home := isolate(t)
	real := filepath.Join(home, "elsewhere")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(real, strings.Repeat("b", 32)+".json")
	if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cli.StateA4sx(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(cli.StateA4sx(), "push-later")); err != nil {
		t.Fatal(err)
	}
	if rc, err := Logout(cli.Streams{Out: io.Discard, Err: io.Discard}, nil); rc != 0 || err != nil {
		t.Fatalf("logout = %d, %v", rc, err)
	}
	if !lexists(f) {
		t.Fatal("removed through a link")
	}
}
