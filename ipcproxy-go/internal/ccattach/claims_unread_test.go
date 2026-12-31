package ccattach

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A claim's status that is there but can't be read isn't written over.
func TestClaimStatusThatCantBeReadIsKept(t *testing.T) {
	for _, k := range []string{"LOCALAPPDATA", "XDG_STATE_HOME"} {
		t.Setenv(k, t.TempDir())
	}
	doc := cli.Obj{{K: "state", V: "approve_in_browser"}, {K: "verification_url", V: "https://x/#c1"}}
	if ok, err := WriteClaimStatus("s1", doc, ""); !ok || err != nil {
		t.Fatal(ok, err)
	}
	p, _ := ClaimStatusPath("s1")
	before, _ := os.ReadFile(p)
	orig := claimRead
	claimRead = func(p string) (string, error) { return "", &fs.PathError{Op: "open", Path: p, Err: syscall.EIO} }
	for _, only := range []string{"", "approve_in_browser"} {
		if ok, err := WriteClaimStatus("s1", cli.Obj{{K: "poller_pid", V: 7}}, only); ok || err == nil {
			t.Errorf("only %q: written %v, %v", only, ok, err)
		}
	}
	if c, err := ReadClaimStatusSure("s1"); c != nil || err == nil {
		t.Errorf("read: %v, %v", c, err)
	}
	claimRead = orig
	if now, _ := os.ReadFile(p); string(now) != string(before) {
		t.Errorf("the status is now %s", now)
	}
	if ok, err := WriteClaimStatus("s1", cli.Obj{{K: "poller_pid", V: 7}}, "approve_in_browser"); !ok || err != nil {
		t.Error(ok, err)
	}
	if c := ReadClaimStatus("s1"); cli.GetStr(c, "verification_url") != "https://x/#c1" {
		t.Errorf("merged: %v", c)
	}
}

// Dropping waits for a busy file, and says when the status is still there.
func TestDropClaimStatusSaysWhenItStays(t *testing.T) {
	for _, k := range []string{"LOCALAPPDATA", "XDG_STATE_HOME"} {
		t.Setenv(k, t.TempDir())
	}
	if err := DropClaimStatus("none"); err != nil {
		t.Errorf("no status: %v", err)
	}
	if _, err := WriteClaimStatus("s1", cli.Obj{{K: "state", V: "approve_in_browser"}}, ""); err != nil {
		t.Fatal(err)
	}
	orig := claimRemove
	defer func() { claimRemove = orig }()
	claimRemove = func(p string) error { return &fs.PathError{Op: "remove", Path: p, Err: syscall.EIO} }
	if err := DropClaimStatus("s1"); err == nil {
		t.Error("it said the status is gone")
	}
	claimRemove = orig
	if c := ReadClaimStatus("s1"); c != nil { // the file is still there, but its link has ended
		t.Errorf("the link still counts: %v", c)
	}
	if ok, err := WriteClaimStatus("s1", cli.Obj{{K: "poller_pid", V: 7}}, "approve_in_browser"); ok || err != nil {
		t.Errorf("a write for the ended link: %v, %v", ok, err)
	}
	next := cli.Obj{{K: "state", V: "approve_in_browser"}, {K: "verification_url", V: "https://x/#c2"}}
	if _, err := WriteClaimStatus("s1", next, ""); err != nil || cli.GetStr(ReadClaimStatus("s1"), "verification_url") != "https://x/#c2" {
		t.Errorf("a new link doesn't count: %v", err)
	}
	if err := DropClaimStatus("s1"); err != nil {
		t.Error(err)
	}
	if p, _ := ClaimStatusPath("s1"); func() bool { _, err := os.Lstat(p); return !errors.Is(err, fs.ErrNotExist) }() {
		t.Error("the status is still there")
	}
}

// A non-ErrNotExist error while checking the .ended marker returns an error instead of hiding the claim.
func TestReadClaimStatusEndedLstatError(t *testing.T) {
	for _, k := range []string{"LOCALAPPDATA", "XDG_STATE_HOME"} {
		t.Setenv(k, t.TempDir())
	}
	doc := cli.Obj{{K: "state", V: "approve_in_browser"}, {K: "verification_url", V: "https://x/#c1"}}
	if ok, err := WriteClaimStatus("s1", doc, ""); !ok || err != nil {
		t.Fatal(ok, err)
	}
	orig := claimLstat
	defer func() { claimLstat = orig }()
	claimLstat = func(p string) (fs.FileInfo, error) {
		return nil, &fs.PathError{Op: "lstat", Path: p, Err: syscall.EIO}
	}
	if c, err := ReadClaimStatusSure("s1"); c != nil || err == nil {
		t.Errorf("read with ended lstat error: got (%v, %v), want (nil, error)", c, err)
	}
	if ok, err := WriteClaimStatus("s1", cli.Obj{{K: "poller_pid", V: 7}}, "approve_in_browser"); ok || err == nil {
		t.Errorf("write with ended lstat error: got (%v, %v), want (false, error)", ok, err)
	}
}
