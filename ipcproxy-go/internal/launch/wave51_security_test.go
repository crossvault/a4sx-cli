package launch

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestWave51SelfGuardNoticeSeenBoundedAndNoFollow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "local"))

	dir := cli.StateA4sx()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	noticePath := filepath.Join(dir, selfGuardNoticeFile)

	// Valid small file returns true.
	if err := os.WriteFile(noticePath, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("write valid: %v", err)
	}
	if !selfGuardNoticeSeen() {
		t.Fatalf("expected valid notice file to return true")
	}

	// Oversized file (> 1 MiB) must be refused by ReadRegularNoFollow.
	big := append([]byte(`{"v":1,"pad":"`), bytes.Repeat([]byte("x"), 1<<20)...)
	big = append(big, []byte(`"}`)...)
	if err := os.WriteFile(noticePath, big, 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	if selfGuardNoticeSeen() {
		t.Fatalf("expected oversized notice file to return false")
	}

	// Symlink (when OS allows creation) must be refused.
	_ = os.Remove(noticePath)
	realTarget := filepath.Join(home, "real-notice.json")
	if err := os.WriteFile(realTarget, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("write realTarget: %v", err)
	}
	if err := os.Symlink(realTarget, noticePath); err == nil {
		if selfGuardNoticeSeen() {
			t.Fatalf("expected symlinked notice file to return false")
		}
	}
}

func TestWave51TakeNoticeFileBoundedAndNoFollow(t *testing.T) {
	dir := t.TempDir()
	taken := filepath.Join(dir, "msg1.taken")

	// Oversized file (> 1 MiB) must be refused (and unlinked).
	big := append([]byte(`{"text":"hello","pad":"`), bytes.Repeat([]byte("a"), 1<<20)...)
	big = append(big, []byte(`"}`)...)
	if err := os.WriteFile(taken, big, 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	if _, _, msg := takeNoticeFile(filepath.Join(dir, "msg1.json"), taken); msg != "" {
		t.Fatalf("expected empty message for oversized notice file, got %q", msg)
	}
	if _, err := os.Stat(taken); !os.IsNotExist(err) {
		t.Fatalf("expected taken file to be removed, stat err=%v", err)
	}

	// Symlink (when OS allows creation) must not expose target contents.
	target := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(target, []byte(`{"text":"secret notice"}`), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, taken); err == nil {
		if _, _, msg := takeNoticeFile(filepath.Join(dir, "msg1.json"), taken); msg != "" {
			t.Fatalf("expected empty message for symlinked notice file, got %q", msg)
		}
		if got, err := os.ReadFile(target); err != nil || string(got) != `{"text":"secret notice"}` {
			t.Fatalf("symlink target altered or missing: err=%v data=%q", err, string(got))
		}
	}
}

func TestWave51OpenProxyLogDoesNotRotateSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "big-target.log")
	if err := os.WriteFile(target, bytes.Repeat([]byte("z"), ProxyStderrLogMax+16), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "proxy.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	rotated := false
	orig := renameLog
	renameLog = func(oldp, newp string) error {
		rotated = true
		return orig(oldp, newp)
	}
	defer func() { renameLog = orig }()

	f, err := openProxyLog(link)
	if f != nil {
		_ = f.Close()
	}
	if err == nil {
		t.Fatalf("expected openProxyLog to refuse symlink")
	}
	if rotated {
		t.Fatalf("openProxyLog must not rotate a symlink")
	}
}
