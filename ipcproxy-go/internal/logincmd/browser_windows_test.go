//go:build windows

package logincmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// #3379 review 4: the shell's default browser is explorer.exe with the page's path, started out of any job this
// a4sx runs in (CREATE_BREAKAWAY_FROM_JOB), so a kill-on-close job never closes a browser it started.
func TestWindowsDefaultBrowserBreaksAwayFromTheJob(t *testing.T) {
	parent := pageHome(t)
	withGOOS(t, "windows")
	t.Setenv("BROWSER", "")
	var got *exec.Cmd
	old := startCmd
	startCmd = func(c *exec.Cmd) error { got = c; return nil }
	defer func() { startCmd = old }()
	ok, done := browserOpen(loginURL)
	defer done()
	if !ok || got == nil {
		t.Fatal("not opened")
	}
	if !strings.EqualFold(filepath.Base(got.Args[0]), "explorer.exe") || len(got.Args) != 2 ||
		!strings.HasPrefix(got.Args[1], parent) || strings.Contains(got.Args[1], loginCode) {
		t.Fatalf("argv %q", got.Args)
	}
	if got.SysProcAttr == nil || got.SysProcAttr.CreationFlags&createBreakawayFromJob == 0 {
		t.Fatalf("no breakaway: %+v", got.SysProcAttr)
	}
}

// #3379 review 2: the sweep skips a Windows junction named like a login folder (only the exact directory type
// counts); what it points at stays untouched.
func TestLoginPageSweepSkipsAJunction(t *testing.T) {
	parent := pageHome(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	page := filepath.Join(target, loginPageName)
	_ = os.WriteFile(page, []byte("keep"), 0o600)
	j := filepath.Join(parent, loginPagePrefix+"6666666666666666")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	defer os.Remove(j)
	old := time.Now().Add(-loginPageStale - time.Hour)
	_ = os.Chtimes(j, old, old)
	sweepLoginPages(parent)
	if b, err := os.ReadFile(page); err != nil || string(b) != "keep" {
		t.Fatalf("the sweep went through a junction: %v", err)
	}
}

// #3379: a reparse point is refused by its attribute (FILE_ATTRIBUTE_REPARSE_POINT), whatever type Go reports.
func TestAReparsePointIsKnownByItsAttribute(t *testing.T) {
	base := t.TempDir()
	plain := filepath.Join(base, "plain")
	target := filepath.Join(base, "target")
	_ = os.Mkdir(plain, 0o700)
	_ = os.Mkdir(target, 0o700)
	j := filepath.Join(base, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	defer os.Remove(j)
	for path, want := range map[string]bool{plain: false, j: true} {
		fi, err := os.Lstat(path)
		if err != nil || isReparse(fi) != want {
			t.Fatalf("%s: reparse=%v want %v (%v)", path, err == nil && isReparse(fi), want, err)
		}
	}
}

// #3370 N7: the console window closing (Go's SIGTERM on Windows) ends the login like Ctrl-C, so the page goes.
func TestConsoleCloseIsSubscribedOnWindows(t *testing.T) {
	got := loginSignals()
	if len(got) != 2 || got[0] != os.Interrupt || got[1] != syscall.SIGTERM {
		t.Fatalf("signals %v", got)
	}
}
