package status

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// stubTerminal runs the start file as Terminal's shell would, without a window.
func stubTerminal(t *testing.T, fail error) (files *[]string) {
	t.Helper()
	old := openInTerminal
	t.Cleanup(func() { openInTerminal = old })
	files = &[]string{}
	openInTerminal = func(file string) error {
		*files = append(*files, file)
		fi, err := os.Stat(file)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("the start file: %v %v", fi, err)
		}
		if fail != nil {
			return fail
		}
		cmd := exec.Command(file)
		cmd.Dir = "/"
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("the start file: %v %s", err, out)
		}
		return nil
	}
	return files
}

func TestOpenTerminalRunsTheProgramInTheFolder(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	files := stubTerminal(t, nil)
	for _, name := range []string{"plain", "with space", "Büro & Co", "it's $HOME `id` \"x\"", "-n", "two\nlines", `back\slash`} {
		root := t.TempDir()
		dir, exe, report := filepath.Join(root, name), filepath.Join(root, "a4sx "+name), filepath.Join(root, "report")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe, []byte("#!/bin/sh\npwd -P > "+shQuoteWord(report)+"\nfor a in \"$@\"; do printf '[%s]' \"$a\"; done >> "+shQuoteWord(report)+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := OpenTerminal(dir, exe, []string{"launch", "--cell", name, ""}); err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(report)
		if want := real + "\n[launch][--cell][" + name + "][]"; string(got) != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
	for _, f := range *files {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("%s is still there", f)
		}
	}
}

func TestOpenTerminalRefusesAndLeavesNothing(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	files := stubTerminal(t, errors.New("no Terminal"))
	dir := t.TempDir()
	plain := filepath.Join(dir, "text")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{filepath.Join(dir, "gone"), "/bin/ls", ""}, {plain, "/bin/ls", ""}, {".", "/bin/ls", ""},
		{dir, plain, ""}, {dir, dir, ""}, {dir, "ls", ""}, {dir, "/bin/ls", "a\x00b"}} {
		err := OpenTerminal(c[0], c[1], []string{c[2]})
		if !errors.Is(err, ErrTerminalRefused) {
			t.Errorf("%q: %v", c, err)
		}
		if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), plain) || strings.Contains(err.Error(), "/bin/ls") {
			t.Errorf("%q: leaked path in error %q", c, err.Error())
		}
	}
	if err := OpenTerminal(filepath.Join(dir, "gone"), "/bin/ls", nil); err == nil || !strings.Contains(err.Error(), "no_folder") {
		t.Errorf("missing folder error = %v, want no_folder", err)
	}
	if err := OpenTerminal(dir, plain, nil); err == nil || !strings.Contains(err.Error(), "no_target") {
		t.Errorf("non-exec target error = %v, want no_target", err)
	}
	if len(*files) != 0 {
		t.Errorf("opened %v", *files)
	}
	if err := OpenTerminal(dir, "/bin/ls", nil); err == nil || !strings.Contains(err.Error(), "no Terminal") {
		t.Errorf("a failure of macOS: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(cli.StateA4sx(), "terminal", "*")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

func TestTerminalFilesNobodyRanAreRemovedAfterADay(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old, young, other := put("open-a.command", 25*time.Hour), put("open-b.command", time.Hour), put("mine.command", 48*time.Hour)
	tidyTerminalFiles(dir, time.Now())
	for p, want := range map[string]bool{old: false, young: true, other: true} {
		if _, err := os.Lstat(p); (err == nil) != want {
			t.Errorf("%s there: %v", p, err == nil)
		}
	}
}

func TestTheRealTerminalStaysClosedInTests(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a test could open Terminal")
		}
	}()
	_ = openInTerminal("/nonexistent")
}
