//go:build linux

package status

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOpenTerminalLinux(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)

	work := t.TempDir()
	exe := filepath.Join(t.TempDir(), "a4sx")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	origDisplay, origLook, origStart := linuxHasDisplay, linuxLookPath, linuxStartTerm
	t.Cleanup(func() {
		linuxHasDisplay, linuxLookPath, linuxStartTerm = origDisplay, origLook, origStart
	})

	// 1. Refused without display.
	linuxHasDisplay = func() bool { return false }
	linuxLookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	linuxStartTerm = func(bin string, args []string) error { t.Fatal("should not start"); return nil }
	if err := OpenTerminal(work, exe, []string{"launch"}); !errors.Is(err, ErrTerminalRefused) || !strings.Contains(err.Error(), "no_display") {
		t.Fatalf("no display: err = %v, want ErrTerminalRefused: no_display", err)
	}

	// 2. Refused for bad dir, non-exec exe, NUL byte, or missing terminal emulator.
	linuxHasDisplay = func() bool { return true }
	if err := OpenTerminal("relative/dir", exe, nil); !errors.Is(err, ErrTerminalRefused) || strings.Contains(err.Error(), "relative/dir") {
		t.Fatalf("relative dir: err = %v", err)
	}
	nonExec := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(nonExec, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := OpenTerminal(work, nonExec, nil); !errors.Is(err, ErrTerminalRefused) || strings.Contains(err.Error(), nonExec) {
		t.Fatalf("non-exec: err = %v", err)
	}
	if err := OpenTerminal(work, exe, []string{"a\x00b"}); !errors.Is(err, ErrTerminalRefused) || strings.Contains(err.Error(), exe) {
		t.Fatalf("nul arg: err = %v", err)
	}
	linuxLookPath = func(string) (string, error) { return "", errors.New("not found") }
	if err := OpenTerminal(work, exe, []string{"launch"}); !errors.Is(err, ErrTerminalRefused) || !strings.Contains(err.Error(), "no_terminal") {
		t.Fatalf("no emulator: err = %v, want ErrTerminalRefused: no_terminal", err)
	}

	// 3. Happy path: picks gnome-terminal, writes private 0700 self-removing script with quoted args.
	linuxLookPath = func(name string) (string, error) {
		if name == "gnome-terminal" {
			return "/usr/bin/gnome-terminal", nil
		}
		return "", errors.New("not found")
	}
	var gotBin string
	var gotArgs []string
	var scriptContent string
	linuxStartTerm = func(bin string, args []string) error {
		gotBin = bin
		gotArgs = slices.Clone(args)
		if len(args) != 2 || args[0] != "--" {
			t.Fatalf("unexpected gnome-terminal args: %q", args)
		}
		fi, err := os.Stat(args[1])
		if err != nil {
			t.Fatalf("stat script: %v", err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("script perm = %o, want 0700", fi.Mode().Perm())
		}
		b, err := os.ReadFile(args[1])
		if err != nil {
			t.Fatalf("read script: %v", err)
		}
		scriptContent = string(b)
		return nil
	}
	if err := OpenTerminal(work, exe, []string{"launch", "--cell", "my'cell"}); err != nil {
		t.Fatalf("OpenTerminal: %v", err)
	}
	if gotBin != "/usr/bin/gnome-terminal" {
		t.Fatalf("bin = %q, want /usr/bin/gnome-terminal", gotBin)
	}
	if !strings.Contains(scriptContent, "cd -- "+shQuoteWordLinux(work)) ||
		!strings.Contains(scriptContent, "exec "+shQuoteWordLinux(exe)+" 'launch' '--cell' "+shQuoteWordLinux("my'cell")) {
		t.Fatalf("unexpected script:\n%s", scriptContent)
	}

	// 4. Start failure cleans up the temporary script.
	var failedScript string
	linuxStartTerm = func(_ string, args []string) error {
		failedScript = args[1]
		return errors.New("boom")
	}
	if err := OpenTerminal(work, exe, []string{"launch"}); err == nil {
		t.Fatal("expected start error")
	}
	if _, err := os.Stat(failedScript); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed script still exists: %v", err)
	}

	// 5. tidyLinuxTerminalFiles removes scripts older than 24h and keeps fresh ones.
	termDir := filepath.Dir(gotArgs[1])
	oldFile := filepath.Join(termDir, "open-old.sh")
	if err := os.WriteFile(oldFile, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ancient := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(oldFile, ancient, ancient); err != nil {
		t.Fatal(err)
	}
	tidyLinuxTerminalFiles(termDir, time.Now())
	if _, err := os.Stat(oldFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old script not tidied: %v", err)
	}
	if _, err := os.Stat(gotArgs[1]); err != nil {
		t.Fatalf("fresh script should stay: %v", err)
	}
}

func TestPickLinuxTerminalModernFedoraAndXDG(t *testing.T) {
	origLook := linuxLookPath
	t.Cleanup(func() { linuxLookPath = origLook })

	cases := []struct {
		available string
		wantBin   string
		wantArgs  []string
	}{
		{"xdg-terminal-exec", "/usr/bin/xdg-terminal-exec", []string{"/tmp/open.sh"}},
		{"ptyxis", "/usr/bin/ptyxis", []string{"--new-window", "--", "/tmp/open.sh"}},
		{"kgx", "/usr/bin/kgx", []string{"--", "/tmp/open.sh"}},
	}
	for _, tc := range cases {
		linuxLookPath = func(name string) (string, error) {
			if name == tc.available {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
		gotBin, gotArgs, ok := pickLinuxTerminal("/tmp/open.sh")
		if !ok || gotBin != tc.wantBin || !slices.Equal(gotArgs, tc.wantArgs) {
			t.Errorf("pickLinuxTerminal(%s) = (%q, %v, %v), want (%q, %v, true)",
				tc.available, gotBin, gotArgs, ok, tc.wantBin, tc.wantArgs)
		}
	}
}
