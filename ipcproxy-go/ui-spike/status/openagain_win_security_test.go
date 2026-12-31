//go:build windows

package status

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func TestOpenAgainWinTrickyLocalPaths(t *testing.T) {
	cases := []struct {
		name   string
		folder string
	}{
		{"spaces and apostrophes", `O'Connor\My Project`},
		{"non-ASCII Unicode", `Jörg Müller\田中太郎`},
		{"cmd and ps metachars", `a & b\^caret^; $(calc) %TEMP%`},
	}
	programs := []struct {
		kind string
		rel  string
	}{
		{cli.ClaudeDesktopHarness, `AnthropicClaude\claude.exe`},
		{cli.AgyAttachHarness, `Programs\Antigravity\Antigravity.exe`},
		{cli.CursorHarness, `Programs\cursor\Cursor.exe`},
		{cli.ChatGPTHarness, `Programs\ChatGPT\ChatGPT.exe`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, err := realPath(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			local := filepath.Join(root, tc.folder, "Local")
			var opened []string
			w := &OpenAgain{
				local:    local,
				elevated: func() bool { return false },
				session: func() (wtsSession, error) {
					return wtsSession{ID: 1, State: windows.WTSActive, Flags: wtsUnlocked, LogonTime: 77}, nil
				},
				processes: func(uint32) ([]sessionProcess, error) { return nil, nil },
				windows:   func() []visibleWindow { return nil },
				packages:  func() ([]string, error) { return nil, nil },
				safe:      func(string) bool { return true },
				run:       func(exe string) error { opened = append(opened, exe); return nil },
				activate:  func(string) error { return errors.New("unexpected store activation") },
			}
			for _, p := range programs {
				full := filepath.Join(local, p.rel)
				if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte("fake"), 0o600); err != nil {
					t.Fatal(err)
				}
				if !w.Knows(p.kind) {
					t.Fatalf("%s: Knows(%q) = false", tc.name, p.kind)
				}
				if got := w.Look(p.kind); got.State != openagain.Missing {
					t.Fatalf("%s: Look(%q) = %+v, want Missing", tc.name, p.kind, got)
				}
				opened = nil
				if err := w.Open(p.kind); err != nil {
					t.Fatalf("%s: Open(%q) err = %v", tc.name, p.kind, err)
				}
				if len(opened) != 1 || !strings.EqualFold(opened[0], full) {
					t.Fatalf("%s: Open(%q) launched %q, want %q", tc.name, p.kind, opened, full)
				}
				// Verify programCmd passes exe verbatim with no shell and no extra args.
				cmd, err := programCmd(opened[0])
				if err != nil {
					t.Fatalf("programCmd(%q): %v", opened[0], err)
				}
				if cmd.Path != opened[0] || !slices.Equal(cmd.Args, []string{opened[0]}) || !strings.EqualFold(cmd.Dir, filepath.Dir(full)) {
					t.Errorf("programCmd mismatch: path=%q args=%q dir=%q", cmd.Path, cmd.Args, cmd.Dir)
				}
			}
			// Verify below() matches running process under the tricky path.
			cursorRun := filepath.Join(local, `Programs\cursor\Cursor.exe`)
			if !below(local, cursorRun, `programs\cursor\cursor.exe`) {
				t.Errorf("below() failed for %q under %q", cursorRun, local)
			}
		})
	}
}

func TestOpenAgainWinMissingDirAndErrors(t *testing.T) {
	t.Run("directory instead of executable is ignored", func(t *testing.T) {
		root, err := realPath(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		local := filepath.Join(root, "Local")
		dirExe := filepath.Join(local, `Programs\cursor\Cursor.exe`)
		if err := os.MkdirAll(dirExe, 0o700); err != nil {
			t.Fatal(err)
		}
		var opened []string
		w := &OpenAgain{
			local:    local,
			elevated: func() bool { return false },
			session: func() (wtsSession, error) {
				return wtsSession{ID: 1, State: windows.WTSActive, Flags: wtsUnlocked, LogonTime: 77}, nil
			},
			processes: func(uint32) ([]sessionProcess, error) { return nil, nil },
			windows:   func() []visibleWindow { return nil },
			packages:  func() ([]string, error) { return nil, nil },
			safe:      func(string) bool { return true },
			run:       func(exe string) error { opened = append(opened, exe); return nil },
			activate:  func(string) error { return nil },
		}
		if w.Knows(cli.CursorHarness) {
			t.Fatal("directory named Cursor.exe must not be treated as a known executable")
		}
		if err := w.Open(cli.CursorHarness); !errors.Is(err, errProgramNotFound) || len(opened) != 0 {
			t.Fatalf("Open(cursor dir) = %v, opened=%q", err, opened)
		}
	})

	t.Run("missing executable and unsafe and errors", func(t *testing.T) {
		w := newOAWorld(t)
		if err := os.Remove(filepath.Join(w.local, `Programs\cursor\Cursor.exe`)); err != nil {
			t.Fatal(err)
		}
		if w.Knows(cli.CursorHarness) {
			t.Fatal("removed Cursor.exe should not be known")
		}
		if err := w.Open(cli.CursorHarness); !errors.Is(err, errProgramNotFound) {
			t.Fatalf("missing cursor err = %v", err)
		}
		for _, kind := range []string{"codex", "codex-cli", "codex-desktop", "opencode", "grok", "grok-build", "claude-attach", "--exec=calc", "ins_00000000000000a1"} {
			if w.Knows(kind) {
				t.Errorf("unsupported program %q reported Knows=true", kind)
			}
			if err := w.Open(kind); !errors.Is(err, errProgramNotFound) {
				t.Errorf("unsupported program %q Open err = %v, want errProgramNotFound", kind, err)
			}
		}
		// Non-zero exit / Windows errno sanitization via cantOpen.
		errnoErr := &os.PathError{Op: "start", Path: `C:\Users\O'Connor\secret.exe`, Err: syscall.Errno(windows.ERROR_ACCESS_DENIED)}
		if got := cantOpen(errnoErr); got == nil || got.Error() != "refused:5" || strings.Contains(got.Error(), "O'Connor") {
			t.Errorf("cantOpen(errno) = %v, want refused:5 without path", got)
		}
		exitErr := &exec.ExitError{}
		if got := cantOpen(exitErr); !errors.Is(got, exitErr) {
			t.Errorf("cantOpen(ExitError) = %v, want original ExitError", got)
		}
		w.unsafe = true
		if err := w.Open(cli.ChatGPTHarness); !errors.Is(err, errProgramNotSafe) {
			t.Errorf("unsafe ChatGPT err = %v, want errProgramNotSafe", err)
		}
	})
}

func TestOpenTerminalWinSecurityRefusals(t *testing.T) {
	hideTerminals(t)
	dir := t.TempDir()
	put := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("not a real binary"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exe := put("a4sx.exe")
	cmdFile := put("a4sx.cmd")
	batFile := put("a4sx.bat")
	ps1File := put("a4sx.ps1")
	vbsFile := put("a4sx.vbs")
	dirAsExe := filepath.Join(dir, "folder.exe")
	if err := os.Mkdir(dirAsExe, 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		dir     string
		exe     string
		args    []string
		wantPfx string
	}{
		{"missing dir", filepath.Join(dir, "nope"), exe, nil, "no_folder:"},
		{"nul in dir", dir + "\x00bad", exe, nil, "no_folder:"},
		{"pipe in dir", dir + "|calc", exe, nil, "no_folder:"},
		{"quote in dir", dir + `"calc`, exe, nil, "no_folder:"},
		{"missing exe", dir, filepath.Join(dir, "nope.exe"), nil, "no_target:"},
		{"directory instead of exe", dir, dirAsExe, nil, "no_target:"},
		{"cmd script", dir, cmdFile, nil, "no_target:"},
		{"bat script", dir, batFile, nil, "no_target:"},
		{"ps1 script", dir, ps1File, nil, "no_target:"},
		{"vbs script", dir, vbsFile, nil, "no_target:"},
		{"nul in exe", dir, exe + "\x00.exe", nil, "no_target:"},
		{"nul in arg", dir, exe, []string{"--cell", "a\x00b"}, "no_target:"},
		{"nul in trailing dash arg", dir, exe, []string{"--exec=calc\x00"}, "no_target:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := OpenTerminal(tc.dir, tc.exe, tc.args)
			if !errors.Is(err, ErrTerminalRefused) {
				t.Fatalf("err = %v, want ErrTerminalRefused", err)
			}
			if !strings.HasPrefix(err.Error(), tc.wantPfx) {
				t.Errorf("err = %q, want prefix %q", err.Error(), tc.wantPfx)
			}
			if strings.Contains(err.Error(), dir) {
				t.Errorf("err %q leaked directory path %q", err.Error(), dir)
			}
		})
	}
}

func TestOpenAgainWinBelow(t *testing.T) {
	cases := []struct {
		name    string
		dir     string
		path    string
		pattern string
		want    bool
	}{
		{"normal dir", `C:\Users\test`, `C:\Users\test\app\x.exe`, `app\*.exe`, true},
		{"trailing backslash", `C:\Users\test\`, `C:\Users\test\app\x.exe`, `app\*.exe`, true},
		{"multiple trailing backslashes", `C:\Users\test\\`, `C:\Users\test\app\x.exe`, `app\*.exe`, true},
		{"case-insensitive with trailing backslash", `C:\Users\Test\`, `c:\users\test\app\X.exe`, `app\*.exe`, true},
		{"drive root match", `C:\`, `C:\app\x.exe`, `app\*.exe`, true},
		{"drive root different drive", `C:\`, `D:\app\x.exe`, `app\*.exe`, false},
		{"sibling prefix no trailing backslash", `C:\foo`, `C:\foo2\x.exe`, `*.exe`, false},
		{"sibling prefix trailing backslash", `C:\foo\`, `C:\foo2\x.exe`, `*.exe`, false},
		{"sibling prefix longer name", `C:\foo`, `C:\foobar\app\x.exe`, `app\*.exe`, false},
		{"exact dir not below", `C:\foo`, `C:\foo`, `*`, false},
		{"exact dir trailing backslash not below", `C:\foo\`, `C:\foo`, `*`, false},
		{"empty dir", ``, `C:\x.exe`, `*.exe`, false},
		{"empty dir rooted path", ``, `\x.exe`, `*.exe`, false},
		{"bare backslash dir", `\`, `\x.exe`, `*.exe`, false},
		{"UNC trailing backslash", `\\srv\share\`, `\\srv\share\app\x.exe`, `app\*.exe`, true},
		{"pattern mismatch", `C:\foo\`, `C:\foo\bar\x.exe`, `*.exe`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := below(tc.dir, tc.path, tc.pattern); got != tc.want {
				t.Errorf("below(%q, %q, %q) = %v, want %v", tc.dir, tc.path, tc.pattern, got, tc.want)
			}
		})
	}
}
