//go:build windows

package logincmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// realExeOK is exeOK before TestMain's noRegistry replaces it.
var realExeOK = exeOK

// noRegistry: no test reads the person's real default browser (TestMain); a test sets its own with stubRegistry.
func noRegistry() {
	regRead = func(string, string, string) (string, bool) { return "", false }
	exeOK = func(string) bool { return true } // the tests' browser programs don't exist (TestExeOK checks the real one)
}

// stubRegistry is a default https browser: the UserChoice ProgId and its open command (under HKCR, or the person's
// own HKCU\Software\Classes when hkcu).
func stubRegistry(t *testing.T, prog, cmd string, hkcu bool) {
	t.Helper()
	old := regRead
	t.Cleanup(func() { regRead = old })
	regRead = func(root, path, name string) (string, bool) {
		switch {
		case root == "HKCU" && path == userChoiceKey && name == "ProgId":
			return prog, prog != ""
		case hkcu && root == "HKCU" && path == `Software\Classes\`+prog+`\shell\open\command` && name == "":
			return cmd, true
		case !hkcu && root == "HKCR" && path == prog+`\shell\open\command` && name == "":
			return cmd, true
		}
		return "", false
	}
}

type started struct {
	args []string
	line string
	brk  bool
}

func stubStarts(t *testing.T, fail func(*exec.Cmd) bool) (*[]started, *[]string) {
	t.Helper()
	var st []started
	var shell []string
	oC, oS := startCmd, shellOpen
	t.Cleanup(func() { startCmd, shellOpen = oC, oS })
	startCmd = func(c *exec.Cmd) error {
		st = append(st, started{c.Args, c.SysProcAttr.CmdLine, c.SysProcAttr.CreationFlags&createBreakawayFromJob != 0})
		if fail != nil && fail(c) {
			return syscall.ERROR_FILE_NOT_FOUND
		}
		return nil
	}
	shellOpen = func(p string) bool { shell = append(shell, p); return true }
	return &st, &shell
}

// noLink: nothing started ever carries the link or its code (the argv scan).
func noLink(t *testing.T, st []started, shell []string) {
	t.Helper()
	for _, s := range st {
		if strings.Contains(strings.Join(s.args, " ")+s.line, loginCode) || strings.Contains(s.line, "https://") {
			t.Fatalf("the link is on a command line: %q %q", s.args, s.line)
		}
	}
	for _, p := range shell {
		if strings.Contains(p, loginCode) {
			t.Fatalf("the link went to ShellExecute: %q", p)
		}
	}
}

func TestTheDefaultBrowserGetsThePagePathQuoted(t *testing.T) {
	cases := []struct{ name, prog, cmd, exe string }{
		{"chrome", "ChromeHTML", `"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1`, `chrome.exe`},
		{"chrome old", "ChromeHTML", `"C:\Program Files\Google\Chrome\Application\chrome.exe" -- "%1"`, `chrome.exe`},
		{"edge", "MSEdgeHTM", `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument %1`, `msedge.exe`},
		{"firefox", "FirefoxURL-308046B0AF4A39CB", `"C:\Program Files\Mozilla Firefox\firefox.exe" -osint -url "%1"`, `firefox.exe`},
		{"unquoted exe", "Odd", `C:\Browsers\odd.exe "%1"`, `odd.exe`},
	}
	for _, c := range cases {
		for _, hkcu := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				parent := pageHome(t)
				withGOOS(t, "windows")
				t.Setenv("BROWSER", "")
				stubRegistry(t, c.prog, c.cmd, hkcu)
				st, shell := stubStarts(t, nil)
				ok, done := browserOpen(loginURL)
				defer done()
				if !ok || len(*st) != 1 || len(*shell) != 0 {
					t.Fatalf("ok=%v starts %+v shell %q", ok, *st, *shell)
				}
				s := (*st)[0]
				page := s.args[len(s.args)-1]
				if !strings.EqualFold(filepath.Base(s.args[0]), c.exe) || !s.brk ||
					filepath.Base(page) != loginPageName || !strings.HasPrefix(page, parent) {
					t.Fatalf("%+v", s)
				}
				// the registry's template, its own quotes kept, the page's path in place of %1
				if want := strings.Replace(c.cmd, "%1", page, 1); s.line != want {
					t.Fatalf("the command line isn't the template's: %q, want %q", s.line, want)
				}
				got, err := windowsDecompose(s.line)
				if err != nil || strings.Join(got, "\x00") != strings.Join(s.args, "\x00") {
					t.Fatalf("the command line doesn't read back: %q -> %q", s.line, got)
				}
				noLink(t, *st, *shell)
			})
		}
	}
}

func TestOddOpenCommandsAreRefused(t *testing.T) {
	const page = `C:\T\a4sx-login-0123456789abcdef\login.html`
	const pageSpace = `C:\Users\John Smith\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`
	for _, cmd := range []string{
		`"C:\Program Files\B\b.exe"`,                   // no %1
		`"C:\Program Files\B\b.exe" --new-window`,      // no %1, other arguments
		`"C:\Program Files\B\b.exe" %1 %1`,             // two
		`"C:\Program Files\B\b.exe" --url=%1`,          // %1 inside another argument
		`"C:\Program Files\B\b.exe" %L`,                // another placeholder
		`"C:\Program Files\B\b.exe" "%1" %*`,           // and more
		`"C:\Program Files\B\b.bat" "%1"`,              // not an .exe
		`"C:\Program Files\B\b.cmd" "%1"`,              // not an .exe
		`b.exe "%1"`,                                   // not absolute
		`C:\Windows\System32\cmd.exe /c start "" "%1"`, // a launcher
		`C:\Windows\System32\rundll32.exe url.dll,FileProtocolHandler %1`,
		`"%ProgramFiles%\B\b.exe" "%1"`,  // B2: unexpanded env var in exe
		`"C:\B%X%\b.exe" "%1"`,           // % inside the exe's path
		`"C:\B\b.exe" %LOCALAPPDATA% %1`, // B2: unexpanded env var in args
		`"\\server\share\b.exe" "%1"`,    // a UNC share
		`\\server\share\b.exe "%1"`,
		`"\\?\C:\B\b.exe" "%1"`,             // a \\?\ path
		`"\\.\C:\B\b.exe" "%1"`,             // a device path
		`"C:B\b.exe" "%1"`,                  // drive-relative
		"\"C:\\B\\b.exe\" \"%1\"\t--x",      // interior tab
		"\"C:\\B\\b\x1b.exe\" \"%1\"",       // ESC in the path
		"\"C:\\B\\b.exe\" \"%1\" \u202e--x", // bidi override
		"\"C:\\B\\b.exe\" \"%1\"\x01",
		``, `   `, "\t  \t", "\"C:\\B\\b.exe\" \"%1\"\r\nC:\\evil.exe",
		// B1a: glued quotes anywhere (not just exe)
		`"C:\B\b.exe" -x"y" %1`,
		`"C:\B\b.exe" --flag="a b" %1`,
		`"C:\B\b.exe" "a"b %1`,
		`"C:\B\b.exe" a"b"c %1`,
		`"C:\B\b.exe" %1 "x"y`,
		`"C:\B\b.exe" %1""`,
		`"C:\B\b.exe" ""%1""`,
		`"C:\B\b.exe""%1"`,
		// B1b: --single-argument strict rules
		`"C:\B\chrome.exe" "--single-argument" %1`,
		`"C:\B\chrome.exe" --single-argument --single-argument %1`,
		`"C:\B\chrome.exe" --single-argument  %1`,
		`"C:\B\chrome.exe" -single-argument %1`,
		`"C:\B\chrome.exe" /single-argument %1`,
		`"C:\B\chrome.exe" --no-single-argument-x %1`,
		// B1c: non-ASCII-printable, CR, LF, Unicode whitespace, format/PUA chars
		"\r\"C:\\B\\b.exe\" \"%1\"",
		"\"C:\\B\\b.exe\" \"%1\"\n",
		"\"C:\\B\\b.exe\" \"%1\"\r\n",
		"\u00a0\"C:\\B\\b.exe\" \"%1\"",
		"\"C:\\B\\b.exe\" \"%1\"\u00a0",
		"\u3000\"C:\\B\\b.exe\" \"%1\"",
		"\"C:\\B\\b.exe\" \"%1\"\u3000",
		"\u0085\"C:\\B\\b.exe\" \"%1\"",
		"\"C:\\B\\b.exe\" \"%1\"\u2028",
		"\"C:\\B\\b.exe\" \u200b\"%1\"",
		"\"C:\\B\\b.exe\" \u00ad\"%1\"",
		"\"C:\\B\\b.exe\" \ue000\"%1\"",
		"\"C:\\B\\b\u00fc.exe\" \"%1\"",
	} {
		if line, argv, ok := browserLine(cmd, page); ok {
			t.Errorf("%q accepted: line=%q argv=%q", cmd, line, argv)
		}
		if line, argv, ok := browserLine(cmd, pageSpace); ok {
			t.Errorf("%q (with space) accepted: line=%q argv=%q", cmd, line, argv)
		}
	}
	// B1c: leading/trailing ASCII space (0x20) and tab (0x09) ARE stripped
	if line, _, ok := browserLine("\t \"C:\\B\\b.exe\" \"%1\" \t", pageSpace); !ok || line != `"C:\B\b.exe" "`+pageSpace+`"` {
		t.Errorf("leading/trailing tab+space: ok=%v line=%q", ok, line)
	}
	if line, _, ok := browserLine("\t\"C:\\B\\chrome.exe\" --single-argument %1\t", pageSpace); !ok ||
		line != `"C:\B\chrome.exe" --single-argument `+pageSpace {
		t.Errorf("single-argument with leading/trailing tab: ok=%v line=%q", ok, line)
	}
	// N5: double backslash after drive letter is accepted (matches Python)
	if line, _, ok := browserLine(`"C:\\x\b.exe" "%1"`, page); !ok || line != `"C:\\x\b.exe" "`+page+`"` {
		t.Errorf("double backslash drive exe: ok=%v line=%q", ok, line)
	}
	// B1d: refuse page path containing any control char; accept Unicode letters
	for _, badPage := range []string{
		"C:\\T\\a\x01b\\login.html",
		"C:\\T\\a\tb\\login.html",
		"C:\\T\\a\nb\\login.html",
		"C:\\T\\a\rb\\login.html",
		"C:\\T\\a\x00b\\login.html",
		"C:\\T\\a\x7fb\\login.html",
		"C:\\T\\a\u0085b\\login.html",
	} {
		for _, tmpl := range []string{`"C:\B\b.exe" "%1"`, `"C:\B\b.exe" %1`, `"C:\B\chrome.exe" --single-argument %1`} {
			if line, _, ok := browserLine(tmpl, badPage); ok {
				t.Errorf("%q accepted bad page %q: %q", tmpl, badPage, line)
			}
		}
	}
	uniPage := `C:\Users\M` + "\u00fc" + `ller\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`
	if line, _, ok := browserLine(`"C:\B\b.exe" "%1"`, uniPage); !ok || line != `"C:\B\b.exe" "`+uniPage+`"` {
		t.Errorf("unicode page refused: ok=%v line=%q", ok, line)
	}
	if _, ok := func() (string, bool) {
		old := regRead
		defer func() { regRead = old }()
		regRead = func(root, path, name string) (string, bool) {
			if name == "ProgId" {
				return `..\..\Evil`, true
			}
			return `"C:\B\b.exe" "%1"`, true
		}
		return defaultBrowserCommand()
	}(); ok {
		t.Error("a ProgId with a path in it was followed")
	}
}

// S3: ProgId must match Python's exact [A-Za-z0-9._-]{1,128} and stop at the first UserChoiceLatest key that has a value.
func TestProgIDValidationMatchesPython(t *testing.T) {
	for _, prog := range []string{"ChromeHTML", "MSEdgeHTM", "FirefoxURL-308046B0AF4A39CB", "App.1_2-3", strings.Repeat("a", 128)} {
		stubRegistry(t, prog, `"C:\B\b.exe" "%1"`, false)
		if cmd, ok := defaultBrowserCommand(); !ok || cmd != `"C:\B\b.exe" "%1"` {
			t.Errorf("valid ProgId %q refused: %q %v", prog, cmd, ok)
		}
	}
	for _, bad := range []string{"Chrome HTML", " ChromeHTML ", "", "   ", `..\..\Evil`, `a/b`, `a:b`, "Chrome%1", strings.Repeat("a", 129)} {
		old := regRead
		regRead = func(root, path, name string) (string, bool) {
			if root == "HKCU" && path == userChoiceKey && name == "ProgId" {
				return bad, true
			}
			if root == "HKCR" && name == "" {
				return `"C:\B\b.exe" "%1"`, true
			}
			return "", false
		}
		cmd, ok := defaultBrowserCommand()
		regRead = old
		if ok {
			t.Errorf("invalid ProgId %q accepted: %q", bad, cmd)
		}
	}
	// Whitespace-only or empty UserChoiceLatest stops there (never falls through to UserChoice)
	for _, latestKey := range userChoiceLatestKeys {
		for _, latestVal := range []string{"   ", ""} {
			old := regRead
			regRead = func(root, path, name string) (string, bool) {
				switch {
				case root == "HKCU" && path == latestKey && name == "ProgId":
					return latestVal, true
				case root == "HKCU" && path == userChoiceKey && name == "ProgId":
					return "ChromeHTML", true
				case root == "HKCR" && path == `ChromeHTML\shell\open\command`:
					return `"C:\C\chrome.exe" --single-argument %1`, true
				}
				return "", false
			}
			cmd, ok := defaultBrowserCommand()
			regRead = old
			if ok {
				t.Errorf("%s=%q fell through to UserChoice: %q", latestKey, latestVal, cmd)
			}
		}
	}
}

// No default browser (or it can't start, or it's refused), and the login got a poll token: the Internet Shortcut,
// opened by its path only; with a comma in the path, ShellExecute instead of explorer.exe (N10).
func TestTheShortcutIsTheFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reg   func(t *testing.T)
		fail  func(*exec.Cmd) bool
		comma bool
	}{
		{"none resolves", func(t *testing.T) {}, nil, false},
		{"refused", func(t *testing.T) { stubRegistry(t, "X", `"C:\B\b.exe" --url=%1`, false) }, nil, false},
		{"won't start", func(t *testing.T) { stubRegistry(t, "X", `"C:\B\b.exe" "%1"`, false) },
			func(c *exec.Cmd) bool { return strings.HasSuffix(c.Args[0], `b.exe`) }, false},
		{"comma", func(t *testing.T) {}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := pageHome(t)
			if tc.comma {
				parent = filepath.Join(parent, "smith,j")
				if err := os.MkdirAll(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("TMP", parent)
				t.Setenv("TEMP", parent)
			}
			withGOOS(t, "windows")
			t.Setenv("BROWSER", "")
			tc.reg(t)
			st, shell := stubStarts(t, tc.fail)
			ok, done := browserOpenFor(loginURL, true) // a login with a poll token
			if !ok {
				t.Fatal("not opened")
			}
			var opened string
			if tc.comma {
				if len(*shell) != 1 {
					t.Fatalf("shell %q starts %+v", *shell, *st)
				}
				opened = (*shell)[0]
				for _, s := range *st {
					if strings.EqualFold(filepath.Base(s.args[0]), "explorer.exe") {
						t.Fatal("explorer.exe got a path with a comma")
					}
				}
			} else {
				last := (*st)[len(*st)-1]
				if !strings.EqualFold(filepath.Base(last.args[0]), "explorer.exe") || len(last.args) != 2 || !last.brk {
					t.Fatalf("%+v", last)
				}
				opened = last.args[1]
			}
			if filepath.Base(opened) != loginPageURLName || !strings.HasPrefix(opened, parent) {
				t.Fatalf("opened %q", opened)
			}
			b, err := os.ReadFile(opened)
			if err != nil || string(b) != "[InternetShortcut]\r\nURL="+loginURL+"\r\n" {
				t.Fatalf("%q %v", b, err)
			}
			noLink(t, *st, *shell)
			done()
			if _, err := os.Stat(filepath.Dir(opened)); !os.IsNotExist(err) {
				t.Fatalf("the folder stayed: %v", err)
			}
		})
	}
}

// A link the shortcut can't hold safely is refused: nothing is started, the login prints the pairing.
func TestABadLinkGetsNoShortcut(t *testing.T) {
	pageHome(t)
	p, err := newLoginPage(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	defer p.remove()
	for _, u := range []string{loginURL + "\r\nURL=file:///C:/x", loginURL + "\n", loginURL + "\x00", "file:///C:/x", "javascript:x",
		loginURL + "&n=\u00e9", "https://b\u00fccher.test/l?code=1"} {
		if path, err := p.writeShortcut(u); err == nil {
			t.Errorf("%q written to %s", u, path)
		}
	}
	if _, err := os.Stat(filepath.Join(p.dir, loginPageURLName)); !os.IsNotExist(err) {
		t.Fatal("a shortcut was left")
	}
}

// The page is checked right before the start: a page that turned into something else is never opened.
func TestAReplacedPageIsNotOpened(t *testing.T) {
	pageHome(t)
	p, err := newLoginPage(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	defer p.remove()
	if !p.pageOK(p.path) {
		t.Fatal("the fresh page fails the check")
	}
	for _, bad := range []string{filepath.Join(p.dir, "other.html"), filepath.Join(p.dir, "..", loginPageName),
		loginPageName, filepath.Join(filepath.Dir(p.dir), "a4sx-login-0123456789abcdef", loginPageName)} {
		if p.pageOK(bad) {
			t.Errorf("%q passed", bad)
		}
	}
	other := filepath.Join(filepath.Dir(p.dir), "a4sx-login-0123456789abcdef")
	_ = os.Mkdir(other, 0o700)
	_ = os.WriteFile(filepath.Join(other, loginPageName), []byte("x"), 0o600)
	if p.pageOK(filepath.Join(other, loginPageName)) {
		t.Fatal("another login's page passed")
	}
	_ = os.Remove(p.path)
	if err := os.Mkdir(p.path, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p.path)
	if p.pageOK(p.path) {
		t.Fatal("a folder passed as the page")
	}
	// N3: when pageOK(p.path) is false, neither the default browser NOR the .url shortcut is written or opened
	stubRegistry(t, "ChromeHTML", `"C:\B\chrome.exe" --single-argument %1`, false)
	st, shell := stubStarts(t, nil)
	if windowsDefaultOpen(p, loginURL, nil, true) || len(*st)+len(*shell) != 0 {
		t.Fatalf("opened with a bad page (tokened): %+v %q", *st, *shell)
	}
	if _, err := os.Stat(filepath.Join(p.dir, loginPageURLName)); !os.IsNotExist(err) {
		t.Fatalf("a .url shortcut was written when pageOK failed: %v", err)
	}
	// nor, without a poll token, the shell with its path
	*st, *shell = nil, nil
	if windowsDefaultOpen(p, loginURL, nil, false) || len(*st)+len(*shell) != 0 {
		t.Fatalf("opened: %+v %q", *st, *shell)
	}
	for _, s := range *st {
		if len(s.args) > 1 && s.args[len(s.args)-1] == p.path {
			t.Fatalf("the shell got a page that isn't one: %+v", s)
		}
	}
	for _, x := range *shell {
		if x == p.path {
			t.Fatal("ShellExecute got a page that isn't one")
		}
	}
	noLink(t, *st, *shell)
}

func windowsDecompose(line string) ([]string, error) { return decompose(line) }

// The page's argument as the twin's subprocess.list2cmdline renders it (the expected strings are Python's own).
func TestCommandLineIsList2cmdline(t *testing.T) {
	for in, want := range map[string]string{
		`C:\T\a4sx-login-0123456789abcdef\login.html`:                            `C:\T\a4sx-login-0123456789abcdef\login.html`,
		`C:\Users\a b\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`: `"C:\Users\a b\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html"`,
		`C:\Program Files\B\b.exe`:                                               `"C:\Program Files\B\b.exe"`,
		"--single-argument":                                                      "--single-argument",
		"":                                                                       `""`,
		`a"b`:                                                                    `a\"b`,
		`a\"b`:                                                                   `a\\\"b`,
		`a b\`:                                                                   `"a b\\"`,
		"tab\there":                                                              "\"tab\there\"",
		`C:\x\\`:                                                                 `C:\x\\`,
		"smith,j":                                                                "smith,j",
	} {
		if got := list2cmdlineArg(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		if back, err := decompose("x.exe " + list2cmdlineArg(in)); err != nil || len(back) != 2 || back[1] != in {
			t.Errorf("%q doesn't read back: %q %v", in, back, err)
		}
	}
}

// A profile with a space in its path, after --single-argument: verbatim (no quotes Chromium would keep).
func TestAPagePathWithASpaceIsQuoted(t *testing.T) {
	parent := filepath.Join(pageHome(t), "a b")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMP", parent)
	t.Setenv("TEMP", parent)
	withGOOS(t, "windows")
	t.Setenv("BROWSER", "")
	stubRegistry(t, "MSEdgeHTM", `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument %1`, false)
	st, shell := stubStarts(t, nil)
	ok, done := browserOpen(loginURL)
	defer done()
	if !ok || len(*st) != 1 {
		t.Fatalf("ok=%v %+v", ok, *st)
	}
	s := (*st)[0]
	page := s.args[len(s.args)-1]
	// Chromium takes everything after --single-argument verbatim: the path goes in as it is, spaces and all
	if !strings.HasPrefix(page, parent) || s.line != `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument `+page {
		t.Fatalf("%q", s.line)
	}
	noLink(t, *st, *shell)
}

// The template's own quoting decides: "%1" gets the path inside its quotes, --single-argument %1 gets it verbatim,
// a bare %1 gets it quoted only when it needs it; the line reads back to the parsed template (but after
// --single-argument, which Chromium reads verbatim).
func TestTheTemplateKeepsItsQuoting(t *testing.T) {
	const sp = `C:\Users\John Smith\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`
	const ns = `C:\Users\js\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`
	for _, tc := range []struct{ cmd, page, want string }{
		{`"C:\P\firefox.exe" -osint -url "%1"`, sp, `"C:\P\firefox.exe" -osint -url "` + sp + `"`},
		{`"C:\P\chrome.exe" --single-argument %1`, sp, `"C:\P\chrome.exe" --single-argument ` + sp},
		{`"C:\P\chrome.exe" --single-argument %1`, ns, `"C:\P\chrome.exe" --single-argument ` + ns},
		{`"C:\P\chrome.exe" -- "%1"`, sp, `"C:\P\chrome.exe" -- "` + sp + `"`},
		{`"C:\P\odd.exe" %1`, sp, `"C:\P\odd.exe" "` + sp + `"`},
		{`"C:\P\odd.exe" %1`, ns, `"C:\P\odd.exe" ` + ns},
	} {
		line, argv, ok := browserLine(tc.cmd, tc.page)
		if !ok || line != tc.want || argv[len(argv)-1] != tc.page {
			t.Errorf("%q: %v %q %q, want %q", tc.cmd, ok, line, argv, tc.want)
		}
	}
	for _, cmd := range []string{`"C:\P\b.exe" "%1"`, `"C:\P\chrome.exe" --single-argument %1`} {
		if _, _, ok := browserLine(cmd, `C:\a"b\login.html`); ok {
			t.Errorf("%q: a page path with a quote was accepted", cmd)
		}
	}
}

// Without a poll token there is no shortcut: explorer.exe gets the page's path (ShellExecute
// with a comma in it), and nothing started ever carries the link.
func TestWithoutAPollTokenTheShellOpensThePage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reg   func(t *testing.T)
		fail  func(*exec.Cmd) bool
		comma bool
	}{
		{"none resolves", func(t *testing.T) {}, nil, false},
		{"refused", func(t *testing.T) { stubRegistry(t, "X", `"C:\B\b.exe" --url=%1`, false) }, nil, false},
		{"won't start", func(t *testing.T) { stubRegistry(t, "X", `"C:\B\b.exe" "%1"`, false) },
			func(c *exec.Cmd) bool { return strings.HasSuffix(c.Args[0], `b.exe`) }, false},
		{"comma", func(t *testing.T) {}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := pageHome(t)
			if tc.comma {
				parent = filepath.Join(parent, "smith,j")
				_ = os.MkdirAll(parent, 0o700)
				t.Setenv("TMP", parent)
				t.Setenv("TEMP", parent)
			}
			withGOOS(t, "windows")
			t.Setenv("BROWSER", "")
			tc.reg(t)
			st, shell := stubStarts(t, tc.fail)
			ok, done := browserOpenFor(loginURL, false)
			defer done()
			if !ok {
				t.Fatal("not opened")
			}
			var opened string
			if tc.comma {
				if len(*shell) != 1 {
					t.Fatalf("shell %q", *shell)
				}
				opened = (*shell)[0]
			} else {
				last := (*st)[len(*st)-1]
				if !strings.EqualFold(filepath.Base(last.args[0]), "explorer.exe") || len(last.args) != 2 || !last.brk {
					t.Fatalf("%+v", last)
				}
				opened = last.args[1]
			}
			if filepath.Base(opened) != loginPageName || !strings.HasPrefix(opened, parent) {
				t.Fatalf("opened %q", opened)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(opened), loginPageURLName)); !os.IsNotExist(err) {
				t.Fatal("a shortcut was written without a poll token")
			}
			noLink(t, *st, *shell)
			for _, s := range *st {
				if strings.Contains(strings.Join(s.args, " ")+s.line, "x.test") {
					t.Fatalf("the link's host is on a command line: %+v", s)
				}
			}
		})
	}
}

// Newer Windows 11 keeps the default in UserChoiceLatest (on the key or its ProgId subkey): read first, then UserChoice.
func TestUserChoiceLatestComesFirst(t *testing.T) {
	for _, latest := range []string{userChoiceKey + `Latest`, userChoiceKey + `Latest\ProgId`, ""} {
		old := regRead
		regRead = func(root, path, name string) (string, bool) {
			switch {
			case latest != "" && root == "HKCU" && path == latest && name == "ProgId":
				return "MSEdgeHTM", true
			case root == "HKCU" && path == userChoiceKey && name == "ProgId":
				return "ChromeHTML", true
			case root == "HKCR" && path == `MSEdgeHTM\shell\open\command`:
				return `"C:\E\msedge.exe" --single-argument %1`, true
			case root == "HKCR" && path == `ChromeHTML\shell\open\command`:
				return `"C:\C\chrome.exe" --single-argument %1`, true
			}
			return "", false
		}
		cmd, ok := defaultBrowserCommand()
		regRead = old
		want := `"C:\E\msedge.exe" --single-argument %1`
		if latest == "" {
			want = `"C:\C\chrome.exe" --single-argument %1`
		}
		if !ok || cmd != want {
			t.Errorf("latest %q: %q %v", latest, cmd, ok)
		}
	}
}

// Login reads the gate from its start reply: a poll_token -> the shortcut, none -> the page's path.
func TestLoginGatesTheShortcutOnThePollToken(t *testing.T) {
	for _, tokened := range []bool{true, false} {
		isolate(t)
		pageHome(t)
		withGOOS(t, "windows")
		t.Setenv("BROWSER", "")
		for _, k := range []string{"A4SX_NO_BROWSER", "SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"} {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
		st, shell := stubStarts(t, nil)
		oldQR := qrOutput
		qrOutput = func(*exec.Cmd) ([]byte, error) { return nil, exec.ErrNotFound }
		oldEvery := pollEvery
		pollEvery = 5 * time.Millisecond
		tok := ""
		if tokened {
			tok = `,"poll_token":"PT-gate"`
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/auth/cli/start":
				_, _ = io.WriteString(w, `{"code":"c1","user_code":"AB-CD","expires_in":600,"login_url":"`+strings.ReplaceAll(loginURL, `"`, `\"`)+`"`+tok+`}`)
			case "/auth/cli/poll":
				_, _ = io.WriteString(w, `{"session":"ge_sess_`+strings.Repeat("s", 40)+`"}`)
			default:
				_, _ = io.WriteString(w, `{}`)
			}
		}))
		_, err := Login(cli.Streams{Out: io.Discard, Err: io.Discard},
			[]string{"--base", strings.TrimPrefix(srv.URL, "http://"), "--yes"})
		srv.Close()
		qrOutput, pollEvery = oldQR, oldEvery
		if err != nil {
			t.Fatalf("tokened=%v: %v", tokened, err)
		}
		if len(*st) == 0 {
			t.Fatalf("tokened=%v: nothing started (shell %q)", tokened, *shell)
		}
		last := (*st)[len(*st)-1]
		want := loginPageName
		if tokened {
			want = loginPageURLName
		}
		if !strings.EqualFold(filepath.Base(last.args[0]), "explorer.exe") || filepath.Base(last.args[1]) != want {
			t.Fatalf("tokened=%v: %+v", tokened, last)
		}
		noLink(t, *st, *shell)
	}
}

// agy r2 nit 3 (_win_regular_file): the browser's program must exist as a regular file, not a folder, a missing
// path or a reparse point.
func TestExeOK(t *testing.T) {
	d := t.TempDir()
	exe := filepath.Join(d, "b.exe")
	_ = os.WriteFile(exe, []byte("MZ"), 0o600)
	dir := filepath.Join(d, "dir.exe")
	_ = os.Mkdir(dir, 0o700)
	if !realExeOK(exe) || realExeOK(dir) || realExeOK(filepath.Join(d, "missing.exe")) {
		t.Fatal("file/folder/missing")
	}
	j := filepath.Join(d, "j.exe")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, dir).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	defer os.Remove(j)
	if realExeOK(j) {
		t.Fatal("a junction passed")
	}
	old := exeOK
	exeOK = realExeOK
	defer func() { exeOK = old }()
	if _, _, ok := browserLine(`"`+filepath.Join(d, "missing.exe")+`" "%1"`, `C:\T\a4sx-login-0123456789abcdef\login.html`); ok {
		t.Fatal("a missing program was accepted")
	}
	if _, _, ok := browserLine(`"`+exe+`" "%1"`, `C:\T\a4sx-login-0123456789abcdef\login.html`); !ok {
		t.Fatal("a real program was refused")
	}
}

// The twins' rule 4 (agy r2 nit 1, tightened by the review): the raw path only after exactly lowercase
// --single-argument right before a final, unquoted %1; the switch anywhere else, in any case, refuses the template.
func TestSingleArgumentOnlyAtTheEnd(t *testing.T) {
	const sp = `C:\Users\John Smith\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`
	if line, _, ok := browserLine(`"C:\P\chrome.exe" --single-argument %1`, sp); !ok ||
		line != `"C:\P\chrome.exe" --single-argument `+sp {
		t.Fatalf("%v %q", ok, line)
	}
	for _, cmd := range []string{`"C:\P\chrome.exe" --single-argument %1 --x`, `"C:\P\chrome.exe" --single-argument "%1"`,
		`"C:\P\chrome.exe" --single-argument --x %1`, `"C:\P\chrome.exe" --Single-Argument %1`,
		`"C:\P\chrome.exe" --SINGLE-ARGUMENT %1`, `"C:\P\chrome.exe" --x --single-argument=1 "%1"`,
		`"C:\P\chrome.exe" "--single-argument" %1`, `"C:\P\chrome.exe" --single-argument --single-argument %1`,
		`"C:\P\chrome.exe" --single-argument  %1`, `"C:\P\chrome.exe" -single-argument %1`,
		`"C:\P\chrome.exe" /single-argument %1`, `"C:\P\chrome.exe" --no-single-argument-x %1`} {
		if line, _, ok := browserLine(cmd, sp); ok {
			t.Errorf("%q: %q, want refused", cmd, line)
		}
	}
}

// The Python twin's exact command lines (#3379, _win_browser_cmdline): Chrome, Edge, Firefox, a bare
// template and an unquoted exe, each with a page path without a space, with one, and with a comma. The same table is
// checked against the twin's function in tests/test_cli_go_m2b_parity.py.
func TestBrowserLineMatchesThePythonTwin(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "win_browser_cmdlines.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Rows []struct{ Template, Page, Line string }
	}
	if err := json.Unmarshal(b, &table); err != nil || len(table.Rows) < 15 {
		t.Fatalf("%d rows, %v", len(table.Rows), err)
	}
	for _, r := range table.Rows {
		line, argv, ok := browserLine(r.Template, r.Page)
		if r.Line == "refused" {
			if ok {
				t.Errorf("%q with %q: %q, want refused", r.Template, r.Page, line)
			}
			continue
		}
		if !ok || line != r.Line || !slices.Contains(argv, r.Page) {
			t.Errorf("%q with %q:\n got %q (%v)\nwant %q", r.Template, r.Page, line, ok, r.Line)
		}
	}
}
