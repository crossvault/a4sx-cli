package logincmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// isolate points every a4sx path at a temp home.
func isolate(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, home)
	}
	for k, v := range map[string]string{"XDG_CONFIG_HOME": "xdg-config", "XDG_STATE_HOME": "xdg-state",
		"LOCALAPPDATA": "local", "APPDATA": "roaming"} {
		t.Setenv(k, filepath.Join(home, v))
	}
	t.Setenv("A4SX_SESSION", "")
	t.Setenv("AGENT_MDX_SESSION", "")
	return home
}

func TestSaveSessionIsPrivateFromTheStart(t *testing.T) {
	isolate(t)
	if err := saveSession(cli.Streams{Out: io.Discard, Err: io.Discard}, "ge_sess_test"); err != nil {
		t.Fatal(err)
	}
	sf := cli.SessionFile()
	b, err := os.ReadFile(sf)
	if err != nil || string(b) != "ge_sess_test" {
		t.Fatalf("session = %q, %v", b, err)
	}
	if !privateFile(t, sf) {
		t.Fatalf("%s is not private", sf)
	}
	// written again: replaced, still private, nothing left behind
	if err := saveSession(cli.Streams{Out: io.Discard, Err: io.Discard}, "ge_sess_two"); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(filepath.Dir(sf))
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left: %s", e.Name())
		}
	}
	if b, _ := os.ReadFile(sf); string(b) != "ge_sess_two" || !privateFile(t, sf) {
		t.Fatalf("rewrite: %q", b)
	}
	if err := saveLib("127.0.0.1:9"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cli.LibFile()); string(b) != "{\n  \"base\": \"127.0.0.1:9\"\n}" {
		t.Fatalf("amdx.json = %q", b)
	}
	if !signinStored() {
		t.Fatal("signinStored after a save")
	}
}

func TestSigninStoredLooksAtEveryPlace(t *testing.T) {
	home := isolate(t)
	if signinStored() {
		t.Fatal("nothing stored yet")
	}
	p := filepath.Join(home, "xdg-config", "agent-mdx", "apikey")
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte("k"), 0o600)
	if !signinStored() {
		t.Fatal("an old-dir key counts")
	}
}

func TestBrowserURLOK(t *testing.T) {
	for _, u := range []any{"https://x", "http://127.0.0.1:9/a"} {
		if !browserURLOK(u) {
			t.Errorf("%v refused", u)
		}
	}
	for _, u := range []any{"-https://x", "file:///etc/passwd", "javascript:alert(1)", "HTTPS://x", 3, nil, ""} {
		if browserURLOK(u) {
			t.Errorf("%v accepted", u)
		}
	}
}

func withGOOS(t *testing.T, g string) {
	old := goos
	goos = g
	t.Cleanup(func() { goos = old })
}

// #3353: Windows has no first command any more (rundll32 took the URL on its command line); the shell's default
// opens the login page.
func TestWindowsFirstCommand(t *testing.T) {
	withGOOS(t, "windows")
	if got := firstCommand(`C:\Users\me\AppData\Local\Temp\a4sx-login-x\login.html`); got != nil {
		t.Fatalf("got %q", got)
	}
}

func stubRuns(t *testing.T) *[]string {
	var seen []string
	oS, oW, oC, oSh := runStdin, runWait, startCmd, shellOpen
	t.Cleanup(func() { runStdin, runWait, startCmd, shellOpen = oS, oW, oC, oSh })
	runStdin = func(exe, text string, _ []string) bool { seen = append(seen, "stdin:"+exe+"<<"+text); return true }
	runWait = func(argv, _ []string) bool { seen = append(seen, "wait:"+strings.Join(argv, " ")); return true }
	startCmd = func(c *exec.Cmd) error { seen = append(seen, "start:"+strings.Join(c.Args, " ")); return nil }
	shellOpen = func(u string) bool { seen = append(seen, "shell:"+u); return true }
	return &seen
}

func TestBrowserOpenNeverStartsARefusedURL(t *testing.T) {
	seen := stubRuns(t)
	for _, g := range []string{"windows", "darwin", "linux"} {
		withGOOS(t, g)
		for _, u := range []string{"-x", "file:///etc/passwd", "--help", "ms-settings:", "javascript:x"} {
			if ok, done := browserOpen(u); ok {
				done()
				t.Errorf("%s: %q opened", g, u)
			}
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("started: %q", *seen)
	}
}

func TestMacOpensThroughOsascriptOnStdin(t *testing.T) {
	seen := stubRuns(t)
	withGOOS(t, "darwin")
	t.Setenv("BROWSER", "")
	t.Setenv("TERM", "")
	ok, done := browserOpen(`https://x.test/auth/cli/choose?code=SECRET\"x`)
	defer done()
	if !ok {
		t.Fatal("not opened")
	}
	want := `stdin:/usr/bin/osascript<<open location "https://x.test/auth/cli/choose?code=SECRET%5C%22x"`
	if len(*seen) != 1 || (*seen)[0] != want {
		t.Fatalf("got %q, want %q", *seen, want)
	}
}

// S5: kill GM5 (link in osascript's argv) by exercising the real defaultRunStdin and asserting exec.Cmd.Args.
func TestMacOsascriptNeverPutsLinkInExecCmdArgv(t *testing.T) {
	parent := pageHome(t)
	withGOOS(t, "darwin")
	t.Setenv("BROWSER", "")
	t.Setenv("TERM", "")
	t.Setenv("A4SX_SESSION", "ge_sess_should_not_leak")
	oldRun, oldStart := runStdin, startCmd
	t.Cleanup(func() { runStdin, startCmd = oldRun, oldStart })
	runStdin = defaultRunStdin
	var cmds []*exec.Cmd
	var stdins []string
	startCmd = func(c *exec.Cmd) error {
		cmds = append(cmds, c)
		var b []byte
		if c.Stdin != nil {
			b, _ = io.ReadAll(c.Stdin)
		}
		stdins = append(stdins, string(b))
		return nil
	}
	url := `https://x.test/auth/cli/choose?code=` + loginCode + `&q=\"x`
	ok, done := browserOpen(url)
	defer done()
	if !ok || len(cmds) != 1 {
		t.Fatalf("ok=%v cmds=%d", ok, len(cmds))
	}
	c := cmds[0]
	if len(c.Args) != 1 || c.Args[0] != "/usr/bin/osascript" {
		t.Fatalf("osascript got extra argv: %q", c.Args)
	}
	for _, a := range c.Args {
		if strings.Contains(a, loginCode) || strings.Contains(a, "x.test") || strings.Contains(a, "https://") {
			t.Fatalf("link in osascript argv: %q", c.Args)
		}
	}
	wantScript := `open location "https://x.test/auth/cli/choose?code=` + loginCode + `&q=%5C%22x"`
	if stdins[0] != wantScript {
		t.Fatalf("stdin=%q, want %q", stdins[0], wantScript)
	}
	for _, kv := range c.Env {
		if strings.HasPrefix(kv, "A4SX_SESSION=") {
			t.Fatalf("secret leaked into osascript env: %q", kv)
		}
	}
	if left := pageDirs(t, parent); len(left) != 0 {
		t.Fatalf("unexpected page folder created: %v", left)
	}
}

// S4: on macOS without $BROWSER, failed osascript falls back to /usr/bin/open <page> (never chrome/firefox/safari).
func TestMacOsascriptFailureFallsBackToOpenPage(t *testing.T) {
	parent := pageHome(t)
	withGOOS(t, "darwin")
	t.Setenv("BROWSER", "")
	t.Setenv("TERM", "")
	oS, oW, oC, oSh := runStdin, runWait, startCmd, shellOpen
	t.Cleanup(func() { runStdin, runWait, startCmd, shellOpen = oS, oW, oC, oSh })
	osaCalls := 0
	runStdin = func(exe, text string, _ []string) bool { osaCalls++; return false }
	runWait = func(argv, _ []string) bool { t.Fatalf("unexpected runWait: %q", argv); return false }
	shellOpen = func(u string) bool { t.Fatalf("unexpected shellOpen: %q", u); return false }
	var started [][]string
	startCmd = func(c *exec.Cmd) error { started = append(started, c.Args); return nil }
	ok, done := browserOpen(loginURL)
	if !ok || osaCalls != 1 || len(started) != 1 {
		t.Fatalf("ok=%v osaCalls=%d started=%q", ok, osaCalls, started)
	}
	argv := started[0]
	if len(argv) != 2 || argv[0] != "/usr/bin/open" || filepath.Base(argv[1]) != loginPageName ||
		!strings.HasPrefix(argv[1], parent) {
		t.Fatalf("unexpected open argv: %q", argv)
	}
	if strings.Contains(strings.Join(argv, " "), loginCode) || strings.Contains(strings.Join(argv, " "), "x.test") {
		t.Fatalf("link in /usr/bin/open argv: %q", argv)
	}
	done()
	if left := pageDirs(t, parent); len(left) != 0 {
		t.Fatalf("page outlived done: %v", left)
	}
}

// S4: on Windows, $BROWSER is ignored (always uses Windows default browser route, matching Python).
func TestWindowsIgnoresBROWSEREnv(t *testing.T) {
	parent := pageHome(t)
	withGOOS(t, "windows")
	t.Setenv("BROWSER", "evil-browser %s")
	seen := stubRuns(t)
	ok, done := browserOpen(loginURL)
	defer done()
	if !ok || len(*seen) != 1 {
		t.Fatalf("ok=%v seen=%q", ok, *seen)
	}
	if strings.Contains((*seen)[0], "evil-browser") {
		t.Fatalf("Windows honoured $BROWSER: %q", *seen)
	}
	if !strings.Contains((*seen)[0], parent) || strings.Contains((*seen)[0], loginCode) {
		t.Fatalf("unexpected Windows start: %q", *seen)
	}
}

// S4: on WSL without $BROWSER or WSLg display, browserOpen uses wslview <page>, else explorer.exe $(wslpath -w <page>).
func TestWSLBrowserRoutes(t *testing.T) {
	oldLP, oldRel, oldWP := lookPath, osRelease, wslpathOutput
	t.Cleanup(func() { lookPath, osRelease, wslpathOutput = oldLP, oldRel, oldWP })
	osRelease = func() string { return "5.15.153.1-microsoft-standard-wsl2" }

	t.Run("wslview", func(t *testing.T) {
		parent := pageHome(t)
		withGOOS(t, "linux")
		t.Setenv("BROWSER", "")
		t.Setenv("DISPLAY", "")
		t.Setenv("WAYLAND_DISPLAY", "")
		lookPath = func(n string) (string, error) {
			if n == "wslview" {
				return "/usr/bin/wslview", nil
			}
			return "", exec.ErrNotFound
		}
		seen := stubRuns(t)
		ok, done := browserOpen(loginURL)
		if !ok || len(*seen) != 1 {
			t.Fatalf("ok=%v seen=%q", ok, *seen)
		}
		if !strings.HasPrefix((*seen)[0], "start:/usr/bin/wslview ") || !strings.Contains((*seen)[0], parent) ||
			strings.Contains((*seen)[0], loginCode) || strings.Contains((*seen)[0], "x.test") {
			t.Fatalf("unexpected wslview start: %q", *seen)
		}
		done()
		if left := pageDirs(t, parent); len(left) != 0 {
			t.Fatalf("page outlived done: %v", left)
		}
	})

	t.Run("explorer+wslpath", func(t *testing.T) {
		parent := pageHome(t)
		withGOOS(t, "linux")
		t.Setenv("BROWSER", "")
		t.Setenv("DISPLAY", "")
		t.Setenv("WAYLAND_DISPLAY", "")
		lookPath = func(n string) (string, error) {
			switch n {
			case "explorer.exe":
				return "/mnt/c/Windows/explorer.exe", nil
			case "wslpath":
				return "/usr/bin/wslpath", nil
			}
			return "", exec.ErrNotFound
		}
		var wpArgs []string
		wslpathOutput = func(c *exec.Cmd) ([]byte, error) {
			wpArgs = c.Args
			return []byte(`\\wsl.localhost\Ubuntu\home\me\a4sx-login-0123456789abcdef\login.html` + "\n"), nil
		}
		seen := stubRuns(t)
		ok, done := browserOpen(loginURL)
		if !ok || len(*seen) != 1 {
			t.Fatalf("ok=%v seen=%q", ok, *seen)
		}
		if len(wpArgs) != 3 || wpArgs[0] != "/usr/bin/wslpath" || wpArgs[1] != "-w" || !strings.HasPrefix(wpArgs[2], parent) {
			t.Fatalf("unexpected wslpath args: %q", wpArgs)
		}
		if strings.Contains(strings.Join(wpArgs, " "), loginCode) || strings.Contains((*seen)[0], loginCode) ||
			strings.Contains((*seen)[0], "x.test") {
			t.Fatalf("link in WSL argv: wp=%q seen=%q", wpArgs, *seen)
		}
		want := `start:/mnt/c/Windows/explorer.exe \\wsl.localhost\Ubuntu\home\me\a4sx-login-0123456789abcdef\login.html`
		if (*seen)[0] != want {
			t.Fatalf("got %q, want %q", (*seen)[0], want)
		}
		done()
		if left := pageDirs(t, parent); len(left) != 0 {
			t.Fatalf("page outlived done: %v", left)
		}
	})

	t.Run("no openers", func(t *testing.T) {
		pageHome(t)
		withGOOS(t, "linux")
		t.Setenv("BROWSER", "")
		t.Setenv("DISPLAY", "")
		t.Setenv("WAYLAND_DISPLAY", "")
		lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
		seen := stubRuns(t)
		ok, done := browserOpen(loginURL)
		done()
		if ok || len(*seen) != 0 {
			t.Fatalf("ok=%v seen=%q", ok, *seen)
		}
	})
}

func TestLinuxBrowserChoice(t *testing.T) {
	withGOOS(t, "linux")
	oldLP, oldRel := lookPath, osRelease
	t.Cleanup(func() { lookPath, osRelease = oldLP, oldRel })
	osRelease = func() string { return "6.1.0-generic" }
	have := map[string]bool{"xdg-open": true, "lynx": true}
	lookPath = func(n string) (string, error) {
		if have[n] {
			return "/usr/bin/" + n, nil
		}
		return "", exec.ErrNotFound
	}
	t.Setenv("BROWSER", "")
	t.Setenv("DISPLAY", ":0")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("TERM", "xterm")
	if got := firstCommand("https://x/y"); strings.Join(got, " ") != "/usr/bin/xdg-open https://x/y" {
		t.Fatalf("got %q", got)
	}
	if n, _ := defaultBrowserName(); n != "xdg-open" {
		t.Fatal(n)
	}
	// $BROWSER first, in its order; a %s command split as a shell would
	t.Setenv("BROWSER", "'my browser' --new-tab %s"+string(os.PathListSeparator)+"w3m")
	if got := firstCommand("https://x/y"); got != nil {
		t.Fatalf("xdg-open with $BROWSER: %q", got)
	}
	to := tryOrder()
	if to[0].name != "my browser" || strings.Join(withURL(to[0].argv, "U"), "|") != "my browser|--new-tab|U" ||
		to[1].name != "w3m" {
		t.Fatalf("%+v", to)
	}
	// without a display: only the console browsers ($TERM), which are text-mode and never run here
	t.Setenv("BROWSER", "")
	t.Setenv("DISPLAY", "")
	if n, _ := defaultBrowserName(); n != "lynx" {
		t.Fatal(n)
	}
	seen := stubRuns(t)
	ok, done := browserOpen("https://x/y")
	done()
	if !ok || len(*seen) != 1 { // xdg-open is still tried first (not WSL, no $BROWSER)
		t.Fatalf("%q", *seen)
	}
	delete(have, "xdg-open")
	ok, done = browserOpen("https://x/y")
	done()
	if ok || len(*seen) != 1 { // lynx would take over the terminal: never run
		t.Fatalf("%q", *seen)
	}
	t.Setenv("TERM", "")
	if _, ok := defaultBrowserName(); ok {
		t.Fatal("a browser without display or terminal")
	}
}

func TestNoBrowserReason(t *testing.T) {
	for _, k := range []string{"A4SX_NO_BROWSER", "SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT", "BROWSER", "DISPLAY",
		"WAYLAND_DISPLAY"} {
		t.Setenv(k, "")
	}
	if r := noBrowserReason(true); r != "--no-browser was given" {
		t.Fatal(r)
	}
	t.Setenv("A4SX_NO_BROWSER", "1")
	if r := noBrowserReason(false); r != "A4SX_NO_BROWSER is set" {
		t.Fatal(r)
	}
	t.Setenv("A4SX_NO_BROWSER", "")
	t.Setenv("SSH_TTY", "/dev/pts/1")
	if r := noBrowserReason(false); r != cli.LoginNoBrowserSSHText {
		t.Fatal(r)
	}
	t.Setenv("SSH_TTY", "")
	withGOOS(t, "linux")
	oldRel := osRelease
	t.Cleanup(func() { osRelease = oldRel })
	osRelease = func() string { return "6.1" }
	if r := noBrowserReason(false); r != cli.LoginNoBrowserDisplayText {
		t.Fatal(r)
	}
	withGOOS(t, "windows")
	if r := noBrowserReason(false); r != "" {
		t.Fatal(r)
	}
	t.Setenv("BROWSER", "lynx")
	if r := noBrowserReason(false); r != cli.LoginNoBrowserTextModeText {
		t.Fatal(r)
	}
}

func TestChildEnvCarriesNoSignin(t *testing.T) {
	in := []string{"PATH=/bin", "A4SX_SESSION=ge_sess_x", "AGENT_MDX_SESSION=ge_sess_y", "GITHUB_TOKEN=t",
		"HTTPS_PROXY=https://u:p@proxy:1", "DISPLAY=:0", "MYSQL_PWD=p", "PWD=/home", "SSH_ASKPASS=/x",
		"ANTHROPIC_API_KEY=k", "BW_SESSION=b", "XDG_SESSION_TYPE=x11"}
	got := strings.Join(childEnv(in), " ")
	if got != "PATH=/bin DISPLAY=:0 PWD=/home SSH_ASKPASS=/x XDG_SESSION_TYPE=x11" {
		t.Fatalf("got %s", got)
	}
	h := strings.Join(helperEnv([]string{"PATH=/bin", "A4SX_SESSION=s", "XDG_RUNTIME_DIR=/r", "LC_ALL=C",
		"XDG_TOKEN=t", "DISPLAY=:0"}), " ")
	if h != "PATH=/bin XDG_RUNTIME_DIR=/r LC_ALL=C" {
		t.Fatalf("helper env %s", h)
	}
}

func fakeCells(t *testing.T, tty bool, argv []string) {
	oldR, oldA, oldT, oldIn := runningCells, procArgv, terminal, stdin
	t.Cleanup(func() { runningCells, procArgv, terminal, stdin = oldR, oldA, oldT, oldIn })
	runningCells = func() []cli.RunningCell {
		return []cli.RunningCell{{InstanceID: "ins_1", Name: "reviewer", ProxyPid: 42},
			{InstanceID: "ins_2", Name: "other", ProxyPid: 43, Why: cli.RunWhyOtherUserText}}
	}
	procArgv = func(int) []string { return argv }
	terminal = func() bool { return tty }
}

func TestCellsQuestion(t *testing.T) {
	isolate(t)
	reduced := []string{"python", "ipc_proxy.py", "--mesh-cell", "ins_1", "--mesh-tier", "reduced",
		"--harness-kind", "grok"}
	var out, errb bytes.Buffer
	s := cli.Streams{Out: &out, Err: &errb}

	// no terminal: nothing asked (the line follows the store)
	fakeCells(t, false, reduced)
	if names, asked, err := askCells(s, false); err != nil || asked || names != nil || errb.Len() != 0 {
		t.Fatalf("%v %v %v %q", names, asked, err, errb.String())
	}
	// a terminal, answered yes
	fakeCells(t, true, reduced)
	stdin = strings.NewReader(" Yes \nrest")
	names, asked, err := askCells(s, false)
	if err != nil || !asked || strings.Join(names, ",") != "reviewer" {
		t.Fatalf("%v %v %v", names, asked, err)
	}
	if !strings.HasSuffix(errb.String(), "Go on? [y/N] ") || !strings.Contains(errb.String(), "(reviewer)") {
		t.Fatalf("stderr %q", errb.String())
	}
	// answered no, or the input ends, or nothing typed: the declined line, nothing stored; never a yes
	for _, in := range []string{"n\n", "", "\n", "yy\n", "ja\n"} {
		errb.Reset()
		stdin = strings.NewReader(in)
		_, _, err := askCells(s, false)
		var x *cli.ExitError
		if !errors.As(err, &x) || !strings.Contains(x.Text, "login cancelled: nothing was stored, so that cell stays") ||
			!strings.Contains(x.Text, "run `a4sx login` again and answer y") {
			t.Fatalf("%q: %v", in, err)
		}
	}
	// --yes, or a sign-in stored already: nothing asked
	stdin = strings.NewReader("n\n")
	if _, asked, err := askCells(s, true); asked || err != nil {
		t.Fatal("--yes asked")
	}
	// a proxy that keeps the sign-ins, or the full tier: not a cell that stops
	fakeCells(t, true, append(append([]string{}, reduced...), "--mesh-keep-signins"))
	if n, _ := cellsThatStop(); len(n) != 0 {
		t.Fatalf("keep-signins: %v", n)
	}
	fakeCells(t, true, []string{"x", "--mesh-tier", "full"})
	if n, _ := cellsThatStop(); len(n) != 0 {
		t.Fatalf("full tier: %v", n)
	}
}

func TestStopWarning(t *testing.T) {
	isolate(t)
	fakeCells(t, false, []string{"--mesh-tier=reduced"})
	var errb bytes.Buffer
	s := cli.Streams{Out: &errb, Err: &errb}
	stopWarning(s, []string{"reviewer"}, true)
	if errb.Len() != 0 {
		t.Fatalf("said again after a yes: %q", errb.String())
	}
	stopWarning(s, nil, false)
	if !strings.HasPrefix(errb.String(), "a4sx: note: 1 cell runs here (reviewer).") {
		t.Fatalf("%q", errb.String())
	}
}

func TestStopsLineMany(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	if l := stopsLine(names); !strings.HasPrefix(l, "9 cells run here (a, b, c, d, e, f, g, h, …). Their") {
		t.Fatal(l)
	}
	if c := restartCmds([]string{"Bad Name", "x"}, nil); c != "`a4sx launch --cell <name>`, `a4sx launch --cell x`" {
		t.Fatal(c)
	}
}

// A restart command starts the same program in the same cell: --harness for every program but Claude Code, --mesh when
// another mesh's cell has the same name.
func TestRestartNamesTheProgramAndTheMesh(t *testing.T) {
	isolate(t)
	m1, m2 := "msh_"+strings.Repeat("0", 31)+"1", "msh_"+strings.Repeat("0", 31)+"2"
	i1, i2 := "ins_"+strings.Repeat("7", 32), "ins_"+strings.Repeat("8", 32)
	for m, i := range map[string]string{m1: i1, m2: i2} {
		d := filepath.Join(cli.CellsRoot(), m)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "oc.key"), []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "oc.json"), []byte(`{"v":1,"scopes":["mesh:join"],"meshes":["`+m+
			`"],"cells":["`+i+`"],"name":"oc","instance_id":"`+i+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(cli.StoredCells()); n != 2 {
		t.Fatalf("%d cells stored", n)
	}
	for kind, want := range map[string]string{"opencode": " --harness opencode", "agy": " --harness agy",
		"codex": " --harness codex", "grok": " --harness grok", "browser": " --harness browser", "": "",
		"claude-attach": ""} {
		if got := restartFlags(i2, "oc", kind); got != " --mesh "+m2+want {
			t.Errorf("%q: %q", kind, got)
		}
		if got := restartFlags("ins_1", "alone", kind); got != want {
			t.Errorf("alone %q: %q", kind, got)
		}
	}
	fakeCells(t, true, []string{"--mesh-tier", "reduced", "--harness-kind", "opencode"})
	names, flags := cellsThatStop()
	if c := restartCmds(names, flags); c != "`a4sx launch --cell reviewer --harness opencode`" {
		t.Fatal(c)
	}
	// two running cells of one name, each with its own mesh and program
	runningCells = func() []cli.RunningCell {
		return []cli.RunningCell{{InstanceID: i1, Name: "oc", ProxyPid: 1}, {InstanceID: i2, Name: "oc", ProxyPid: 2}}
	}
	procArgv = func(pid int) []string {
		return []string{"--mesh-tier", "reduced", "--harness-kind", map[int]string{1: "opencode", 2: "agy"}[pid]}
	}
	names, flags = cellsThatStop()
	if c := restartCmds(names, flags); c != "`a4sx launch --cell oc --mesh "+m1+" --harness opencode`, "+
		"`a4sx launch --cell oc --mesh "+m2+" --harness agy`" {
		t.Fatal(c)
	}
}

// Without its own sign-in in the command, the same Antigravity cell would start on the a4sx router, which is billed.
func TestRestartKeepsThePersonsOwnSignin(t *testing.T) {
	isolate(t)
	iid := "ins_" + strings.Repeat("9", 32)
	rec := filepath.Join(cli.StateA4sx(), "agy", "own-"+iid, "signin-home.json")
	if err := os.MkdirAll(filepath.Dir(rec), 0o700); err != nil {
		t.Fatal(err)
	}
	runningCells = func() []cli.RunningCell {
		return []cli.RunningCell{{InstanceID: iid, Name: "ag", ProxyPid: 2, HarnessPid: 3}}
	}
	for _, c := range []struct{ home, runner, want string }{
		{"", "--own-signin", " --agy-auth own-signin --agy-signin-home <folder>"},
		{"/home/me/my agy", "--own-signin", " --agy-auth own-signin --agy-signin-home '/home/me/my agy'"},
		{"/home/me/my agy", "", ""}, // on the router now: an earlier start's folder doesn't count
	} {
		if c.home != "" {
			if err := os.WriteFile(rec, []byte(`{"v":1,"home":"`+c.home+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		procArgv = func(pid int) []string {
			if pid == 3 {
				return []string{"a4sx", "agy-cell-run", c.runner}
			}
			return []string{"--mesh-tier", "reduced", "--harness-kind", "agy"}
		}
		names, flags := cellsThatStop()
		if got, want := restartCmds(names, flags), "`a4sx launch --cell ag --harness agy"+c.want+"`"; got != want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

// The same table as in the Python client's test. Without --upstream an Antigravity cell on the person's own endpoint starts on
// the a4sx router, which is billed; a Grok worker without its flags isn't the same program.
func TestRestartRepeatsWhatTheRunningStartWasGiven(t *testing.T) {
	isolate(t)
	iid := "ins_" + strings.Repeat("9", 32)
	runningCells = func() []cli.RunningCell {
		return []cli.RunningCell{{InstanceID: iid, Name: "ag", ProxyPid: 2, HarnessPid: 3, LauncherPid: 4}}
	}
	for _, c := range []struct {
		kind, runner string
		typed        []string
		want         string
	}{
		{"agy", "", []string{"--upstream", "https://gemini.example", "--model=gemini-x", "--agy-env", "A B"}, " --harness agy --upstream https://gemini.example --model gemini-x --agy-env 'A B'"},
		{"agy", "", []string{"--upstream", "https://gemini.example/v1?key=SECRET", "--model", "m"}, " --harness agy --upstream <your upstream URL> --model m"},
		{"agy", "", []string{"--upstream", "https://me:SECRET@gemini.example"}, " --harness agy --upstream <your upstream URL>"},
		{"agy", "--own-signin", []string{"--agy-auth", "own-signin", "--agy-signin-home", "agy", "--agy-approve", "workdir", "--agy-workdir", "/p"}, " --harness agy --agy-auth own-signin --agy-signin-home <folder> --agy-approve workdir --agy-workdir /p"},
		{"agy", "", []string{}, " --harness agy"},
		{"agy", "", []string{"--base-url", "https://gemini.example"}, " --harness agy --upstream https://gemini.example"},
		{"agy", "", []string{"--upst=https://gemini.example", "--mesh", "m", "--agy-t", "9"}, " --harness agy --upstream https://gemini.example --agy-turn-timeout 9"},
		{"agy", "", nil, " --harness agy --upstream <your upstream URL>"}, // its start can't be read
		{"agy", "", []string{"--model", "--agy-env", "FOO"}, " --harness agy --agy-env FOO"},
		{"grok-worker", "", []string{"--grok-worker", "--grok-always"}, " --harness grok --grok-worker --grok-always-approve"},
		{"grok-worker", "", []string{"--grok-worker", "--grok-always-approve", "--worker-tasks-from", "lead", "--mesh-reduced-isolation", "--grok-worker-as-allowed"}, " --harness grok --grok-worker --grok-always-approve --worker-tasks-from lead --mesh-reduced-isolation"},
		{"grok-worker", "", []string{"--grok-worker", "--", "--grok-always-approve"}, " --harness grok --grok-worker"},
	} {
		procArgv = func(pid int) []string {
			if pid == 4 && c.typed == nil {
				return nil
			}
			return map[int][]string{2: {"--mesh-tier", "reduced", "--harness-kind", c.kind}, 3: {"a4sx", "run", c.runner}, 4: append([]string{"a4sx", "launch", "--cell", "ag"}, c.typed...)}[pid]
		}
		names, flags := cellsThatStop()
		if got, want := restartCmds(names, flags), "`a4sx launch --cell ag"+c.want+"`"; got != want {
			t.Errorf("%v\n got %s\nwant %s", c.typed, got, want)
		}
	}
}

func TestReadLine(t *testing.T) {
	r := strings.NewReader("y\r\nnext")
	if l, eof := readLine(r); l != "y" || eof {
		t.Fatal(l, eof)
	}
	if l, eof := readLine(r); l != "next" || !eof {
		t.Fatal(l, eof)
	}
}

func TestPyHelpers(t *testing.T) {
	if n, ok := pyInt(" 7 "); !ok || n != 7 {
		t.Fatal(n)
	}
	if _, ok := pyInt("1.5"); ok {
		t.Fatal("int('1.5')")
	}
	if floorDiv(-1, 60) != -1 || floorMod(-1, 60) != 59 {
		t.Fatal("floor")
	}
	if runtime.GOOS == "" {
		t.Skip()
	}
}

func TestPyIntSpecialAndRange(t *testing.T) {
	cases := []struct {
		name   string
		in     any
		want   int
		wantOK bool
	}{
		{"nan", math.NaN(), 0, false},
		{"pos_inf", math.Inf(1), 0, false},
		{"neg_inf", math.Inf(-1), 0, false},
		{"huge_json_overflow", json.Number("1e999"), 0, false},
		{"max_int64_float", float64(math.MaxInt64), 1e9, true},
		{"above_max_int64_float", float64(math.MaxInt64) * 2, 1e9, true},
		{"min_int64_float", float64(math.MinInt64), -1e9, true},
		{"huge_pos_float", 1e300, 1e9, true},
		{"huge_neg_float", -1e300, -1e9, true},
		{"just_above_clamp", 1e9 + 1, 1e9, true},
		{"just_below_clamp", -1e9 - 1, -1e9, true},
		{"normal_int", 42, 42, true},
		{"normal_int64", int64(15), 15, true},
		{"zero", 0, 0, true},
		{"negative_int", -7, -7, true},
		{"normal_json_number", json.Number("12.9"), 12, true},
		{"negative_float", -3.9, -3, true},
		{"small_negative_float", -0.5, 0, true},
		{"bool_true", true, 1, true},
		{"bool_false", false, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := pyInt(tc.in)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("pyInt(%v) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestSaveSessionWritesThroughThePrivateCreate(t *testing.T) {
	isolate(t)
	var paths []string
	old := writePrivate
	t.Cleanup(func() { writePrivate = old })
	writePrivate = func(p string, b []byte) error { paths = append(paths, p); return old(p, b) }
	if err := saveSession(cli.Streams{Out: io.Discard, Err: io.Discard}, "ge_sess_x"); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != cli.SessionFile() {
		t.Fatalf("the sign-in wasn't written through the private create: %q", paths)
	}
}

func TestMigrateConfig(t *testing.T) {
	home := isolate(t)
	nw, old := cli.CfgDirs()
	os.MkdirAll(filepath.Join(old, "sub"), 0o755)
	os.WriteFile(filepath.Join(old, "session"), []byte("ge_sess_old"), 0o644)
	os.WriteFile(filepath.Join(old, "amdx.json"), []byte(`{"base": "https://Agent-MDX.uleak.de/", "x": [1, "ü"]}`), 0o644)
	os.WriteFile(filepath.Join(old, "sub", "f"), []byte("f"), 0o644)
	var errb bytes.Buffer
	s := cli.Streams{Out: io.Discard, Err: &errb}
	if err := startup(s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "a4sx: copied your config ~") || cli.CfgDir() != nw {
		t.Fatalf("%q %s", errb.String(), cli.CfgDir())
	}
	if b, _ := os.ReadFile(filepath.Join(nw, "session")); string(b) != "ge_sess_old" {
		t.Fatal("session not copied")
	}
	if b, _ := os.ReadFile(filepath.Join(old, "amdx.json")); !strings.Contains(string(b), "uleak") {
		t.Fatal("the old dir was changed")
	}
	if b, _ := os.ReadFile(filepath.Join(nw, "amdx.json")); string(b) != "{\n  \"base\": \"session-exchange.com\",\n  \"x\": [\n    1,\n    \"\\u00fc\"\n  ]\n}" {
		t.Fatalf("legacy base: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(nw, migrationMarker)); !strings.HasPrefix(string(b), "copied from "+old+" on ") {
		t.Fatalf("marker %q", b)
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{nw: 0o700, filepath.Join(nw, "session"): 0o600,
			filepath.Join(nw, "sub"): 0o700, filepath.Join(nw, "sub", "f"): 0o600} {
			if fi, _ := os.Stat(p); fi.Mode().Perm() != want {
				t.Errorf("%s: %v", p, fi.Mode())
			}
		}
	}
	// marked: never again; an entry added to the old dir later isn't copied
	errb.Reset()
	os.WriteFile(filepath.Join(old, "apikey"), []byte("k"), 0o600)
	startup(s)
	if errb.Len() != 0 || lexists(filepath.Join(nw, "apikey")) {
		t.Fatalf("again: %q", errb.String())
	}
	// both, unmarked: only what the new dir lacks, never overwritten
	os.Remove(filepath.Join(nw, migrationMarker))
	os.WriteFile(filepath.Join(nw, "session"), []byte("ge_sess_new"), 0o600)
	startup(s)
	if b, _ := os.ReadFile(filepath.Join(nw, "session")); string(b) != "ge_sess_new" || !lexists(filepath.Join(nw, "apikey")) {
		t.Fatal("both dirs")
	}
	_ = home
}

func TestRewriteLegacyBaseOnlyTheExactApex(t *testing.T) {
	d := t.TempDir()
	leg := cli.LegacyPublicDomain
	for in, want := range map[string]bool{
		`{"base": "` + leg + `"}`: true, `{"base": " HTTP://` + leg + `// "}`: true,
		`{"base": "x.` + leg + `"}`: false, `{"base": "` + leg + `:443"}`: false, `["` + leg + `"]`: false,
		`{"base": 1}`: false, `not json`: false,
	} {
		p := filepath.Join(d, "amdx.json")
		os.WriteFile(p, []byte(in), 0o644)
		if got, err := rewriteLegacyBase(p); got != want || err != nil {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestRestartStopsAtCtrlC(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")
	sig := make(chan os.Signal, 1)
	sig <- os.Interrupt
	t0 := time.Now()
	if _, _, stopped := loginStart(cli.Streams{Out: io.Discard, Err: io.Discard}, base, cli.Obj{}, sig); stopped == nil {
		t.Fatal("not stopped")
	}
	if time.Since(t0) > time.Second {
		t.Fatal("Ctrl-C waited for the call")
	}
	// and during the back-off wait
	var n atomic.Int32
	hit := make(chan struct{}, 1)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		select {
		case hit <- struct{}{}:
		default:
		}
		w.WriteHeader(503)
		w.Write([]byte(`{"error": {"details": {"retry_after_s": 30}}}`))
	}))
	defer srv2.Close()
	go func() { <-hit; sig <- os.Interrupt }()
	t0 = time.Now()
	if _, _, stopped := loginStart(cli.Streams{Out: io.Discard, Err: io.Discard}, strings.TrimPrefix(srv2.URL, "http://"), cli.Obj{}, sig); stopped == nil || time.Since(t0) > 5*time.Second || n.Load() != 1 {
		t.Fatalf("back-off: %v %d", time.Since(t0), n.Load())
	}
}

func TestExpiresInIsBounded(t *testing.T) {
	for in, want := range map[string]time.Duration{`{}`: 600 * time.Second, `{"expires_in": 0}`: 0,
		`{"expires_in": 1e300}`:  time.Duration(maxWait * float64(time.Second)),
		`{"expires_in": -1e300}`: -time.Duration(maxWait * float64(time.Second)), `{"expires_in": 2.5}`: 2500 * time.Millisecond} {
		v, _ := cli.LoadsOrdered([]byte(in))
		if got := expiresIn(v); got != want || got < 0 && want > 0 {
			t.Errorf("%s: %v", in, got)
		}
	}
}
