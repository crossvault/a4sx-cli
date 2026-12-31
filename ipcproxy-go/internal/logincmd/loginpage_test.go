package logincmd

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// #3353: the login URL, and so the code in it, is never in a spawned process's argv.

const loginCode = "LCODE7f3a9"

var loginURL = "https://x.test/auth/cli/choose?code=" + loginCode + "&q=\"a'b<c>"

// pageHome points the login page's parent at a fresh folder (HOME on POSIX, %TEMP% on Windows).
func pageHome(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR"} {
		t.Setenv(k, d)
	}
	return d
}

func pageDirs(t *testing.T, parent string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(parent, loginPagePrefix+"*"))
	return m
}

// Every way a browser is started, on every OS: no argv holds the URL or the code; each gets the page's path. Only
// macOS's osascript has the URL, on its stdin.
func TestNoLoginURLInAnyArgv(t *testing.T) {
	oldLP, oldRel := lookPath, osRelease
	t.Cleanup(func() { lookPath, osRelease = oldLP, oldRel })
	osRelease = func() string { return "6.1.0-generic" }
	have := map[string]bool{}
	lookPath = func(n string) (string, error) {
		if have[n] {
			return "/usr/bin/" + n, nil
		}
		return "", exec.ErrNotFound
	}
	for _, tc := range []struct {
		name, goos, browser, display string
		have                         []string
	}{
		{name: "linux xdg-open", goos: "linux", display: ":0", have: []string{"xdg-open"}},
		{name: "linux $BROWSER %s", goos: "linux", display: ":0", browser: "mybrowser --new %s"},
		{name: "linux $BROWSER %s &", goos: "linux", display: ":0", browser: "mybrowser %s &"},
		{name: "linux $BROWSER plain", goos: "linux", browser: "mybrowser"},
		{name: "linux firefox", goos: "linux", display: ":0", have: []string{"firefox"}},
		{name: "wsl $BROWSER", goos: "linux", browser: "wslview"},
		{name: "windows default", goos: "windows"},
		{name: "darwin osascript", goos: "darwin"},
		{name: "darwin $BROWSER", goos: "darwin", browser: "open -a Safari %s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := pageHome(t)
			withGOOS(t, tc.goos)
			t.Setenv("BROWSER", tc.browser)
			t.Setenv("DISPLAY", tc.display)
			t.Setenv("WAYLAND_DISPLAY", "")
			t.Setenv("TERM", "")
			have = map[string]bool{}
			for _, h := range tc.have {
				have[h] = true
			}
			seen := stubRuns(t)
			ok, done := browserOpen(loginURL)
			if !ok || len(*seen) == 0 {
				t.Fatalf("nothing opened: %v %q", ok, *seen)
			}
			dirs := pageDirs(t, parent)
			for _, s := range *seen {
				if strings.HasPrefix(s, "stdin:") {
					continue // osascript reads the URL from its stdin
				}
				if strings.Contains(s, loginCode) || strings.Contains(s, "x.test") {
					t.Errorf("the URL or the code is in an argv: %q", s)
				}
				// on Windows with no default browser in the (stubbed, empty) registry: the shortcut beside the page
				if len(dirs) != 1 || !strings.Contains(s, filepath.Join(dirs[0], loginPageName)) &&
					!(tc.goos == "windows" && strings.Contains(s, filepath.Join(dirs[0], loginPageURLName))) {
					t.Errorf("not the page's path: %q (pages %v)", s, dirs)
				}
			}
			done()
			if left := pageDirs(t, parent); len(left) != 0 {
				t.Errorf("the page outlived done: %v", left)
			}
		})
	}
}

// The page: a meta refresh and a plain link, HTML-escaped as Python's html.escape; no script; the code in exactly
// those two places.
func TestLoginPageContent(t *testing.T) {
	page := string(loginPageHTML(loginURL))
	if strings.Contains(strings.ToLower(page), "<script") {
		t.Fatal("a script in the login page")
	}
	if n := strings.Count(page, loginCode); n != 2 {
		t.Fatalf("the code appears %d times", n)
	}
	esc := "https://x.test/auth/cli/choose?code=" + loginCode + "&amp;q=&quot;a&#x27;b&lt;c&gt;"
	if !strings.Contains(page, `<meta http-equiv="refresh" content="0; url=`+esc+`">`) ||
		!strings.Contains(page, `<a href="`+esc+`">`) {
		t.Fatalf("page %q", page)
	}
}

// The page's folder and file are private from the start, and the file is the page.
func TestLoginPageIsPrivate(t *testing.T) {
	parent := pageHome(t)
	p, err := newLoginPage(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	defer p.remove()
	if filepath.Dir(p.dir) != parent || !strings.HasPrefix(filepath.Base(p.dir), loginPagePrefix) {
		t.Fatalf("dir %s", p.dir)
	}
	if !cli.PrivateDirOK(p.dir) || !cli.PrivateFileOK(p.path) {
		t.Fatalf("not private: %s", p.dir)
	}
	if runtime.GOOS != "windows" { // #3370 N1: exactly, not just "no group/other write"
		di, _ := os.Stat(p.dir)
		fi, _ := os.Stat(p.path)
		if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
			t.Fatalf("modes %v %v", di.Mode().Perm(), fi.Mode().Perm())
		}
	}
	b, _ := os.ReadFile(p.path)
	if string(b) != string(loginPageHTML(loginURL)) {
		t.Fatal("not the page")
	}
}

// At the start of every login, the folders killed logins left behind go, of any age: only real folders of ours.
// A link of that name stays (and what it points at), as do a file and other names; the new page is there after.
func TestLoginPageSweep(t *testing.T) {
	parent := pageHome(t)
	old := time.Now().Add(-loginPageStale - time.Minute)
	stale := filepath.Join(parent, loginPagePrefix+"0123456789abcdef")
	_ = os.Mkdir(stale, 0o700)
	_ = os.WriteFile(filepath.Join(stale, loginPageName), []byte("old"), 0o600)
	_ = os.Chtimes(stale, old, old) // older than 2 h: a killed login's, page and folder go
	// never recursive (_login_redirect_remove): the page goes, the folder stays while anything else is in it
	crowded := filepath.Join(parent, loginPagePrefix+"5555555555555555")
	_ = os.MkdirAll(filepath.Join(crowded, "sub"), 0o700)
	_ = os.WriteFile(filepath.Join(crowded, loginPageName), []byte("old"), 0o600)
	_ = os.Chtimes(crowded, old, old)
	fresh := filepath.Join(parent, loginPagePrefix+"1111111111111111")
	_ = os.Mkdir(fresh, 0o700) // a concurrent login's page (#3370 S1): kept
	file := filepath.Join(parent, loginPagePrefix+"2222222222222222")
	_ = os.WriteFile(file, []byte("x"), 0o600)
	other := filepath.Join(parent, "a4sx-other")
	_ = os.Mkdir(other, 0o700)
	target := filepath.Join(t.TempDir(), "target")
	_ = os.Mkdir(target, 0o700)
	_ = os.WriteFile(filepath.Join(target, "keep"), []byte("k"), 0o600)
	link := filepath.Join(parent, loginPagePrefix+"3333333333333333")
	// not the twin's exact shape (a4sx-login- + 16 lowercase hex): never touched, however old
	odd := filepath.Join(parent, loginPagePrefix+"old")
	_ = os.Mkdir(odd, 0o700)
	_ = os.Chtimes(odd, old, old)
	upper := filepath.Join(parent, loginPagePrefix+"FEDCBA9876543210")
	_ = os.Mkdir(upper, 0o700)
	_ = os.Chtimes(upper, old, old)
	// #3370 S5: the link's target is a stale-shaped, OLD login folder with its page, so the age check can't hide a
	// sweep that follows the link: only the link check keeps it
	_ = os.WriteFile(filepath.Join(target, loginPageName), []byte("target's"), 0o600)
	_ = os.Chtimes(target, old, old)
	linked := os.Symlink(target, link) == nil
	if linked {
		// a link inside a stale folder: never followed, never removed (the folder isn't emptied by force)
		_ = os.Symlink(target, filepath.Join(crowded, "sub", "into"))
	}
	// making a page doesn't sweep (#3379 review 3): only a login's start does
	p, err := newLoginPage(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	defer p.remove()
	if _, err := os.Lstat(stale); err != nil {
		t.Fatal("making a page swept")
	}
	sweepLoginPages(parent)
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Error("a stale login folder was kept")
	}
	if _, err := os.Lstat(filepath.Join(crowded, loginPageName)); !os.IsNotExist(err) {
		t.Error("a stale page was kept")
	}
	for _, keep := range []string{file, other, fresh, odd, upper, filepath.Join(crowded, "sub"),
		filepath.Join(target, "keep"), filepath.Join(target, loginPageName)} {
		if _, err := os.Lstat(keep); err != nil {
			t.Errorf("%s was removed", keep)
		}
	}
	if linked {
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Error("a link named like a login folder was removed")
		}
	}
	if _, err := os.Stat(p.path); err != nil {
		t.Error("the new page is gone")
	}
}

// The page goes when the login ends, on every path: signed in, an error, Ctrl-C (before the wait starts and while it
// waits), SIGTERM and SIGHUP (#3370 S2; signals on POSIX). The clock is never changed while Login runs (#3370 B2:
// -race): the error is the server's 500 on /library/ensure after the sign-in.
func TestLoginRemovesThePageOnEveryPath(t *testing.T) {
	for _, end := range []string{"signed in", "error", "early ctrl-c", "ctrl-c", "sigterm", "sighup"} {
		t.Run(end, func(t *testing.T) {
			sigEnd := end != "signed in" && end != "error"
			if sigEnd && runtime.GOOS == "windows" {
				t.Skip("no signal to oneself on Windows")
			}
			if end == "sighup" { // ignored from the start (nohup), the login would leave it alone: Notify clears that
				hup := make(chan os.Signal, 1)
				signal.Notify(hup, syscall.SIGHUP)
				defer signal.Stop(hup)
			}
			isolate(t)
			parent := pageHome(t)
			withGOOS(t, "windows") // the shell's default browser: stubbed below
			t.Setenv("A4SX_NO_BROWSER", "")
			_ = os.Unsetenv("A4SX_NO_BROWSER")
			for _, k := range []string{"SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"} {
				t.Setenv(k, "")
				_ = os.Unsetenv(k)
			}
			seen := stubRuns(t)
			opened := make(chan struct{}, 1)
			startCmd = func(c *exec.Cmd) error { // explorer.exe with the page (the shell's default browser)
				*seen = append(*seen, "start:"+strings.Join(c.Args, " "))
				if end == "early ctrl-c" { // before the wait has started: the page exists, poll isn't running yet
					sendSignal(t, "int")
				}
				opened <- struct{}{}
				return nil
			}
			oldEvery := pollEvery
			pollEvery = 10 * time.Millisecond // set before Login starts, put back after it has ended
			defer func() { pollEvery = oldEvery }()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/auth/cli/start":
					_, _ = io.WriteString(w, `{"code":"c1","user_code":"AB-CD","expires_in":600,"login_url":"`+
						strings.ReplaceAll(loginURL, `"`, `\"`)+`"}`)
				case r.URL.Path == "/auth/cli/poll" && (end == "signed in" || end == "error"):
					_, _ = io.WriteString(w, `{"session":"ge_sess_`+strings.Repeat("s", 40)+`"}`)
				case r.URL.Path == "/auth/cli/poll":
					w.WriteHeader(202)
					_, _ = io.WriteString(w, `{}`)
				case r.URL.Path == "/library/ensure" && end == "error":
					w.WriteHeader(500)
					_, _ = io.WriteString(w, `{}`)
				case r.URL.Path == "/accounts/me", r.URL.Path == "/library/ensure":
					_, _ = io.WriteString(w, `{}`)
				default:
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			base := strings.TrimPrefix(srv.URL, "http://")
			doneC := make(chan error, 1)
			go func() {
				_, err := Login(cli.Streams{Out: io.Discard, Err: io.Discard}, []string{"--base", base, "--yes"})
				doneC <- err
			}()
			select {
			case <-opened:
			case <-time.After(15 * time.Second):
				t.Fatal("the browser was never opened")
			}
			switch end {
			case "ctrl-c":
				time.Sleep(100 * time.Millisecond)
				sendSignal(t, "int")
			case "sigterm":
				time.Sleep(100 * time.Millisecond)
				sendSignal(t, "term")
			case "sighup":
				time.Sleep(100 * time.Millisecond)
				sendSignal(t, "hup")
			}
			var err error
			select {
			case err = <-doneC:
			case <-time.After(20 * time.Second):
				t.Fatal("the login didn't end")
			}
			if (end == "signed in") != (err == nil) {
				t.Fatalf("%s: err %v", end, err)
			}
			// as cli/amdx.py: Ctrl-C is "login cancelled"; SIGTERM and SIGHUP end silently with 128 + the signal
			var ee *cli.ExitError
			wantStatus := map[string]int{"sigterm": 143, "sighup": 129}[end]
			if wantStatus != 0 && !(errors.As(err, &ee) && ee.Status == wantStatus && ee.Text == "") {
				t.Fatalf("%s: %#v, want a silent exit %d", end, err, wantStatus)
			}
			if (end == "ctrl-c" || end == "early ctrl-c") && !strings.Contains(fmt.Sprint(err), "login cancelled") {
				t.Fatalf("%s: %v", end, err)
			}
			if left := pageDirs(t, parent); len(left) != 0 {
				t.Fatalf("the login page outlived the login (%s): %v", end, left)
			}
		})
	}
}

// #3370 B1: qrencode gets the sign-in link on stdin, never in argv, with and without the server's short_url.
func TestQRCodeTextIsOnStdin(t *testing.T) {
	oldLP, oldQR := lookPath, qrOutput
	t.Cleanup(func() { lookPath, qrOutput = oldLP, oldQR })
	lookPath = func(n string) (string, error) { return "/usr/bin/" + n, nil }
	for _, short := range []string{"", "https://x.test/auth/cli/d/AB-CD"} {
		var args []string
		var stdin string
		qrOutput = func(c *exec.Cmd) ([]byte, error) {
			args = c.Args
			b, _ := io.ReadAll(c.Stdin)
			stdin = string(b)
			return []byte("QR\n"), nil
		}
		r := cli.Obj{{K: "login_url", V: loginURL}, {K: "user_code", V: "AB-CD"}}
		want := loginURL
		if short != "" {
			r = append(r, pyjsonKV("short_url", short))
			want = short
		}
		if err := showPairing(cli.Streams{Out: io.Discard, Err: io.Discard}, r, "no display", false); err != nil {
			t.Fatal(err)
		}
		if strings.Join(args, " ") != "/usr/bin/qrencode -t UTF8 -m 1" || stdin != want {
			t.Fatalf("argv %q stdin %q", args, stdin)
		}
		for _, a := range args {
			if strings.Contains(a, loginCode) || strings.Contains(a, "AB-CD") || strings.Contains(a, "x.test") {
				t.Fatalf("the link is in qrencode's argv: %q", args)
			}
		}
	}
}

// #3370 S3a: with no page (its folder can't be made) nothing but osascript runs: never the URL in an argv instead.
func TestNoPageMeansNoArgvFallback(t *testing.T) {
	oldLP, oldRel := lookPath, osRelease
	t.Cleanup(func() { lookPath, osRelease = oldLP, oldRel })
	osRelease = func() string { return "6.1.0-generic" }
	lookPath = func(n string) (string, error) { return "/usr/bin/" + n, nil }
	missing := filepath.Join(t.TempDir(), "gone", "deeper")
	for _, k := range []string{"HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR"} {
		t.Setenv(k, missing)
	}
	for _, g := range []string{"linux", "windows"} {
		withGOOS(t, g)
		t.Setenv("BROWSER", "")
		t.Setenv("DISPLAY", ":0")
		t.Setenv("TERM", "")
		seen := stubRuns(t)
		ok, done := browserOpen(loginURL)
		done()
		if ok || len(*seen) != 0 {
			t.Fatalf("%s: opened %v with %q", g, ok, *seen)
		}
	}
}

// #3370 S3b: the page file is made with O_EXCL|O_NOFOLLOW (cli.CreatePrivateFile): a planted file or link at its
// path is never written through.
func TestPageFileIsNeverWrittenThroughAPlant(t *testing.T) {
	d := t.TempDir()
	planted := filepath.Join(d, loginPageName)
	_ = os.WriteFile(planted, []byte("planted"), 0o600)
	if f, err := cli.CreatePrivateFile(planted); err == nil {
		f.Close()
		t.Fatal("an existing file was opened for the page")
	}
	if b, _ := os.ReadFile(planted); string(b) != "planted" {
		t.Fatal("the planted file changed")
	}
	target := filepath.Join(d, "target")
	_ = os.WriteFile(target, []byte("keep"), 0o600)
	link := filepath.Join(d, "link.html")
	if os.Symlink(target, link) != nil {
		t.Skip("no symlink here")
	}
	if f, err := cli.CreatePrivateFile(link); err == nil {
		f.Close()
		t.Fatal("a link was opened for the page")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the link's target changed")
	}
}

// #3370 N2: on macOS with only osascript, no page folder is made at all.
func TestMacMakesNoPageFolder(t *testing.T) {
	parent := pageHome(t)
	withGOOS(t, "darwin")
	t.Setenv("BROWSER", "")
	t.Setenv("TERM", "")
	seen := stubRuns(t)
	ok, done := browserOpen(loginURL)
	defer done()
	if !ok || len(*seen) != 1 || !strings.HasPrefix((*seen)[0], "stdin:") {
		t.Fatalf("%v %q", ok, *seen)
	}
	if left := pageDirs(t, parent); len(left) != 0 {
		t.Fatalf("a page folder on macOS: %v", left)
	}
}

// The page is exactly the approved bytes, and what the Python twin writes: LF, html.escape'd URL,
// one newline after </html>.
func TestLoginPageMatchesTheStampedBytes(t *testing.T) {
	const u = `https://x.test/a?b=1&c="d'<e>`
	const e = `https://x.test/a?b=1&amp;c=&quot;d&#x27;&lt;e&gt;`
	want := "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">\n" +
		"<meta http-equiv=\"refresh\" content=\"0; url=" + e + "\">\n<title>a4sx sign-in</title></head>\n" +
		"<body><a href=\"" + e + "\">Continue to the a4sx sign-in</a></body></html>\n"
	if got := string(loginPageHTML(u)); got != want {
		t.Fatalf("page\n%q\nwant\n%q", got, want)
	}
}

// #3370 S3c: the sweep removes only folders of ours (a folder of another uid can't be made without root: the
// ownership check is stubbed to say "not ours").
func TestLoginPageSweepLeavesOthersFolders(t *testing.T) {
	parent := pageHome(t)
	theirs := filepath.Join(parent, loginPagePrefix+"4444444444444444")
	_ = os.Mkdir(theirs, 0o700)
	old := time.Now().Add(-loginPageStale - time.Hour)
	_ = os.Chtimes(theirs, old, old)
	orig := sweepOwned
	sweepOwned = func(p string, _ os.FileInfo) bool { return p != theirs }
	defer func() { sweepOwned = orig }()
	sweepLoginPages(parent)
	if _, err := os.Lstat(theirs); err != nil {
		t.Fatal("another user's folder was removed")
	}
}

func pyjsonKV(k string, v any) pyjson.KV { return pyjson.KV{K: k, V: v} }

// LOGIN_REDIRECT_STALE_S: a folder an hour old may still be a live login's (up to six pairings of ~10 min); it
// stays. Only one past 2 h goes.
func TestAnHourOldLoginFolderStays(t *testing.T) {
	if loginPageStale != 2*time.Hour {
		t.Fatalf("loginPageStale = %v", loginPageStale)
	}
	parent := pageHome(t)
	young := filepath.Join(parent, loginPagePrefix+"0123456789abcdef")
	_ = os.Mkdir(young, 0o700)
	_ = os.WriteFile(filepath.Join(young, loginPageName), []byte("live"), 0o600)
	h := time.Now().Add(-time.Hour - 50*time.Minute)
	_ = os.Chtimes(young, h, h)
	sweepLoginPages(parent)
	if _, err := os.Stat(filepath.Join(young, loginPageName)); err != nil {
		t.Fatalf("a live login's page went: %v", err)
	}
}

// On Windows the pairing is printed even when a browser was started (it may not come up).
func TestWindowsAlwaysPrintsThePairing(t *testing.T) {
	isolate(t)
	oldQR := qrOutput
	qrOutput = func(*exec.Cmd) ([]byte, error) { return nil, exec.ErrNotFound }
	defer func() { qrOutput = oldQR }()
	r := cli.Obj{{K: "login_url", V: loginURL}, {K: "short_url", V: "https://x.test/s/AB"}, {K: "user_code", V: "AB-CD"}}
	for _, g := range []string{"windows", "linux"} {
		withGOOS(t, g)
		var out strings.Builder
		if err := showPairing(cli.Streams{Out: &out, Err: &out}, r, "", false); err != nil {
			t.Fatal(err)
		}
		has := strings.Contains(out.String(), sprintf(cli.LoginAnyDeviceText, "https://x.test/s/AB"))
		if has != (g == "windows") {
			t.Fatalf("%s: pairing printed=%v:\n%s", g, has, out.String())
		}
	}
}
