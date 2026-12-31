package logincmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// textBrowsers is amdx's _TEXT_BROWSERS.
var textBrowsers = []string{"lynx", "w3m", "links", "elinks", "www-browser", "browsh"}

// What the browser rules read; tests replace them.
var (
	goos      = runtime.GOOS
	lookPath  = exec.LookPath
	osRelease = func() string {
		b, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil {
			return ""
		}
		return strings.ToLower(string(b))
	}
)

// noBrowserReason is amdx's _no_browser_reason: "" when a graphical browser can be opened on this machine, else why
// not (shown to the person).
func noBrowserReason(force bool) string {
	if force {
		return "--no-browser was given"
	}
	if v := strings.TrimSpace(os.Getenv(cli.EnvPrefix + "NO_BROWSER")); v != "" { // HINT_ENV_PREFIXES: A4SX_ only
		return cli.EnvPrefix + "NO_BROWSER is set"
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CLIENT") != "" {
		return cli.LoginNoBrowserSSHText
	}
	if goos == "linux" {
		if isWSL() { // WSL: a Windows browser is reachable through wslview or explorer.exe + wslpath
			if !found("wslview") && (!found("explorer.exe") || !found("wslpath")) {
				return "WSL without wslview"
			}
			return ""
		}
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return cli.LoginNoBrowserDisplayText
		}
	}
	name, ok := defaultBrowserName()
	if !ok {
		return cli.LoginNoBrowserNoneText
	}
	name = strings.ToLower(name)
	for _, t := range textBrowsers {
		if strings.Contains(name, t) {
			return cli.LoginNoBrowserTextModeText
		}
	}
	return ""
}

func found(name string) bool {
	_, err := lookPath(name)
	return err == nil
}

// browser is one entry of Python's webbrowser._tryorder: its name (what _no_browser_reason checks for a text-mode
// browser) and how it opens a URL.
type browser struct {
	name string
	kind string   // "generic" (run, wait, exit 0), "background" (started detached), "osascript", "windows-default"
	argv []string // the command, "%s" standing for the URL; for osascript the application ("default": the system's)
	text bool     // a console browser (registered only with $TERM): never run here
}

// tryOrder is webbrowser's _tryorder as register_standard_browsers builds it: $BROWSER's commands first, in their
// order; then the platform's (macOS: the default browser through osascript, then Chrome, Firefox, Safari; Windows:
// the shell's default, then the browsers found on PATH; Linux with a display: register_X_browsers' list); then,
// with $TERM, the console browsers.
func tryOrder() []browser {
	var out []browser
	for _, c := range strings.Split(os.Getenv("BROWSER"), string(os.PathListSeparator)) {
		if c == "" {
			continue
		}
		if strings.Contains(c, "%s") {
			f := shlexSplit(c)
			if len(f) == 0 {
				continue
			}
			kind := "generic"
			if f[len(f)-1] == "&" {
				kind, f = "background", f[:len(f)-1]
			}
			out = append(out, browser{name: f[0], kind: kind, argv: f})
			continue
		}
		out = append(out, browser{name: c, kind: "generic", argv: []string{c, "%s"}})
	}
	bg := func(n string, argv ...string) {
		if found(n) {
			if len(argv) == 0 {
				argv = []string{n, "%s"}
			}
			out = append(out, browser{name: n, kind: "background", argv: argv})
		}
	}
	switch goos {
	case "darwin":
		out = append(out, browser{name: "default", kind: "osascript", argv: []string{"default"}})
	case "windows":
		out = append(out, browser{name: "windows-default", kind: "windows-default"})
		for _, n := range []string{"firefox", "seamonkey", "mozilla", "chrome", "opera"} {
			bg(n)
		}
		if found("MicrosoftEdge.exe") {
			bg("MicrosoftEdge.exe")
		}
	default:
		if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
			bg("xdg-open")
			bg("gio", "gio", "open", "--", "%s")
			desk := ":" + os.Getenv("XDG_CURRENT_DESKTOP") + ":"
			if strings.Contains(desk, ":GNOME:") || os.Getenv("GNOME_DESKTOP_SESSION_ID") != "" {
				bg("gvfs-open")
			}
			if strings.Contains(desk, ":KDE:") || os.Getenv("KDE_FULL_SESSION") != "" {
				bg("kfmclient", "kfmclient", "openURL", "%s")
			}
			for _, n := range []string{"x-www-browser", "firefox", "iceweasel", "seamonkey", "mozilla-firefox",
				"mozilla"} {
				bg(n)
			}
			if found("kfm") {
				bg("kfm", "kfm", "-d", "0", "%s")
			} else {
				bg("konqueror", "konqueror", "--silent", "%s")
			}
			for _, n := range []string{"epiphany", "google-chrome", "chrome", "chromium", "chromium-browser",
				"opera", "microsoft-edge"} {
				bg(n)
			}
		}
	}
	if goos != "windows" && os.Getenv("TERM") != "" {
		for _, n := range []string{"www-browser", "links", "elinks", "lynx", "w3m"} {
			if found(n) {
				out = append(out, browser{name: n, kind: "generic", argv: []string{n, "%s"}, text: true})
			}
		}
	}
	return out
}

// defaultBrowserName is the name of the browser Python's webbrowser.get() picks (the first of the try order);
// false when there is none ("could not locate runnable browser").
func defaultBrowserName() (string, bool) {
	t := tryOrder()
	if len(t) == 0 {
		return "", false
	}
	return t[0].name, true
}

// shlexSplit is shlex.split (POSIX mode, no comments): quotes and backslashes as a POSIX shell reads them.
func shlexSplit(s string) []string {
	var out []string
	var cur strings.Builder
	in, quote, esc := false, rune(0), false
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc, in = false, true
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case quote == '"':
			if r == '"' {
				quote = 0
			} else if r == '\\' {
				esc = true
			} else {
				cur.WriteRune(r)
			}
		case r == '\\':
			esc, in = true, true
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// browserURLOK is amdx's _browser_url_ok: only an http(s) URL goes to a browser (a leading "-" would be an option).
func browserURLOK(u any) bool {
	s, ok := u.(string)
	return ok && (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://"))
}

// firstCommand is the command amdx's _browser_open runs itself before webbrowser's try order: xdg-open on a Linux
// desktop (not WSL, no $BROWSER) for the login page; nil elsewhere. (#3353: Windows' rundll32 with the URL is gone;
// the shell's default opens the page instead.)
func firstCommand(page string) []string {
	if goos == "linux" && os.Getenv("BROWSER") == "" && !isWSL() {
		if p, err := lookPath("xdg-open"); err == nil {
			return []string{p, page}
		}
	}
	return nil
}

func withURL(argv []string, url string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = strings.ReplaceAll(a, "%s", url)
	}
	return out
}

// isWSL reports whether this process is running on Linux under WSL (matching ipc_proxy.mesh_host_os).
func isWSL() bool {
	if goos != "linux" {
		return false
	}
	rel := strings.ToLower(osRelease())
	return strings.Contains(rel, "microsoft") || strings.Contains(rel, "wsl")
}

// osascript is the script sent to /usr/bin/osascript on its stdin (the URL never in argv), escaping \ and " as
// Python's _browser_osascript does.
func osascript(url string) string {
	url = strings.ReplaceAll(url, `\`, "%5C")
	url = strings.ReplaceAll(url, `"`, "%22")
	return `open location "` + url + `"`
}

// wslpathOutput runs wslpath (tests replace it; TestMain refuses unstubbed calls).
var wslpathOutput = func(c *exec.Cmd) ([]byte, error) { return c.Output() }

// NoBrowserReason is amdx's _no_browser_reason: "" when a graphical browser can be opened on this machine, else why
// not (shown to the person).
func NoBrowserReason(force bool) string { return noBrowserReason(force) }

// BrowserOpen is amdx's _browser_open: open url in the person's browser; true when it started, and done, which
// removes the temporary redirect page (call it when the confirmation or login ends).
func BrowserOpen(url string) (bool, func()) { return browserOpen(url) }

// browserOpen is amdx's _browser_open: open url in the person's browser; true when it started, and done, which
// removes the login page (call it when the login ends, however it ends). Never for a URL browserURLOK refuses.
// #3353: the URL is never in a spawned process's argv: every command gets the path of a private local page that
// forwards to it (newLoginPage); only macOS's osascript gets the URL, on its stdin. Every browser gets this
// environment without a4sx's own variables and anything secret-shaped (no sign-in reaches it); a console browser is
// never run (it would take over this terminal).
func browserOpen(url string) (bool, func()) { return browserOpenFor(url, false) }

// browserOpenFor is browserOpen for a login whose start reply did (tokened) or didn't carry a poll token: on
// Windows only a tokened login may fall back to the Internet Shortcut.
func browserOpenFor(url string, tokened bool) (bool, func()) {
	if !browserURLOK(url) {
		return false, func() {}
	}
	// #3370 N2: the page is made only when a command that needs it is about to run (macOS's osascript doesn't).
	// pageOK is checked on the path right before every start (_login_redirect_page_ok).
	var page *loginPage
	made := false
	pagePath := func() string {
		if !made {
			made = true
			if p, err := newLoginPage(url); err == nil {
				page = p
			}
		}
		if page == nil {
			return ""
		}
		if !page.pageOK(page.path) {
			return ""
		}
		return page.path
	}
	done := func() { page.remove() }
	env := childEnv(os.Environ())
	// macOS (without $BROWSER): osascript on stdin, else /usr/bin/open with the page path (matches Python).
	if goos == "darwin" && os.Getenv("BROWSER") == "" {
		if runStdin("/usr/bin/osascript", osascript(url), helperEnv(os.Environ())) {
			return true, done
		}
		if p := pagePath(); p != "" {
			return startDetached([]string{"/usr/bin/open", p}, env), done
		}
		return false, done
	}
	// Windows: always the default https browser route (ignores $BROWSER, matching Python's _browser_open).
	if goos == "windows" {
		if p := pagePath(); p != "" {
			return windowsDefaultOpen(page, url, env, tokened), done
		}
		return false, done
	}
	// WSL (without $BROWSER): wslview <page>, else explorer.exe $(wslpath -w <page>) (matching Python).
	if isWSL() && os.Getenv("BROWSER") == "" {
		p := pagePath()
		if p == "" {
			return false, done
		}
		if exe, err := lookPath("wslview"); err == nil {
			return startDetached([]string{exe, p}, env), done
		}
		if exe, err := lookPath("explorer.exe"); err == nil {
			if wp, err := lookPath("wslpath"); err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				c := exec.CommandContext(ctx, wp, "-w", p)
				c.Env = helperEnv(os.Environ())
				out, err := wslpathOutput(c)
				if err != nil {
					return false, done
				}
				win := strings.TrimSpace(string(out))
				return win != "" && startDetached([]string{exe, win}, env), done
			}
		}
		return false, done
	}
	if firstCommand("-") != nil {
		if p := pagePath(); p != "" {
			if startDetached(firstCommand(p), env) {
				return true, done
			}
			return false, done // Python returns here: a failed xdg-open isn't retried another way
		}
		return false, done
	}
	for _, b := range tryOrder() {
		var ok bool
		if b.text {
			continue
		}
		if b.kind == "osascript" {
			ok = runStdin("/usr/bin/osascript", osascript(url), helperEnv(os.Environ()))
		} else if p := pagePath(); p == "" {
			continue // no page: nothing but osascript may open the URL
		} else if b.kind == "background" {
			ok = startDetached(withURL(b.argv, p), env)
		} else {
			ok = runWait(withURL(b.argv, p), env)
		}
		if ok {
			return true, done
		}
	}
	return false, done
}

// runStdin runs exe with text on its stdin and waits: true on exit 0 or timeout (matching Python's
// _browser_osascript, so a slow open is never retried with a second tab). Tests may replace runStdin or stub
// startCmd directly to inspect the real exec.Cmd argv.
var runStdin = defaultRunStdin

func defaultRunStdin(exe, text string, env []string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, exe)
	c.Env = env
	c.Stdin = strings.NewReader(text)
	if err := startCmd(c); err != nil {
		return false
	}
	if c.Process == nil {
		return true
	}
	err := c.Wait()
	return err == nil || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// runWait is webbrowser's GenericBrowser: the command runs with this terminal and is waited for; true on exit 0.
var runWait = func(argv, env []string) bool {
	c := exec.Command(argv[0], argv[1:]...)
	c.Env = env
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return startCmd(c) == nil && c.Wait() == nil
}

// notifyDrop, notifyDropNames, notifyDropGit are amdx's NOTIFY_CMD_ENV_DROP, _NAMES and _GIT_CONFIG.
var (
	notifyDrop = []string{"A4SX_", "AGENT_MDX_", "POLARIS_", "AMDX_", "ANTHROPIC_", "CLAUDE_", "OPENAI_", "CODEX_",
		"GROK_", "XAI_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"}
	notifyDropNames = map[string]bool{"EMIT_TOKEN_FILE": true, "CLAUDECODE": true, "IS_SANDBOX": true,
		"GIT_CONFIG_COUNT": true, "GIT_CONFIG_PARAMETERS": true}
	secretWords    = []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "APIKEY", "BEARER", "COOKIE", "WEBHOOK"}
	secretParts    = map[string]bool{"KEY": true, "PASS": true, "PW": true, "PAT": true, "AUTH": true, "DSN": true, "SK": true, "JWT": true, "OTP": true, "TOTP": true, "HMAC": true, "SALT": true, "PRIVATE": true, "SIGNING": true, "CREDS": true, "AUTHORIZATION": true}
	secretSuffixes = []string{"KEY", "PASS", "AUTH"}
	secretNamePart = regexp.MustCompile(`[^A-Z0-9]+`)
	secretValueURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/?#@\s:]*:[^/?#@\s]*@|\bhttps?://[^/?#@\s]+@`)
)

// secretShapedName is amdx's _secret_shaped_name.
func secretShapedName(k string) bool {
	u := strings.ToUpper(k)
	for _, p := range secretNamePart.Split(u, -1) {
		if p == "" {
			continue
		}
		for _, w := range secretWords {
			if strings.Contains(p, w) {
				return true
			}
		}
		if secretParts[p] {
			return true
		}
		for _, sfx := range secretSuffixes {
			if strings.HasSuffix(p, sfx) && p != "ASKPASS" {
				return true
			}
		}
		if p == "PWD" && u != "PWD" && u != "OLDPWD" {
			return true
		}
	}
	return u == "BW_SESSION" || u == "BW_CLIENTSECRET" || strings.HasPrefix(u, "OP_SESSION_")
}

// childEnv is amdx's _notify_cmd_env: env without a4sx's and other agents' variables, a secret-shaped name, or a
// value holding a URL whose userinfo carries a secret.
func childEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		u := strings.ToUpper(k)
		drop := notifyDropNames[u] || secretShapedName(k) || secretValueURL.MatchString(v)
		for _, p := range notifyDrop {
			if strings.HasPrefix(u, p) {
				drop = true
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}

// helperEnv is amdx's _helper_env for a system helper (qrencode): only what a process needs to start, never a
// secret-shaped name.
func helperEnv(env []string) []string {
	allow := map[string]bool{"PATH": true, "HOME": true, "LANG": true, "TERM": true, "TMPDIR": true, "USER": true,
		"LOGNAME": true}
	if goos == "windows" {
		for _, n := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE",
			"APPDATA", "LOCALAPPDATA"} {
			allow[n] = true
		}
	}
	secret := regexp.MustCompile(`(?i)TOKEN|SECRET|PASSWORD|PASSWD|_KEY$|_KEY_|API_?KEY|CREDENTIAL|AGE_KEY`)
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		name := k
		if goos == "windows" {
			name = strings.ToUpper(k)
		}
		if !(allow[name] || strings.HasPrefix(name, "LC_") || strings.HasPrefix(name, "XDG_")) || secret.MatchString(k) {
			continue
		}
		out = append(out, kv)
	}
	return out
}
