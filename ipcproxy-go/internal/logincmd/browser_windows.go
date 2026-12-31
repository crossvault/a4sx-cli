package logincmd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	createNoWindow         = 0x08000000 // PF_WIN_CREATE_NO_WINDOW
	createBreakawayFromJob = 0x01000000 // PF_WIN_CREATE_BREAKAWAY_FROM_JOB
)

// startCmd is how startDetached starts a process (tests replace it).
var startCmd = func(c *exec.Cmd) error {
	hostpath.Service()
	return c.Start()
}

// browserCmd is the process startDetached starts for argv: no console window, out of any job this a4sx runs in
// (the browser outlives this command), stdin/stdout/stderr on NUL, the given environment.
func browserCmd(argv, env []string, breakaway bool, line string) *exec.Cmd {
	c := exec.Command(argv[0], argv[1:]...)
	c.Env = env
	flags := uint32(createNoWindow)
	if breakaway {
		flags |= createBreakawayFromJob
	}
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags, HideWindow: true, CmdLine: line}
	return c
}

// startDetached is amdx's _pf_win_popen_breakaway: CREATE_BREAKAWAY_FROM_JOB on top of CREATE_NO_WINDOW, and once
// more without it when the job forbids breakaway (access denied). Never waited for.
func startDetached(argv, env []string) bool { return startDetachedLine(argv, "", env) }

// startDetachedLine is startDetached with an explicit command line ("" = Go's own quoting of argv).
func startDetachedLine(argv []string, line string, env []string) bool {
	c := browserCmd(argv, env, true, line)
	err := startCmd(c)
	if err != nil && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		c = browserCmd(argv, env, false, line)
		err = startCmd(c)
	}
	if err != nil {
		return false
	}
	if c.Process != nil {
		_ = c.Process.Release()
	}
	return true
}

// shellOpen is os.startfile(url) (Python's webbrowser on Windows): ShellExecuteW with the "open" verb.
var shellOpen = func(url string) bool {
	hostpath.Service()
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return false
	}
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL) == nil
}

// explorerExe is %SystemRoot%\explorer.exe.
func explorerExe() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "explorer.exe")
}

// windowsDefaultOpen is the review's Windows login route: (1) the default https browser's own
// exe, read from the registry, started out of any job with the login page's PATH in place of %1; (2) when none
// resolves or it can't start: when this login got a poll token (the link alone can't collect a session), an
// Internet Shortcut to the link opened by the shell, else explorer.exe with the page's path only; (3) when that
// doesn't start either, false: the login prints the pairing (on Windows it always prints it too). The link itself
// never goes into an argv of ours, and without a poll token into no one's.
func windowsDefaultOpen(p *loginPage, url string, env []string, tokened bool) bool {
	if p == nil || !p.pageOK(p.path) {
		return false
	}
	if cmd, ok := defaultBrowserCommand(); ok {
		if line, argv, ok := browserLine(cmd, p.path); ok && p.pageOK(p.path) && startDetachedLine(argv, line, env) {
			return true
		}
	}
	if !tokened {
		return p.pageOK(p.path) && shellOpenPath(p.path, env)
	}
	if !p.pageOK(p.path) {
		return false
	}
	path, err := p.writeShortcut(url)
	if err != nil || !p.pageOK(path) {
		return false
	}
	return shellOpenPath(path, env)
}

// shellOpenPath opens a file of ours by its path only: explorer.exe out of any job, or ShellExecute (the path only)
// when the path holds a comma (explorer.exe splits its command line on commas, #3370 N10: a profile like
// C:\Users\smith,j) or explorer.exe can't be started.
func shellOpenPath(path string, env []string) bool {
	if !strings.Contains(path, ",") && startDetached([]string{explorerExe(), path}, env) {
		return true
	}
	return shellOpen(path)
}

// userChoiceKey is where Windows keeps the person's default https handler (its ProgId); newer Windows 11 keeps it
// in UserChoiceLatest (the ProgId value on the key itself or on its ProgId subkey), read first.
const userChoiceKey = `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice`

var userChoiceLatestKeys = []string{userChoiceKey + `Latest`, userChoiceKey + `Latest\ProgId`}

// progIDRE is Python's exact ProgId rule (_win_default_browser_command).
var progIDRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// defaultProgID is the default https ProgId: stops at the first key that has a ProgId value (UserChoiceLatest,
// UserChoiceLatest\ProgId, then UserChoice), matching Python's _win_default_browser_command.
func defaultProgID() (string, bool) {
	for _, k := range append(append([]string{}, userChoiceLatestKeys...), userChoiceKey) {
		if v, ok := regRead("HKCU", k, "ProgId"); ok {
			return v, true
		}
	}
	return "", false
}

// regRead reads a string value ("" is the key's default) under HKCU or HKCR without expanding REG_EXPAND_SZ
// (matching Python's winreg.QueryValueEx so %VAR% templates are refused). Tests replace it (a stubbed registry).
var regRead = func(root, path, name string) (string, bool) {
	k := registry.CURRENT_USER
	if root == "HKCR" {
		k = registry.CLASSES_ROOT
	}
	key, err := registry.OpenKey(k, path, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer key.Close()
	v, _, err := key.GetStringValue(name)
	if err != nil {
		return "", false
	}
	return v, true
}

// defaultBrowserCommand is the default https browser's open command: the UserChoice ProgId's shell\open\command,
// the person's own HKCU\Software\Classes entry first, then HKCR.
func defaultBrowserCommand() (string, bool) {
	prog, ok := defaultProgID()
	if !ok || !progIDRE.MatchString(prog) {
		return "", false
	}
	sub := prog + `\shell\open\command`
	for _, at := range [][2]string{{"HKCU", `Software\Classes\` + sub}, {"HKCR", sub}} {
		if c, ok := regRead(at[0], at[1], ""); ok {
			return c, true
		}
	}
	return "", false
}

// launchers run whatever they are given: a default "browser" that is one of these is refused.
var launchers = map[string]bool{"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true, "rundll32.exe": true,
	"wscript.exe": true, "cscript.exe": true, "mshta.exe": true, "explorer.exe": true, "conhost.exe": true,
	"wsl.exe": true, "bash.exe": true}

// driveExe: the program is on a local drive (C:\...): never a UNC share (\\server\...), a \\?\ or \\.\ device path,
// or a drive-relative one (matches Python's r"[A-Za-z]:\\").
var driveExe = regexp.MustCompile(`^[A-Za-z]:\\`)

// asciiPrintable: every byte of the template is printable ASCII (0x20-0x7E): no control, tab, CR/LF, format, or
// non-ASCII character (review B1c).
func asciiPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// hasControl reports whether s holds any Unicode control character (0x00-0x1F, 0x7F-0x9F) (review B1d).
func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// quotesAtTokenBounds: quotes are balanced, none escaped (\"), and every "..." span has an ASCII space or a line
// boundary on both sides (no glued quotes anywhere: -x"y", --flag="a b", "a"b, %1"", ""%1"") (review B1a).
func quotesAtTokenBounds(s string) bool {
	if strings.Count(s, `"`)%2 != 0 || strings.Contains(s, `\"`) {
		return false
	}
	for i := 0; i < len(s); {
		open := strings.IndexByte(s[i:], '"')
		if open < 0 {
			return true
		}
		open += i
		close := strings.IndexByte(s[open+1:], '"') + open + 1
		if (open > 0 && s[open-1] != ' ') || (close+1 < len(s) && s[close+1] != ' ') {
			return false
		}
		i = close + 1
	}
	return true
}

// exeOK is _win_regular_file: the browser's program exists right now as a regular file, not a link or a reparse
// point (agy r2 nit 3). Tests replace it (their programs don't exist).
var exeOK = func(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && !isReparse(fi)
}

// browserLine is the command line the shell itself would run: the registry's template (with leading/trailing ASCII
// space and tab stripped) with its one %1 replaced by the page's path, the template's own quoting kept. Verbatim
// inside the template's quotes ("%1") and right after bare --single-argument (Chromium takes the rest of its
// command line as it is, quotes included, so a quoted path would open no page); elsewhere quoted as list2cmdline
// does when it needs it. argv is the parsed form (for the process and the tests); line goes to CreateProcess as it
// is. Aligned with Python's _win_browser_cmdline (review B1a-d).
func browserLine(cmd, page string) (line string, argv []string, ok bool) {
	// B1c: strip ONLY leading/trailing ASCII space (0x20) and tab (0x09); template must be ASCII-printable.
	cmd = strings.Trim(cmd, " \t")
	if cmd == "" || !asciiPrintable(cmd) {
		return "", nil, false
	}
	// B1d: refuse any control character or double quote in the page path.
	if hasControl(page) || strings.Contains(page, `"`) {
		return "", nil, false
	}
	// B1a: balanced quotes, no \", and no glued quotes anywhere in the template.
	if !quotesAtTokenBounds(cmd) {
		return "", nil, false
	}
	var exe, rest string
	if strings.HasPrefix(cmd, `"`) {
		end := strings.IndexByte(cmd[1:], '"') + 1
		exe, rest = cmd[1:end], cmd[end+1:]
	} else {
		var found bool
		exe, rest, found = strings.Cut(cmd, " ")
		if found {
			rest = " " + rest
		}
	}
	if !driveExe.MatchString(exe) || !strings.HasSuffix(strings.ToLower(exe), ".exe") ||
		strings.Contains(exe, "%") || launchers[strings.ToLower(filepath.Base(exe))] {
		return "", nil, false
	}
	if strings.Count(rest, "%1") != 1 || strings.Count(rest, "%") != 1 {
		return "", nil, false
	}
	at := strings.Index(rest, "%1")
	before, after := rest[:at], rest[at+2:]
	var quoted bool
	switch {
	case strings.HasSuffix(before, ` "`) && strings.HasPrefix(after, `"`) && (len(after) == 1 || after[1] == ' '):
		quoted = true
	case strings.HasSuffix(before, " ") && (after == "" || after[0] == ' '):
		quoted = false
	default:
		return "", nil, false // %1 inside a token
	}
	// B1b: --single-argument ONLY as exact bare lowercase token right before bare, last %1 with exactly one ASCII
	// space; any other "single-argument" substring (any case, quoted, doubled, two spaces, -single-argument,
	// /single-argument, extra flags after %1, quoted "%1") is refused.
	single := false
	lowerRest := strings.ToLower(rest)
	if strings.Contains(lowerRest, "single-argument") {
		if quoted || after != "" || strings.Count(lowerRest, "single-argument") != 1 ||
			!strings.HasSuffix(before, " --single-argument ") {
			return "", nil, false
		}
		single = true
	}
	if !exeOK(exe) {
		return "", nil, false
	}
	argv, err := decompose(cmd)
	if err != nil || len(argv) < 2 || argv[0] != exe {
		return "", nil, false
	}
	idx := -1
	for i := 1; i < len(argv); i++ {
		if argv[i] == "%1" {
			if idx >= 0 {
				return "", nil, false
			}
			idx = i
		}
	}
	if idx < 0 {
		return "", nil, false
	}
	argv[idx] = page
	rep := page
	if !quoted && !single {
		rep = list2cmdlineArg(page)
	}
	line = cmd[:len(cmd)-len(rest)] + before + rep + after
	if !single { // the line reads back as the parsed template with the page in place of %1
		back, err := decompose(line)
		if err != nil || strings.Join(back, "\x00") != strings.Join(argv, "\x00") {
			return "", nil, false
		}
	}
	return line, argv, true
}

// list2cmdlineArg is subprocess.list2cmdline for one argument: quoted only when it needs it (a space, a tab, or
// empty), backslashes before a quote and at a quoted end doubled.
func list2cmdlineArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t") {
		return escapeQuotes(a)
	}
	return `"` + escapeQuotes(a) + strings.Repeat(`\`, trailingBackslashes(a)) + `"`
}

// escapeQuotes: a double quote gets a backslash, and the backslashes before it are doubled (list2cmdline).
func escapeQuotes(a string) string {
	var b strings.Builder
	bs := 0
	for _, r := range a {
		switch r {
		case '\\':
			bs++
			continue
		case '"':
			b.WriteString(strings.Repeat(`\`, bs*2) + `\"`)
		default:
			b.WriteString(strings.Repeat(`\`, bs))
			b.WriteRune(r)
		}
		bs = 0
	}
	b.WriteString(strings.Repeat(`\`, bs))
	return b.String()
}

func trailingBackslashes(a string) int {
	return len(a) - len(strings.TrimRight(a, `\`))
}

// writeShortcut writes the fallback Internet Shortcut next to the page: exactly "[InternetShortcut]\r\nURL=<link>\r\n",
// created exclusively in the private folder. Refused: CR, LF, NUL, non-ASCII, non-http(s).
// Windows only, and acceptable there: the shell hands the link to the browser on its command line, which other
// standard users can't read (unlike /proc on Linux). agy's Win11 check for the review: a second,
// non-admin account gets nothing from CIM/WMI and ACCESS_DENIED from NtQueryInformationProcess(60) for another
// user's process, and can't open the private login folder. The file itself is private like the page and goes with it.
func (p *loginPage) writeShortcut(url string) (string, error) {
	if strings.ContainsAny(url, "\r\n\x00") || !isASCII(url) || !browserURLOK(url) {
		return "", errBadShortcutURL
	}
	path := filepath.Join(p.dir, loginPageURLName)
	f, err := cli.CreatePrivateFile(path)
	if err != nil {
		return "", err
	}
	_, werr := f.Write(shortcutBytes(url))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return "", werr
	}
	return path, nil
}

// isASCII: the shortcut is written in ASCII, as the twin's .encode("ascii").
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

var errBadShortcutURL = os.ErrInvalid // never printed: the login prints the pairing instead

// decompose is CommandLineToArgvW.
func decompose(line string) ([]string, error) { return windows.DecomposeCommandLine(line) }
