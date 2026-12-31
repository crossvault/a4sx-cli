// Package cli is the Go a4sx CLI's shared ground (M2b): where its files are, the server it talks to, the sign-in it
// sends, the HTTP client, and the refusal and --json error contract of cli/amdx.py. The commands themselves live in
// internal/cli/meshcmd and friends; cmd/a4sx dispatches to them.
package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// EnvPrefixes is amdx's ENV_PREFIXES: the new prefix, then the agent-mdx names.
var EnvPrefixes = []string{EnvPrefix, "AGENT_MDX_"}

var (
	legacyEnvMu     sync.Mutex
	legacyEnvWarned = map[string]bool{}
	legacyEnvArgv   []string
	legacyEnvErr    io.Writer
)

// SetInvocationContext records the active CLI argv and stderr stream so EnvSrc suppresses
// AGENT_MDX_* deprecation notices under --json and writes to the active stderr stream.
// Returns a restore function for defer.
func SetInvocationContext(argv []string, errW io.Writer) func() {
	legacyEnvMu.Lock()
	prevArgv, prevErr := legacyEnvArgv, legacyEnvErr
	legacyEnvArgv, legacyEnvErr = argv, errW
	legacyEnvMu.Unlock()
	return func() {
		legacyEnvMu.Lock()
		legacyEnvArgv, legacyEnvErr = prevArgv, prevErr
		legacyEnvMu.Unlock()
	}
}

// ResetLegacyEnvWarnings clears the once-per-var deprecation notice cache (for tests).
func ResetLegacyEnvWarnings() {
	legacyEnvMu.Lock()
	legacyEnvWarned = map[string]bool{}
	legacyEnvMu.Unlock()
}

func hintsDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("A4SX_HINTS"))) {
	case "0", "false", "no", "off":
		return true
	}
	return false
}

// HasJSONFlag reports whether args has --json before any "--".
func HasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" {
			return true
		}
	}
	return false
}

// IsJSONInvocation reports whether the active CLI invocation has --json set.
func IsJSONInvocation() bool {
	legacyEnvMu.Lock()
	args := legacyEnvArgv
	legacyEnvMu.Unlock()
	if args == nil && len(os.Args) > 1 {
		args = os.Args[1:]
	}
	return HasJSONFlag(args)
}

func warnLegacyEnv(oldKey, newKey string) {
	if hintsDisabled() {
		return
	}
	legacyEnvMu.Lock()
	if legacyEnvWarned[oldKey] {
		legacyEnvMu.Unlock()
		return
	}
	args := legacyEnvArgv
	if args == nil && len(os.Args) > 1 {
		args = os.Args[1:]
	}
	if HasJSONFlag(args) {
		legacyEnvMu.Unlock()
		return
	}
	w := legacyEnvErr
	if w == nil {
		w = os.Stderr
	}
	legacyEnvWarned[oldKey] = true
	legacyEnvMu.Unlock()
	fmt.Fprintln(w, Format(EnvLegacyWarnText, "prog", Prog, "old", oldKey, "new", newKey))
}

// EnvSrc is amdx's _env_src: (the variable that supplied a value, the value). Unset everywhere: the primary name and "".
func EnvSrc(name string) (string, string) {
	for _, p := range EnvPrefixes {
		if v := strings.TrimSpace(os.Getenv(p + name)); v != "" {
			if p == "AGENT_MDX_" && EnvPrefixes[0] != "AGENT_MDX_" {
				warnLegacyEnv(p+name, EnvPrefixes[0]+name)
			}
			return p + name, v
		}
	}
	return EnvPrefixes[0] + name, ""
}

// Env is amdx's _env: the first non-blank of A4SX_<name>, AGENT_MDX_<name>.
func Env(name string) string {
	_, v := EnvSrc(name)
	return v
}

// Win is pf_win.
func Win() bool { return runtime.GOOS == "windows" }

// Home is os.path.expanduser("~") as Python resolves it: USERPROFILE on Windows (Python 3.8+ ignores HOME there),
// else HOME.
func Home() string {
	if Win() {
		if h := os.Getenv("USERPROFILE"); h != "" {
			return h
		}
		if d, p := os.Getenv("HOMEDRIVE"), os.Getenv("HOMEPATH"); d != "" && p != "" {
			return d + p
		}
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

// CfgDirs is amdx's _cfg_dirs: (new, old) config dirs, ~/.config/a4sx and ~/.config/agent-mdx.
// $XDG_CONFIG_HOME doesn't move them: the proxy's DefaultFlows looks in the same place.
func CfgDirs() (string, string) {
	return filepath.Join(Home(), ".config", BrandSlug), filepath.Join(Home(), ".config", LegacySlug)
}

// CfgDir is amdx's CFG_DIR (_pick_cfg_dir): the new dir, unless only the old one exists.
func CfgDir() string {
	nw, old := CfgDirs()
	if isDir(nw) || !isDir(old) {
		return nw
	}
	return old
}

// FlowsFile is amdx's _mesh_flows_paths(island)[0]: the rules file a4sx writes. The legacy folder counts only
// when the new one simply doesn't exist, not when it can't be followed or looked at.
func FlowsFile(island string) string {
	dir, _ := CfgDirs()
	if !pf.LeadsNowhere(filepath.Join(dir, "mesh")) {
		dir = CfgDir()
	}
	return filepath.Join(dir, "mesh", island, "flows.json")
}

// ProxyRunArgv is amdx's _ipc_run_argv: how every start of an ipc-proxy begins, with the rules file a4sx writes.
func ProxyRunArgv(proxy, name, island string) []string {
	flows := FlowsFile(island)
	if p, err := filepath.Abs(flows); err == nil {
		flows = p
	}
	return []string{proxy, "run", "--agent", name, "--island", island, "--flows", flows}
}

// SessionFile is amdx's SESSION_FILE; LibFile its LIB_FILE (amdx.json: the saved base).
func SessionFile() string { return filepath.Join(CfgDir(), "session") }

// LibFile is amdx's LIB_FILE.
func LibFile() string { return filepath.Join(CfgDir(), "amdx.json") }

// StateHome is amdx's _state_home: $XDG_STATE_HOME, else ~/.local/state; on Windows $XDG_STATE_HOME, else
// %LOCALAPPDATA% (per machine, never roamed).
func StateHome() string {
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		return v
	}
	if Win() {
		return winLocal()
	}
	return filepath.Join(Home(), ".local", "state")
}

func winLocal() string {
	if v := os.Getenv("LOCALAPPDATA"); v != "" {
		return v
	}
	return filepath.Join(Home(), "AppData", "Local")
}

// StateA4sx is <state>/a4sx, the root of the cell keys, cells.json and the attach store.
func StateA4sx() string { return filepath.Join(StateHome(), BrandSlug) }

// Tilde is amdx's _tilde: a path below the home shown as ~/….
func Tilde(path string) string {
	return tildeWith(path, Home(), string(os.PathSeparator), Win())
}

func tildeWith(path, home, sep string, win bool) string {
	if win {
		return tildeForHome(path, home, true)
	}
	if home == "" || home == "/" {
		return path
	}
	h := strings.TrimRight(home, sep)
	if h == "" {
		return path
	}
	if strings.HasPrefix(path, h+sep) {
		return "~" + path[len(h):]
	}
	return path
}

func tildeForHome(path, home string, isWin bool) string {
	if home == "" || home == "/" {
		return path
	}
	if !isWin {
		h := strings.TrimRight(home, "/")
		if h == "" {
			return path
		}
		if strings.HasPrefix(path, h+"/") {
			return "~" + path[len(h):]
		}
		return path
	}
	hTrim := strings.TrimRight(home, `\/`)
	if hTrim == "" {
		return path
	}
	hRunes := []rune(hTrim)
	pRunes := []rune(path)
	if len(pRunes) <= len(hRunes) {
		return path
	}
	for i, hr := range hRunes {
		pr := pRunes[i]
		if hr == '\\' {
			hr = '/'
		}
		if pr == '\\' {
			pr = '/'
		}
		if hr != pr && !strings.EqualFold(string(hr), string(pr)) {
			return path
		}
	}
	sep := pRunes[len(hRunes)]
	if sep != '\\' && sep != '/' {
		return path
	}
	return "~" + string(pRunes[len(hRunes):])
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// Clean is amdx's _mesh_clean: printable characters only, at most n of them.
func Clean(s string, n int) string {
	var b strings.Builder
	k := 0
	for _, r := range s {
		if k >= n {
			break
		}
		if pyPrintable(r) {
			b.WriteRune(r)
			k++
		}
	}
	return b.String()
}

// pyPrintable is str.isprintable for one character: not in the Unicode categories Cc, Cf, Cs, Co, Cn, Zl, Zp, Zs,
// except the ASCII space.
func pyPrintable(r rune) bool {
	if r == ' ' {
		return true
	}
	if r == utf8.RuneError || !utf8.ValidRune(r) {
		return false
	}
	switch {
	case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co, unicode.Zl, unicode.Zp, unicode.Zs):
		return false
	}
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S)
}

var hiddenExtra = map[rune]bool{0x115f: true, 0x1160: true, 0x3164: true, 0xffa0: true, 0x2028: true, 0x2029: true}

// Show is amdx's _mesh_show: every hidden character as a visible ⟦U+XXXX⟧, never removed; longer than n: cut with …
func Show(v string, n int) string {
	var b strings.Builder
	for _, c := range v {
		if (c != '\n' && c != '\t' && unicode.In(c, unicode.Cf, unicode.Cc)) || hiddenExtra[c] {
			b.WriteString("⟦U+" + strings.ToUpper(hex4(c)) + "⟧")
		} else {
			b.WriteRune(c)
		}
	}
	s := []rune(b.String())
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return string(s)
	}
	return string(s[:n-1]) + "…"
}

func hex4(r rune) string {
	const d = "0123456789abcdef"
	var out []byte
	for v := uint32(r); v > 0; v >>= 4 {
		out = append([]byte{d[v&15]}, out...)
	}
	for len(out) < 4 {
		out = append([]byte{'0'}, out...)
	}
	return string(out)
}
