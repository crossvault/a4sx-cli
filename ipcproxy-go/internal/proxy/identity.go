package proxy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func xdg(v, def string) string {
	if s := os.Getenv(v); s != "" {
		return s
	}
	return expandUser(def)
}

// expandUser is os.path.expanduser for "~" and "~/...": $HOME when it is set (even empty), else the passwd
// entry's home; a trailing "/" of it is dropped, and an empty result is "/".
func expandUser(p string) string {
	if out, ok := expandUserOS(p); ok { // Windows: ntpath.expanduser
		return out
	}
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, set := os.LookupEnv("HOME")
	if !set {
		if h, err := hostpath.UserHome(); err == nil {
			home = h
		} else {
			return p
		}
	}
	out := strings.TrimRight(home, "/") + p[1:]
	if out == "" {
		return "/"
	}
	return out
}

// CfgDir is cfg_dir, as the CLI resolves it (amdx.CFG_DIR): ~/.config/a4sx, or the legacy ~/.config/agent-mdx.
func CfgDir() string { return cfgDirBelow(expandUser("~/.config")) }

func cfgDirBelow(base string) string {
	nw, old := filepath.Join(base, "a4sx"), filepath.Join(base, "agent-mdx")
	if isDir(old) && !isDir(nw) {
		return old
	}
	return nw
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// StateHome is $XDG_STATE_HOME or ~/.local/state.
func StateHome() string { return xdg("XDG_STATE_HOME", "~/.local/state") }

// DefaultState is default_state(name).
func DefaultState(name string) string {
	return filepath.Join(StateHome(), "a4sx", "agents", name, "state")
}

// DefaultFlows is default_flows(island).
func DefaultFlows(island string) string {
	return filepath.Join(rulesDir(expandUser("~/.config")), "mesh", island, "flows.json")
}

// rulesDir is rules_dir: the a4sx folder below base for the rules file. The legacy one counts only when the new one simply
// doesn't exist, not when it can't be followed or looked at.
func rulesDir(base string) string {
	if nw := filepath.Join(base, "a4sx"); pf.LeadsNowhere(filepath.Join(nw, "mesh")) {
		return nw
	}
	return cfgDirBelow(base)
}

// OtherFlows is other_flows: the rules file below $XDG_CONFIG_HOME when that is another one than path, the one a4sx writes;
// else "". Its blocks hold too, its permissions never count.
func OtherFlows(island, path string) string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		return ""
	}
	p := filepath.Join(rulesDir(pyAbspath(base)), "mesh", island, "flows.json")
	if a, b := Realpath(p), Realpath(path); a == b || (runtime.GOOS == "windows" && strings.EqualFold(a, b)) { // C:\Users is c:\users
		return ""
	}
	return p
}

// DefaultRegistry is default_registry(island): (registry dir, base dir that must already exist and be ours).
func DefaultRegistry(island string) (string, string) {
	reg, base := pf.DefaultRegistry(island)
	winRuntimeBase(base) // Windows: win_runtime_base makes the base private when missing and refuses a wide one
	return reg, base
}

// DefaultLinkSock is default_link_sock().
func DefaultLinkSock() string {
	if s := os.Getenv(LinkSockEnv); s != "" {
		return s
	}
	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" {
		rt = "/nonexistent"
	}
	return filepath.Join(rt, "a4sx-ipc-link.sock")
}

// maxIdentityBytes bounds identity JSON reads so a huge or hostile file cannot exhaust memory.
const maxIdentityBytes = 1 << 20

// ReadIdentity is read_identity: the identity at path, or nil when there is none. Never writes.
// Uses pf.OpenRegularRead to refuse symlinks, junctions/reparse points, and non-regular files (no TOCTOU).
func ReadIdentity(path, name, island string) map[string]any {
	f, err := pf.OpenRegularRead(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		die(ExitConfig, fmt.Sprintf(IdentityUnreadableText, path, pf.PyErrName(err)))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxIdentityBytes+1))
	if err != nil {
		die(ExitConfig, fmt.Sprintf(IdentityUnreadableText, path, pf.PyErrName(err)))
	}
	if len(b) > maxIdentityBytes {
		die(ExitConfig, fmt.Sprintf(IdentityUnreadableText, path, "ValueError"))
	}
	if !utf8.Valid(b) {
		die(ExitConfig, fmt.Sprintf(IdentityUnreadableText, path, "UnicodeDecodeError"))
	}
	v, err := pyjson.Loads(b)
	if err != nil {
		die(ExitConfig, fmt.Sprintf(IdentityUnreadableText, path, "JSONDecodeError"))
	}
	ident, ok := v.(map[string]any)
	aid, aidOK := ident["aid"].(string)
	if !ok || !aidOK || !AidRe.MatchString(aid) {
		die(ExitConfig, fmt.Sprintf(IdentityNotOursText, path))
	}
	if n, isStr := ident["name"].(string); !isStr || n != name {
		die(ExitConfig, fmt.Sprintf(IdentityOtherAgentText, path, PyRepr(ident["name"]), PyRepr(name)))
	}
	if island != "" && truthy(ident["island"]) {
		if s, isStr := ident["island"].(string); !isStr || s != island {
			die(ExitConfig, fmt.Sprintf(IdentityOtherIslandText, PyRepr(name), PyRepr(ident["island"]), PyRepr(island)))
		}
	}
	return ident
}

// EnsureIdentity is ensure_identity: read the agent identity, or mint it once (exclusive create).
func EnsureIdentity(path, name, island string) map[string]any {
	if ident := ReadIdentity(path, name, island); ident != nil {
		return ident
	}
	inception := pyjson.Obj{{"v", "a4sx-icp-0"}, {"k", []any{TokenHex(32)}}, {"nt", []any{}}, {"bt", 0}, {"b", []any{}}}
	sum := sha256.Sum256([]byte(pyjson.Canonical(inception)))
	aid := "I" + b64u(sum[:])
	var isl any
	if island != "" {
		isl = island
	}
	ident := pyjson.Obj{{"v", 1}, {"aid", aid}, {"name", name}, {"island", isl},
		{"created", time.Now().UTC().Format("2006-01-02T15:04:05Z")}, {"inception", inception}}
	abs, _ := filepath.Abs(path)
	d := filepath.Dir(abs)
	won := true
	fail := func(err error) {
		die(ExitConfig, fmt.Sprintf(IdentityWriteText, path, pf.StrError(err)))
	}
	if err := pf.MkdirAllPrivate(d); err != nil {
		fail(err)
	}
	tmp := fmt.Sprintf("%s.%d.%s.tmp", path, os.Getpid(), TokenHex(4))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		fail(err)
	}
	if _, err := f.WriteString(pyjson.Dumps(ident)); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		fail(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		fail(err)
	}
	if err := os.Link(tmp, path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			_ = os.Remove(tmp)
			fail(err)
		}
		won = false
	}
	_ = os.Remove(tmp)
	if !won { // lost the race: use the identity that won
		return ReadIdentity(path, name, island)
	}
	fmt.Fprintf(os.Stderr, MintedIdentityText, name, aid, path)
	m, _ := pyjson.LoadsObject([]byte(pyjson.Dumps(ident)))
	return m
}

// Realpath is os.path.realpath (non-strict: the part that doesn't exist is kept as is).
func Realpath(p string) string {
	if out, ok := realpathOS(p); ok { // Windows: ntpath.realpath
		return out
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return realpathFrom("/", strings.Split(strings.TrimPrefix(abs, "/"), "/"), 0)
}

func realpathFrom(cur string, parts []string, depth int) string {
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err != nil {
			return filepath.Join(append([]string{cur}, parts[i:]...)...)
		}
		if fi.Mode()&os.ModeSymlink != 0 && depth < 40 {
			target, err := os.Readlink(next)
			if err != nil {
				return filepath.Join(append([]string{cur}, parts[i:]...)...)
			}
			base := cur
			if strings.HasPrefix(target, "/") {
				base = "/"
			}
			cur = realpathFrom(base, strings.Split(strings.TrimPrefix(target, "/"), "/"), depth+1)
			continue
		}
		cur = next
	}
	return cur
}

// pfUid is pf.Uid; a var only so a test can make it fail on any OS (the error path every caller must refuse on).
var pfUid = pf.Uid

// GuardIsolation is guard_isolation: run only against the harness's own marked overlay config dir and runtime
// dir, never the user's real Claude Code session registry or their default runtime dir.
func GuardIsolation(cfg, rt, state, aid string, sockPaths []string) (string, string) {
	if cfg == "" || rt == "" || state == "" {
		die(ExitGuard, IsolationDirsText)
	}
	cfg, rt, state = Realpath(cfg), Realpath(rt), Realpath(state)
	reals := []string{filepath.Join(Realpath(expandUser("~")), ".claude")}
	if v := os.Getenv("CLAUDE_CONFIG_DIR"); v != "" {
		reals = append(reals, Realpath(v))
	}
	for _, d := range []string{cfg, rt, state} {
		for _, real := range reals {
			if within(d, real) || within(real, d) {
				die(ExitGuard, fmt.Sprintf(RealClaudeDirText, d, real))
			}
		}
	}
	uid, err := pfUid()
	if err != nil { // who "we" are is unknown (Windows: the user's SID can't be read): refuse, never guess
		die(ExitGuard, WinIsolationRefusedText)
	}
	defaults := map[string]bool{"/run/user/" + strconv.Itoa(uid): true}
	if v := os.Getenv("XDG_RUNTIME_DIR"); v != "" {
		defaults[Realpath(v)] = true
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		// without XDG_RUNTIME_DIR Claude Code puts its cc-socks in %TEMP% / $TMPDIR there (M1a review M1). Python's
		// tempfile.gettempdir() tries TMPDIR, TEMP, TMP in that order; Go's os.TempDir() another order: every one
		// that is set counts, and os.TempDir() too (review 2 N3)
		defaults[Realpath(os.TempDir())] = true
		for _, k := range []string{"TMPDIR", "TEMP", "TMP"} {
			if v := os.Getenv(k); v != "" {
				defaults[Realpath(v)] = true
			}
		}
	}
	if defaults[rt] {
		die(ExitGuard, fmt.Sprintf(DefaultRuntimeDirText, rt))
	}
	live := map[string]bool{"/tmp/cc-socks": true}
	for d := range defaults {
		live[filepath.Join(d, "cc-socks")] = true
	}
	if runtime.GOOS == "darwin" { // /tmp is a link to /private/tmp there
		live[Realpath("/tmp/cc-socks")] = true
	}
	if live[Realpath(filepath.Join(rt, "cc-socks"))] {
		die(ExitGuard, fmt.Sprintf(LiveCcSocksText, rt))
	}
	if aid == "" {
		die(ExitGuard, NoIdentityText)
	}
	b, err := os.ReadFile(filepath.Join(cfg, OverlayMarker))
	if err != nil {
		die(ExitGuard, fmt.Sprintf(NoOverlayMarkerText, cfg, OverlayMarker))
	}
	if strings.TrimSpace(string(b)) != aid {
		die(ExitGuard, fmt.Sprintf(MarkerOtherAgentText, OverlayMarker, cfg))
	}
	if fi, err := os.Stat(filepath.Join(rt, HrunMarker)); err != nil || !fi.Mode().IsRegular() {
		die(ExitGuard, fmt.Sprintf(NoHrunMarkerText, rt, HrunMarker))
	}
	if runtime.GOOS != "windows" { // Windows makes named pipes instead of sockets in cc-socks (mirrors, bindNoteSock): only the sockets it does make count
		sockPaths = append([]string{filepath.Join(rt, "cc-socks", LongestSockName)}, sockPaths...)
	}
	for _, p := range sockPaths {
		if len(p) > SockPathMax {
			die(ExitGuard, fmt.Sprintf(SockPathLongText, PyRepr(p), SockPathMax))
		}
	}
	return cfg, rt
}

// PyRepr is repr() of a str, None, bool or number (what the Python proxy's !r texts show).
func PyRepr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return reprStr(x)
	case map[string]any:
		return "{...}"
	case []any:
		return "[...]"
	}
	return pyjson.Dumps(v)
}

func reprStr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, "\"") {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for _, r := range s {
		switch {
		case r == rune(q) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case !isPrintable(r):
			switch {
			case r <= 0xff:
				fmt.Fprintf(&b, `\x%02x`, r)
			case r <= 0xffff:
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(q)
	return b.String()
}
