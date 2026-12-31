package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Format is str.format for the texts of cli/amdx.py: `{name}` takes kv's value for name, `{{` and `}}` are braces.
// A field kv doesn't name stays as written (a test catches that, never a panic).
func Format(t string, kv ...string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case c == '{' && i+1 < len(t) && t[i+1] == '{':
			b.WriteByte('{')
			i++
		case c == '}' && i+1 < len(t) && t[i+1] == '}':
			b.WriteByte('}')
			i++
		case c == '{':
			j := strings.IndexByte(t[i:], '}')
			if j < 0 {
				b.WriteString(t[i:])
				return b.String()
			}
			name := t[i+1 : i+j]
			if v, ok := m[name]; ok {
				b.WriteString(v)
			} else {
				b.WriteString(t[i : i+j+1])
			}
			i += j
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// DefaultBase is amdx's DEFAULT_BASE (the apex).
const DefaultBase = PublicDomain

var baseHostRE = regexp.MustCompile(`\A[A-Za-z0-9._-]+\z`)

// BaseHost is amdx's _base_host: (the bare host of a base, its problem: "", "no_host", "userinfo" or "bad_host").
// An empty base is the apex.
func BaseHost(b string) (string, string) {
	raw := strings.TrimSpace(b)
	if raw == "" {
		return DefaultBase, ""
	}
	if strings.ContainsAny(raw, `\?#`) {
		return "", "bad_host"
	}
	for _, ch := range raw {
		if isPySpace(ch) || ch < 0x20 || ch == 0x7f {
			return "", "bad_host"
		}
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme := strings.ToLower(rest[:i])
		rest = rest[i+3:]
		if scheme != "http" && scheme != "https" {
			return "", "bad_host"
		}
	}
	host := strings.SplitN(strings.Trim(rest, "/"), "/", 2)[0]
	if host == "" {
		return "", "no_host"
	}
	if strings.Contains(host, "@") {
		return host, "userinfo"
	}
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return "", "bad_host"
		}
		addr, after := host[1:end], host[end+1:]
		if addr == "" || !isASCII(addr) {
			return "", "bad_host"
		}
		if a, err := netip.ParseAddr(addr); err != nil || !a.Is6() {
			return "", "bad_host"
		}
		if after != "" {
			if !strings.HasPrefix(after, ":") || !portOK(after[1:]) {
				return "", "bad_host"
			}
		}
		return host, ""
	}
	if strings.ContainsAny(host, "[]") {
		return "", "bad_host"
	}
	h := host
	if strings.Contains(host, ":") {
		if strings.Count(host, ":") > 1 {
			return "", "bad_host"
		}
		parts := strings.SplitN(host, ":", 2)
		if parts[0] == "" {
			return "", "no_host"
		}
		if !portOK(parts[1]) {
			return "", "bad_host"
		}
		h = parts[0]
	}
	if !isASCII(h) || !baseHostRE.MatchString(h) {
		return "", "bad_host"
	}
	if strings.Contains(h, "..") || strings.HasPrefix(h, ".") || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") {
		return "", "bad_host"
	}
	return host, ""
}

func portOK(s string) bool {
	if s == "" || !isASCII(s) {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// isPySpace is str.isspace for one character.
func isPySpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f,
		0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// BaseRefusal is amdx's _base_refusal: the line for a bad base (savedIn: the file a saved value came from).
func BaseRefusal(why, savedIn, fix string) string {
	if savedIn == "" {
		t := map[string]string{"no_host": BaseTextNoHost, "userinfo": BaseTextUserinfo}[why]
		if t == "" {
			t = BaseTextBadHost
		}
		return Format(t, "prefix", EnvPrefix, "default", DefaultBase, "prog", Prog)
	}
	t := map[string]string{"no_host": BaseTextSavedNoHost, "userinfo": BaseTextSavedUserinfo}[why]
	if t == "" {
		t = BaseTextSavedBadHost
	}
	if fix == "" {
		fix = Format(BaseTextSavedFixEdit, "default", DefaultBase)
	}
	return Format(t, "file", Tilde(savedIn), "default", DefaultBase, "prog", Prog, "fix", fix)
}

// NormBase is amdx's _norm_base: a base reduced to a bare host, or the refusal (a Refusal with Exit 1).
func NormBase(b, savedIn, fix string) (string, error) {
	host, why := BaseHost(b)
	if why != "" {
		return "", Exit(Prog + ": " + BaseRefusal(why, savedIn, fix))
	}
	return host, nil
}

var loopback = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "[::1]": true}

// SchemeFor is amdx's _scheme_for: https everywhere but a loopback host, which may be plain http.
func SchemeFor(host string) string {
	h := host
	if strings.HasPrefix(host, "[") && strings.Contains(host, "]") {
		i := strings.IndexByte(host, ']')
		if rest := host[i+1:]; rest == "" || rest[0] == ':' {
			h = host[:i+1]
		}
	} else if strings.Count(host, ":") == 1 {
		h = host[:strings.LastIndexByte(host, ':')]
	}
	low := strings.ToLower(h)
	if loopback[low] {
		return "http"
	}
	if strings.HasPrefix(low, "[") && strings.HasSuffix(low, "]") {
		if a, err := netip.ParseAddr(low[1 : len(low)-1]); err == nil && a.Is6() && a.IsLoopback() {
			return "http"
		}
	}
	return "https"
}

// SameBase is amdx's _same_base.
func SameBase(x, y string) bool {
	return strings.ToLower(strings.TrimSpace(x)) == strings.ToLower(strings.TrimSpace(y))
}

// errLibBroken is _load_lib's crash on an amdx.json that is there but isn't a JSON object with a text "base" (not
// UTF-8, not JSON, not an object, a "base" that isn't text): Python stops before any request.
var errLibBroken = errors.New("amdx.json is broken")

// readLib is amdx.json as a dict, or an error: absent (os.ErrNotExist), not a regular file (ErrNotRegular),
// unreadable, or errLibBroken. The text is decoded as utf-8-sig (a leading BOM is dropped), as cli/amdx.py does
// since #3354; before #3354 Python refused a BOM with a traceback.
func readLib() (map[string]any, error) {
	raw, err := ReadRegularText(LibFile(), 1<<20)
	if err != nil {
		return nil, err
	}
	if !utf8.ValidString(raw) {
		return nil, errLibBroken
	}
	raw = strings.TrimPrefix(raw, "\ufeff") // utf-8-sig
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil, errLibBroken
	}
	d, ok := v.(map[string]any)
	if !ok {
		return nil, errLibBroken
	}
	return d, nil
}

// libBase is the saved base: missing, null or "" is DEFAULT_BASE; any other value that isn't text is broken, falsy
// ones too (false, 0, [], {}), as cli/amdx.py since #3357 (the review's N1; before, Python took a falsy one as
// the default).
func libBase(d map[string]any) (string, error) {
	switch b := d["base"].(type) {
	case nil:
		return DefaultBase, nil
	case string:
		if b == "" {
			return DefaultBase, nil
		}
		return b, nil
	}
	return "", errLibBroken
}

var libNotFileOnce sync.Once

// libRefusal is the exit for errLibBroken: nothing is sent (Python's traceback, in words).
func libRefusal() error {
	return &libBrokenError{Exit(Prog + ": " + fmt.Sprintf(LibBrokenText, Tilde(LibFile()),
		Format(BaseTextSavedFixLogin, "prog", Prog, "default", DefaultBase))).(*ExitError)}
}

// libBrokenError is libRefusal's exit, told apart from the other refusals of a base: where Python turns a
// SystemExit into "no answer" (_mesh_cells_server), a broken amdx.json still crashes it, so it still stops here.
type libBrokenError struct{ *ExitError }

func (e *libBrokenError) Unwrap() error { return e.ExitError }

// LoadLibBase is amdx's _load_lib()["base"]: the saved base; with no amdx.json, A4SX_BASE, else the apex; with one
// that isn't a regular file, the same with LIB_TEXT_NOT_FILE's note (once). Any other failure stops: a broken
// amdx.json is never "no saved server" (that would send the stored sign-in to the apex).
func LoadLibBase() (string, error) {
	d, err := readLib()
	if err == nil {
		b, err := libBase(d)
		if err != nil {
			return "", libRefusal()
		}
		return NormBase(b, LibFile(), Format(BaseTextSavedFixLogin, "prog", Prog, "default", DefaultBase))
	}
	fallback := func() (string, error) {
		if b := Env("BASE"); b != "" {
			return NormBase(b, "", "")
		}
		return NormBase(DefaultBase, "", "")
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fallback()
	case errors.Is(err, ErrNotRegular):
		base, ferr := fallback()
		if ferr != nil {
			return "", ferr
		}
		libNotFileOnce.Do(func() {
			fmt.Fprintln(Std.Err, Prog+": note: "+Format(LibTextNotFile, "path", Tilde(LibFile()),
				"qpath", ShQuote(LibFile()), "base", base))
		})
		return base, nil
	case errors.Is(err, errLibBroken):
		return "", libRefusal()
	}
	return "", err
}

// RegBase is amdx's _mesh_reg_base: A4SX_BASE / AGENT_MDX_BASE, else the stored sign-in's server, else the apex.
// (`--base` on a mesh command is not in this build.)
func RegBase() (string, error) {
	if b := Env("BASE"); b != "" {
		return NormBase(b, "", "")
	}
	return LoadLibBase()
}

// SigninBase is amdx's _signin_base: the server the stored sign-in was issued by (amdx.json), else the apex. An
// amdx.json that is there but broken is refused, whatever A4SX_BASE or --base says (#3357): read as the apex's, it
// let an override naming the apex send the stored sign-in. No file, or one that can't be read, is the apex's.
func SigninBase() (string, error) {
	d, err := readLib()
	if errors.Is(err, errLibBroken) {
		return "", libRefusal()
	}
	if err != nil {
		return NormBase(DefaultBase, "", "")
	}
	b, err := libBase(d)
	if err != nil {
		return "", libRefusal()
	}
	return NormBase(b, LibFile(), Format(BaseTextSavedFixLogin, "prog", Prog, "default", DefaultBase))
}
