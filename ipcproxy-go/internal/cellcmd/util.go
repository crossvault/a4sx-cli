// Package cellcmd is the Go a4sx CLI's `cell diagnose` and `mesh cell stop` (M2b-1c): cli/amdx.py's
// cmd_cell_diagnose and cmd_mesh_cell_stop with their outputs, files and exit codes.
package cellcmd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// truthy is Python's bool(v) for a JSON value.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		return err != nil || f != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case cli.Obj:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return true
}

// or is Python's `a or b`.
func or(a, b any) any {
	if truthy(a) {
		return a
	}
	return b
}

// pyStr is str(v) for a JSON value (containers: their JSON text, close to Python's repr).
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	case json.Number:
		switch string(x) {
		case "NaN":
			return "nan"
		case "Infinity":
			return "inf"
		case "-Infinity":
			return "-inf"
		}
		if !strings.ContainsAny(string(x), ".eE") {
			return strings.TrimPrefix(string(x), "+") // an int, also one past int64
		}
		if f, err := strconv.ParseFloat(string(x), 64); err == nil {
			return pyjson.Float(f)
		}
		return string(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return pyReprValue(v)
}

// pyReprValue is repr() of a JSON value as json.loads gives it in Python: dicts and lists as Python shows them.
func pyReprValue(v any) string {
	switch x := v.(type) {
	case string:
		return pyStrRepr(x)
	case cli.Obj:
		parts := make([]string, len(x))
		for i, kv := range x {
			parts[i] = pyStrRepr(kv.K) + ": " + pyReprValue(kv.V)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = pyReprValue(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return pyStr(v)
}

// pyStrRepr is repr() of a str: its quote chosen as Python does, the backslash, that quote and the characters
// str.isprintable refuses escaped (\n \r \t, \xNN, \uNNNN, \UNNNNNNNN).
func pyStrRepr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for _, r := range s {
		switch {
		case r == '\\' || r == rune(q):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case printable(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte(q)
	return b.String()
}

// loadsPy is json.loads as Python reads a4sx's files: NaN, Infinity and -Infinity are numbers there (kept as such
// json.Numbers here, so they compare as floats, are no ints, and dump back as Python writes them).
func loadsPy(b []byte) (any, error) {
	v, err := cli.LoadsOrdered(b)
	if err == nil || !bytes.Contains(b, []byte("NaN")) && !bytes.Contains(b, []byte("Infinity")) {
		return v, err
	}
	nb := make([]byte, 8)
	_, _ = rand.Read(nb)
	mark := "\ue000" + hex.EncodeToString(nb) + ":"
	var out bytes.Buffer
	inStr := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(b) {
				i++
				out.WriteByte(b[i])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		matched := false
		for _, tok := range []string{"-Infinity", "Infinity", "NaN"} {
			if bytes.HasPrefix(b[i:], []byte(tok)) {
				out.WriteString(`"` + mark + tok + `"`)
				i += len(tok) - 1
				matched = true
				break
			}
		}
		if !matched {
			out.WriteByte(c)
		}
	}
	v, err = cli.LoadsOrdered(out.Bytes())
	if err != nil {
		return nil, err
	}
	return unmark(v, mark), nil
}

func unmark(v any, mark string) any {
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, mark) {
			return json.Number(x[len(mark):])
		}
	case cli.Obj:
		for i := range x {
			x[i].V = unmark(x[i].V, mark)
		}
	case []any:
		for i := range x {
			x[i] = unmark(x[i], mark)
		}
	}
	return v
}

// show is amdx's _mesh_show(v, n): str(v or "") with every hidden character made visible.
func show(v any, n int) string {
	if !truthy(v) {
		return cli.Show("", n)
	}
	return cli.Show(pyStr(v), n)
}

func get(v any, k string) any {
	x, _ := cli.Get(v, k)
	return x
}

func has(v any, k string) bool {
	_, ok := cli.Get(v, k)
	return ok
}

func isObj(v any) bool { _, ok := v.(cli.Obj); return ok }

func asObj(v any) cli.Obj {
	o, _ := v.(cli.Obj)
	return o
}

func asList(v any) []any {
	a, _ := v.([]any)
	return a
}

// isFalse is `v is False`; isTrue `v is True`.
func isFalse(v any) bool { b, ok := v.(bool); return ok && !b }
func isTrue(v any) bool  { return pyjson.IsTrue(v) }

// pyInt is isinstance(v, int) (a bool passes: True is 1).
func pyInt(v any) (int64, bool) { return pyjson.IntOrBool(v) }

// strictInt is isinstance(v, int) and not isinstance(v, bool).
func strictInt(v any) (int64, bool) { return pyjson.Int(v) }

// eq is Python's == for two JSON scalars (strings, numbers, bools, None).
func eq(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if sa, ok := a.(string); ok {
		sb, ok2 := b.(string)
		return ok2 && sa == sb
	}
	if _, ok := b.(string); ok {
		return false
	}
	fa, ok1 := num(a)
	fb, ok2 := num(b)
	if ok1 && ok2 {
		return fa == fb
	}
	return cli.DumpsPy(a, -1) == cli.DumpsPy(b, -1)
}

func num(v any) (float64, bool) {
	if b, ok := v.(bool); ok {
		if b {
			return 1, true
		}
		return 0, true
	}
	return pyjson.Number(v)
}

// key is a map key for a JSON scalar that keeps Python's equality for the usual values.
func key(v any) string {
	if s, ok := v.(string); ok {
		return "s" + s
	}
	if f, ok := num(v); ok {
		return "n" + strconv.FormatFloat(f, 'g', -1, 64)
	}
	return "j" + cli.DumpsPy(v, -1)
}

// pySplitlines is str.splitlines().
func pySplitlines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, s[start:i])
			if r == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				n = 2
			}
			start = i + n
		}
		i += n
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// pyStrip is str.strip() (Unicode whitespace).
func pyStrip(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) })
}

// runes cuts s to n characters (s[:n]).
func runes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// noticeClean is amdx's _launch_notice_clean: printable characters only (others U+FFFD), at most 1500.
func noticeClean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if printable(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune(0xfffd)
		}
	}
	return runes(b.String(), 1500)
}

func printable(r rune) bool { return cli.Clean(string(r), 1) != "" }

// readTail reads at most n bytes from the end of a regular file opened without following a link.
func readTail(path string, n int64) ([]byte, int64, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, 0, err
	}
	off := size - n
	if off < 0 {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, 0, err
	}
	b, err := io.ReadAll(io.LimitReader(f, n))
	return b, size, err
}

// meshReadMax is amdx's MESH_FLOWS_MAX_BYTES, the cap of _mesh_read_small (16 MiB; cli.ReadSmall caps at 1 MiB).
const meshReadMax = 16 << 20

// readSmall is amdx's _mesh_read_small(path, offer=False): a regular file, never through a link, at most 16 MiB.
func readSmall(path string) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, meshReadMax+1))
	if err != nil {
		return nil, err
	}
	if len(b) > meshReadMax {
		return nil, errTooLarge
	}
	return b, nil
}

// readJSONObj is amdx's _cca_read / _cell_attach_read_json: an object from a regular file (not through a link) of
// at most 1 MiB, else nil.
func readJSONObj(path string) cli.Obj {
	f, err := openRegular(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil
	}
	v, err := loadsPy(b)
	if err != nil {
		return nil
	}
	o, _ := v.(cli.Obj)
	return o
}

// parseTS is amdx's _mesh_parse_ts: the epoch of "YYYY-MM-DDTHH:MM:SSZ", or false.
func parseTS(v any) (float64, bool) {
	s, ok := v.(string)
	if !ok || !tsRE.MatchString(s) {
		return 0, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		return 0, false
	}
	return float64(t.Unix()), true
}

// realpath is os.path.realpath: the links resolved as far as the path exists.
func realpath(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(a); err == nil {
		return r
	}
	dir, base := filepath.Split(a)
	dir = strings.TrimRight(dir, string(os.PathSeparator))
	if dir == "" || dir == a {
		return a
	}
	return filepath.Join(realpath(dir), base)
}

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func gm(epoch int64) time.Time { return time.Unix(epoch, 0).UTC() }

// plainOSErr turns an OS or library error into a short, printable, secret-scrubbed reason
// without repeating raw Go *os.PathError prefixes (e.g. "open C:\...\file: ").
// Scrubbing runs before truncation so a secret spanning the limit is fully redacted.
func plainOSErr(err error, limit int) string {
	if err == nil {
		return ""
	}
	return cli.Clean(cli.ScrubSecrets(pf.StrError(err)), limit)
}

// tsRE is a UTC timestamp as the snapshot and the logs write it (used by diagnose and the stop helpers).
var tsRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
