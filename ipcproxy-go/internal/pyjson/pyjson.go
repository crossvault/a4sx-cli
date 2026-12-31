// Package pyjson writes and reads JSON exactly the way the Python ipc-proxy does: Python's json.dumps default (", " / ": ", ensure_ascii), the compact form (separators=(",", ":")) and
// the canonical form (sort_keys + compact). Objects keep their insertion order (Obj), as a Python dict does; no
// HTML escaping (envelopes carry "<"). Loads keeps numbers as json.Number, so an int stays an int.
package pyjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// KV is one member of an ordered object (an alias of an unnamed struct, so `{"key", value}` literals stay short).
type KV = struct {
	K string
	V any
}

// Obj is an object whose members keep their order (a Python dict literal).
type Obj []KV

// Get returns the value of key k (the last one, as a dict would hold it) and whether it is there.
func (o Obj) Get(k string) (any, bool) {
	for i := len(o) - 1; i >= 0; i-- {
		if o[i].K == k {
			return o[i].V, true
		}
	}
	return nil, false
}

// Set replaces the value of k in place, or appends it (dict assignment).
func (o Obj) Set(k string, v any) Obj {
	for i := range o {
		if o[i].K == k {
			o[i].V = v
			return o
		}
	}
	return append(o, KV{k, v})
}

type style struct {
	item, kv string
	sortKeys bool
}

var (
	styleDefault   = style{", ", ": ", false}
	styleCompact   = style{",", ":", false}
	styleCanonical = style{",", ":", true}
)

// Dumps is Python's json.dumps(v).
func Dumps(v any) string { return encode(v, styleDefault) }

// Compact is json.dumps(v, separators=(",", ":")).
func Compact(v any) string { return encode(v, styleCompact) }

// Canonical is json.dumps(v, sort_keys=True, separators=(",", ":")).
func Canonical(v any) string { return encode(v, styleCanonical) }

// DumpsSorted is json.dumps(v, sort_keys=True) (default separators).
func DumpsSorted(v any) string { return encode(v, style{", ", ": ", true}) }

func encode(v any, s style) string {
	var b strings.Builder
	write(&b, v, s)
	return b.String()
}

func write(b *strings.Builder, v any, s style) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		WriteString(b, x)
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case float64:
		b.WriteString(Float(x))
	case json.Number:
		b.WriteString(pyNumber(x))
	case Obj:
		kvs := x
		if s.sortKeys {
			kvs = append(Obj(nil), x...)
			sort.SliceStable(kvs, func(i, j int) bool { return kvs[i].K < kvs[j].K })
		}
		b.WriteByte('{')
		for i, kv := range kvs {
			if i > 0 {
				b.WriteString(s.item)
			}
			WriteString(b, kv.K)
			b.WriteString(s.kv)
			write(b, kv.V, s)
		}
		b.WriteByte('}')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(s.item)
			}
			WriteString(b, k)
			b.WriteString(s.kv)
			write(b, x[k], s)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(s.item)
			}
			write(b, e, s)
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(s.item)
			}
			WriteString(b, e)
		}
		b.WriteByte(']')
	case []int:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(s.item)
			}
			b.WriteString(strconv.Itoa(e))
		}
		b.WriteByte(']')
	case []Obj:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(s.item)
			}
			write(b, e, s)
		}
		b.WriteByte(']')
	default:
		// a programming error: never silently drop a value
		panic("pyjson: unsupported type")
	}
}

// pyNumber prints a number read by Loads the way Python re-prints what json.loads made of it: an integer as is,
// anything with a fraction or exponent as a float.
func pyNumber(n json.Number) string {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		return strings.TrimPrefix(s, "+")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}
	return Float(f)
}

// Float is Python's repr(float).
func Float(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddddde±XX, shortest round-trip digits
	mant, expS, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expS)
	neg := strings.HasPrefix(mant, "-")
	mant = strings.TrimPrefix(mant, "-")
	digits := strings.Replace(mant, ".", "", 1)
	var out string
	if exp >= -4 && exp < 16 {
		if exp >= 0 {
			if len(digits) <= exp+1 {
				out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
			} else {
				out = digits[:exp+1] + "." + digits[exp+1:]
			}
		} else {
			out = "0." + strings.Repeat("0", -exp-1) + digits
		}
	} else {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign, exp = "-", -exp
		}
		es := strconv.Itoa(exp)
		if len(es) < 2 {
			es = "0" + es
		}
		out = m + "e" + sign + es
	}
	if neg {
		out = "-" + out
	}
	return out
}

// WriteString writes s as a JSON string with Python's ensure_ascii escaping.
func WriteString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20 || (r >= 0x80 && r <= 0xffff):
				writeU(b, r)
			case r > 0xffff:
				r -= 0x10000
				writeU(b, 0xd800+(r>>10))
				writeU(b, 0xdc00+(r&0x3ff))
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func writeU(b *strings.Builder, r rune) {
	const hex = "0123456789abcdef"
	b.WriteString(`\u`)
	b.WriteByte(hex[(r>>12)&0xf])
	b.WriteByte(hex[(r>>8)&0xf])
	b.WriteByte(hex[(r>>4)&0xf])
	b.WriteByte(hex[r&0xf])
}

// ErrInvalid is what Loads returns for anything json.loads would refuse (a ValueError there).
var ErrInvalid = errors.New("invalid JSON")

// Loads is json.loads of UTF-8 bytes: objects as map[string]any, numbers as json.Number. Invalid UTF-8 (a
// UnicodeDecodeError there) and trailing data are refused.
func Loads(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return v, nil
}

// LoadsLine is Loads that says where it failed: the line (from 1; 0: fine) and whether the bytes are UTF-8 at all.
func LoadsLine(data []byte) (v any, line int, utf8OK bool) {
	if !utf8.Valid(data) {
		return nil, 0, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	at := len(data)
	if err := d.Decode(&v); err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) && se.Offset > 0 {
			at = int(se.Offset) - 1
		}
	} else {
		rest := data[d.InputOffset():]
		trimmed := bytes.TrimLeft(rest, " \t\r\n")
		if len(trimmed) == 0 {
			return v, 0, true
		}
		at = len(data) - len(trimmed)
	}
	return nil, 1 + bytes.Count(data[:min(at, len(data))], []byte("\n")), true
}

// LoadsObject is Loads for a value that must be an object (nil, false otherwise).
func LoadsObject(data []byte) (map[string]any, bool) {
	v, err := Loads(data)
	if err != nil {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

// Int is isinstance(v, int) and not a bool, for a value Loads made: an integer literal (no fraction, no exponent).
func Int(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		if strings.ContainsAny(string(x), ".eE") {
			return 0, false
		}
		n, err := strconv.ParseInt(string(x), 10, 64)
		return n, err == nil
	case int:
		return int64(x), true
	case int64:
		return x, true
	}
	return 0, false
}

// IntOrBool is isinstance(v, int) in Python, which a bool passes (True == 1).
func IntOrBool(v any) (int64, bool) {
	if b, ok := v.(bool); ok {
		if b {
			return 1, true
		}
		return 0, true
	}
	return Int(v)
}

// Number is isinstance(v, (int, float)) and not a bool: its value.
func Number(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		return f, err == nil
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	}
	return 0, false
}

// EqInt is Python's `v == n` for an int n: an int, a float of that value, or a bool (True == 1, False == 0).
func EqInt(v any, n int64) bool {
	if b, ok := v.(bool); ok {
		return (b && n == 1) || (!b && n == 0)
	}
	f, ok := Number(v)
	return ok && f == float64(n)
}

// Str is isinstance(v, str).
func Str(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// Map is isinstance(v, dict).
func Map(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

// IsTrue is `v is True`.
func IsTrue(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

// LoadsOrdered is Loads with every object as an Obj in file order (a Python dict keeps it), for files the proxy
// rewrites (an adopted identity keeps its layout). Duplicate keys keep the last value at the first place.
func LoadsOrdered(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := orderedValue(d)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return v, nil
}

func orderedValue(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			o := Obj{}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, ErrInvalid
				}
				v, err := orderedValue(d)
				if err != nil {
					return nil, err
				}
				o = o.Set(k, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return o, nil
		case '[':
			a := []any{}
			for d.More() {
				v, err := orderedValue(d)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
			return a, nil
		}
		return nil, ErrInvalid
	default:
		return x, nil
	}
}

// DecodeReplace is bytes.decode("utf-8", errors="replace"): one U+FFFD for each maximal invalid subpart (a
// truncated but well-started sequence is one replacement, as CPython does), not one per byte.
func DecodeReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r != utf8.RuneError || n > 1 {
			out.WriteRune(r)
			i += n
			continue
		}
		out.WriteRune(utf8.RuneError)
		i += invalidSubpart(b[i:])
	}
	return out.String()
}

// invalidSubpart is the length of the maximal subpart of an ill-formed sequence at b[0] (Unicode §3.9, U+FFFD
// substitution of maximal subparts): a valid lead byte and the continuation bytes that still fit, else 1.
func invalidSubpart(b []byte) int {
	c := b[0]
	var need int
	lo, hi := byte(0x80), byte(0xBF)
	switch {
	case c >= 0xC2 && c <= 0xDF:
		need = 1
	case c == 0xE0:
		need, lo = 2, 0xA0
	case c >= 0xE1 && c <= 0xEC, c == 0xEE, c == 0xEF:
		need = 2
	case c == 0xED:
		need, hi = 2, 0x9F
	case c == 0xF0:
		need, lo = 3, 0x90
	case c >= 0xF1 && c <= 0xF3:
		need = 3
	case c == 0xF4:
		need, hi = 3, 0x8F
	default:
		return 1
	}
	n := 1
	for k := 0; k < need && n < len(b); k++ {
		x := b[n]
		if k > 0 {
			lo, hi = 0x80, 0xBF
		}
		if x < lo || x > hi {
			break
		}
		n++
	}
	return n
}
