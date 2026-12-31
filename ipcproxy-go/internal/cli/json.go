package cli

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Obj is an object that keeps its members' order, as a Python dict does (pyjson.Obj).
type Obj = pyjson.Obj

// DumpsPy is Python's json.dumps(v) (indent < 0) or json.dumps(v, indent=n): ", " / ": " separators without an
// indent, "," / ": " with one; non-ASCII escaped; objects in their own order (Obj) or sorted (map, as Python would
// have to be told; a map is used only where the Python dict's order is its sorted order).
func DumpsPy(v any, indent int) string {
	var b strings.Builder
	dump(&b, v, indent, 0)
	return b.String()
}

// LoadsOrdered reads JSON keeping every object's member order (pyjson.LoadsOrdered), numbers as json.Number.
func LoadsOrdered(data []byte) (any, error) { return pyjson.LoadsOrdered(data) }

func nl(b *strings.Builder, indent, depth int) {
	b.WriteByte('\n')
	b.WriteString(strings.Repeat(" ", indent*depth))
}

func dump(b *strings.Builder, v any, indent, depth int) {
	item := ", "
	if indent >= 0 {
		item = ","
	}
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
		pyjson.WriteString(b, x)
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		b.WriteString(pyjson.Float(x))
	case json.Number:
		s := string(x)
		if strings.ContainsAny(s, ".eE") {
			if f, err := strconv.ParseFloat(s, 64); err == nil {
				s = pyjson.Float(f)
			}
		}
		b.WriteString(strings.TrimPrefix(s, "+"))
	case Obj:
		if len(x) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i, kv := range x {
			if i > 0 {
				b.WriteString(item)
			}
			if indent >= 0 {
				nl(b, indent, depth+1)
			}
			pyjson.WriteString(b, kv.K)
			b.WriteString(": ")
			dump(b, kv.V, indent, depth+1)
		}
		if indent >= 0 {
			nl(b, indent, depth)
		}
		b.WriteByte('}')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		o := make(Obj, 0, len(keys))
		for _, k := range keys {
			o = append(o, pyjson.KV{K: k, V: x[k]})
		}
		dump(b, o, indent, depth)
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(item)
			}
			if indent >= 0 {
				nl(b, indent, depth+1)
			}
			dump(b, e, indent, depth+1)
		}
		if indent >= 0 {
			nl(b, indent, depth)
		}
		b.WriteByte(']')
	case []string:
		a := make([]any, len(x))
		for i, s := range x {
			a[i] = s
		}
		dump(b, a, indent, depth)
	case []Obj:
		a := make([]any, len(x))
		for i, o := range x {
			a[i] = o
		}
		dump(b, a, indent, depth)
	default:
		panic("cli: DumpsPy: unsupported")
	}
}

// Get is o[key] for an object read by LoadsOrdered (nil, false when v isn't an object or lacks key).
func Get(v any, key string) (any, bool) {
	if o, ok := v.(Obj); ok {
		return o.Get(key)
	}
	return nil, false
}

// GetStr is a string member, "" when absent or not a string.
func GetStr(v any, key string) string {
	x, _ := Get(v, key)
	s, _ := x.(string)
	return s
}

var secretJSONKeys = map[string]bool{
	"token":         true,
	"secret":        true,
	"password":      true,
	"passwd":        true,
	"code":          true,
	"polltoken":     true,
	"accesstoken":   true,
	"refreshtoken":  true,
	"idtoken":       true,
	"sessiontoken":  true,
	"authtoken":     true,
	"apikey":        true,
	"cellkey":       true,
	"clientsecret":  true,
	"session":       true,
	"sessionid":     true,
	"authorization": true,
}

func isSecretJSONKey(key string) bool {
	var b strings.Builder
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || c == '-' || c == ' ' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return secretJSONKeys[b.String()]
}

func isPlainLowerUnderscore(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || c == '_') {
			return false
		}
	}
	return true
}

func scrubFieldValue(key string, v any) any {
	if isSecretJSONKey(key) {
		if key == "code" {
			if s, ok := v.(string); ok && isPlainLowerUnderscore(s) {
				return ScrubSecrets(s)
			}
		}
		return scrubSecretFieldValue(v)
	}
	return ScrubJSON(v)
}

type scrubbedKeys struct {
	used    map[string]bool
	nextNum map[string]int
}

func newScrubbedKeys(capHint int) *scrubbedKeys {
	return &scrubbedKeys{used: make(map[string]bool, capHint)}
}

func (sk *scrubbedKeys) reserve(k string) {
	sk.used[k] = true
}

func (sk *scrubbedKeys) next(rawKey string) string {
	k := ScrubSecrets(rawKey)
	if k == rawKey {
		sk.used[k] = true
		return k
	}
	if !sk.used[k] {
		sk.used[k] = true
		return k
	}
	if sk.nextNum == nil {
		sk.nextNum = make(map[string]int)
	}
	n := sk.nextNum[k]
	if n < 2 {
		n = 2
	}
	for ; ; n++ {
		ns := strconv.Itoa(n)
		var cand string
		if k == "<redacted>" {
			cand = "<redacted:" + ns + ">"
		} else if strings.Contains(k, "<redacted>") {
			cand = strings.Replace(k, "<redacted>", "<redacted:"+ns+">", 1)
		} else {
			cand = k + ":" + ns
		}
		if !sk.used[cand] {
			sk.used[cand] = true
			sk.nextNum[k] = n + 1
			return cand
		}
	}
}

func scrubSecretFieldValue(v any) any {
	switch x := v.(type) {
	case nil, bool:
		return x
	case string:
		if x == "" {
			return ""
		}
		return "<redacted>"
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = scrubSecretFieldValue(e)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			if s != "" {
				out[i] = "<redacted>"
			}
		}
		return out
	case []Obj:
		out := make([]Obj, len(x))
		for i, o := range x {
			out[i] = scrubSecretFieldValue(o).(Obj)
		}
		return out
	case Obj:
		out := make(Obj, len(x))
		keys := newScrubbedKeys(len(x))
		for _, kv := range x {
			keys.reserve(kv.K)
		}
		for i, kv := range x {
			out[i] = pyjson.KV{K: keys.next(kv.K), V: scrubSecretFieldValue(kv.V)}
		}
		return out
	case map[string]any:
		rawKeys := make([]string, 0, len(x))
		keys := newScrubbedKeys(len(x))
		for k := range x {
			rawKeys = append(rawKeys, k)
			keys.reserve(k)
		}
		sort.Strings(rawKeys)
		out := make(map[string]any, len(x))
		for _, k := range rawKeys {
			out[keys.next(k)] = scrubSecretFieldValue(x[k])
		}
		return out
	default:
		return "<redacted>"
	}
}

// ScrubJSON returns a copy of a decoded JSON value with all map/Obj keys and string values
// scrubbed via ScrubSecrets, secret-named fields redacted even without a known prefix (except
// plain lowercase-and-underscore "code" identifiers like "default_switched_own"), and colliding
// redacted keys disambiguated as "<redacted>", "<redacted:2>", "<redacted:3>", ...
func ScrubJSON(v any) any {
	switch x := v.(type) {
	case string:
		return ScrubSecrets(x)
	case Obj:
		out := make(Obj, len(x))
		keys := newScrubbedKeys(len(x))
		for _, kv := range x {
			keys.reserve(kv.K)
		}
		for i, kv := range x {
			out[i] = pyjson.KV{K: keys.next(kv.K), V: scrubFieldValue(kv.K, kv.V)}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = ScrubJSON(e)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = ScrubSecrets(s)
		}
		return out
	case []Obj:
		out := make([]Obj, len(x))
		for i, o := range x {
			out[i] = ScrubJSON(o).(Obj)
		}
		return out
	case map[string]any:
		rawKeys := make([]string, 0, len(x))
		keys := newScrubbedKeys(len(x))
		for k := range x {
			rawKeys = append(rawKeys, k)
			keys.reserve(k)
		}
		sort.Strings(rawKeys)
		out := make(map[string]any, len(x))
		for _, k := range rawKeys {
			out[keys.next(k)] = scrubFieldValue(k, x[k])
		}
		return out
	default:
		return v
	}
}
