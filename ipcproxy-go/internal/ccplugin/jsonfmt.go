package ccplugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// pyErrClass maps a Go I/O or network error to its Python exception class name
// so model-facing `{why}` slots never leak raw Go error strings or loopback ports.
func pyErrClass(err error) string {
	if err == nil {
		return "OSError"
	}
	if isConnRefused(err) {
		return "ConnectionRefusedError"
	}
	if isConnReset(err) {
		return "ConnectionResetError"
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return "TimeoutError"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "TimeoutError"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "RemoteDisconnected"
	}
	return "OSError"
}

// formatOrderedJSON formats v (including pyjson.Obj with preserved key order)
// matching Python's json.dumps(..., indent=indent, ensure_ascii=ensureASCII).
// When indent == "", it uses Python's default separators (", ", ": ").
func formatOrderedJSON(v any, indent string, ensureASCII bool) string {
	var b strings.Builder
	writeOrderedVal(&b, v, indent, 0, ensureASCII)
	return b.String()
}

func writeOrderedVal(b *strings.Builder, v any, indent string, depth int, ensureASCII bool) {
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
		writeJSONStr(b, x, ensureASCII)
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case float64:
		b.WriteString(pyjson.Float(x))
	case json.Number:
		b.WriteString(x.String())
	case pyjson.Obj:
		if len(x) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i, kv := range x {
			if i > 0 {
				b.WriteByte(',')
				if indent == "" {
					b.WriteByte(' ')
				}
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(strings.Repeat(indent, depth+1))
			}
			writeJSONStr(b, kv.K, ensureASCII)
			b.WriteString(": ")
			writeOrderedVal(b, kv.V, indent, depth+1, ensureASCII)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(strings.Repeat(indent, depth))
		}
		b.WriteByte('}')
	case map[string]any:
		if len(x) == 0 {
			b.WriteString("{}")
			return
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
				if indent == "" {
					b.WriteByte(' ')
				}
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(strings.Repeat(indent, depth+1))
			}
			writeJSONStr(b, k, ensureASCII)
			b.WriteString(": ")
			writeOrderedVal(b, x[k], indent, depth+1, ensureASCII)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(strings.Repeat(indent, depth))
		}
		b.WriteByte('}')
	case map[string]string:
		if len(x) == 0 {
			b.WriteString("{}")
			return
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
				if indent == "" {
					b.WriteByte(' ')
				}
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(strings.Repeat(indent, depth+1))
			}
			writeJSONStr(b, k, ensureASCII)
			b.WriteString(": ")
			writeJSONStr(b, x[k], ensureASCII)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(strings.Repeat(indent, depth))
		}
		b.WriteByte('}')
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
				if indent == "" {
					b.WriteByte(' ')
				}
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(strings.Repeat(indent, depth+1))
			}
			writeOrderedVal(b, item, indent, depth+1, ensureASCII)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(strings.Repeat(indent, depth))
		}
		b.WriteByte(']')
	case []string:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
				if indent == "" {
					b.WriteByte(' ')
				}
			}
			if indent != "" {
				b.WriteByte('\n')
				b.WriteString(strings.Repeat(indent, depth+1))
			}
			writeJSONStr(b, item, ensureASCII)
		}
		if indent != "" {
			b.WriteByte('\n')
			b.WriteString(strings.Repeat(indent, depth))
		}
		b.WriteByte(']')
	default:
		raw, _ := json.Marshal(x)
		b.Write(raw)
	}
}

func writeJSONStr(b *strings.Builder, s string, ensureASCII bool) {
	if ensureASCII {
		pyjson.WriteString(b, s)
		return
	}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				const hex = "0123456789abcdef"
				b.WriteByte(hex[r>>4])
				b.WriteByte(hex[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}
