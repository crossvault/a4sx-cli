// Package redact prepares a text that came from a server for display.
package redact

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mark is shown in place of some values.
const Mark = "<redacted>"

// RE is amdx's _MESH_ERR_SECRET_RE, word for word (TestSameKindsAsPython).
var RE = regexp.MustCompile(`a4sx_m(?:pc|cc|cl|inv|pt)_[A-Za-z0-9_-]*|a4sx_rt_[A-Za-z0-9_-]*` +
	`|ge_(?:read|emit|admin|tok|reg|sess)_[A-Za-z0-9_-]+`)

// bearerRE is the word Bearer with its value.
var bearerRE = regexp.MustCompile(`(?i)\bBearer[\x20\t]+['"]?[^\s'",;}\]\\]+`)

// Hidden reports a character without a shape of its own: every one but the space that isn't printable (Python's
// str.isprintable), U+FFFD, and a few printable ones.
func Hidden(r rune) bool {
	switch {
	case r == ' ':
		return false
	case r == utf8.RuneError, r == 0x034f, r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0,
		r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S)
}

// Text is s with these values replaced by Mark.
func Text(s string) string {
	bare, at := s, []int(nil) // s without the Hidden ones, and the place of each byte in s
	if strings.ContainsFunc(s, Hidden) {
		b := make([]byte, 0, len(s))
		for i, r := range s {
			for k := 0; !Hidden(r) && k < utf8.RuneLen(r); k++ {
				b, at = append(b, s[i+k]), append(at, i+k)
			}
		}
		bare = string(b)
	}
	var out strings.Builder
	pos := 0
	for _, m := range RE.FindAllStringIndex(bare, -1) {
		from, to := m[0], m[1]
		if at != nil {
			from, to = at[from], at[to-1]+1
		}
		out.WriteString(s[pos:from] + Mark)
		pos = to
	}
	out.WriteString(s[pos:])
	return bearerRE.ReplaceAllStringFunc(out.String(), func(m string) string {
		v := strings.LastIndexAny(m, " \t'\"") + 1
		if strings.HasPrefix(m[v:], Mark) {
			return m
		}
		return m[:v] + Mark + m[len(strings.TrimRight(m, ".)")):] // a full stop at the end stays
	})
}
