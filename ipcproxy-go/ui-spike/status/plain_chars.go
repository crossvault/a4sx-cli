package status

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode"
)

// hiddenChars change how a text reads without being seen: they turn its direction, have no width, or only mark something.
var hiddenChars = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x00ad, 0x00ad, 1}, {0x034f, 0x034f, 1}, {0x061c, 0x061c, 1}, {0x115f, 0x1160, 1}, {0x17b4, 0x17b5, 1}, {0x180b, 0x180f, 1},
		{0x200b, 0x200f, 1}, {0x202a, 0x202e, 1}, {0x2060, 0x206f, 1}, {0x3164, 0x3164, 1}, {0xfe00, 0xfe0d, 1},
		{0xfeff, 0xfeff, 1}, {0xffa0, 0xffa0, 1}, {0xfff0, 0xfffb, 1},
	},
	R32: []unicode.Range32{{0x1bca0, 0x1bca3, 1}, {0x1d173, 0x1d17a, 1}, {0xe0000, 0xe0fff, 1}},
}

// regionFlagRx is the flag of a region (England, Wales, …): a black flag and hidden letters that belong to it.
var regionFlagRx = regexp.MustCompile("^\U0001F3F4[\U000E0061-\U000E007A]{2}[\U000E0030-\U000E0039\U000E0061-\U000E007A]{1,3}\U000E007F")

// joins says whether a joiner next to r belongs to the text: between emoji, and in scripts that need it, but not in Latin letters.
func joins(r rune) bool {
	return r > 0x2ff && !unicode.Is(unicode.Latin, r) && !unicode.Is(hiddenChars, r) && (unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsSymbol(r))
}

// plainChars takes control and hidden characters out of words that come from a4sx. Line breaks and tabs stay
// (a4sx sets its texts and logs in lines), and so do umlauts, other scripts and whole emoji.
func plainChars(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r != '\n' && r != '\t' && (r < ' ' || r > '~') }) < 0 {
		return s
	}
	var b strings.Builder
	in, prev := []rune(strings.ReplaceAll(s, "\r\n", "\n")), rune(0)
	for i := 0; i < len(in); i++ {
		r := in[i]
		switch {
		case r == '\r' || r == 0x2028 || r == 0x2029:
			r = '\n'
		case r == '\n' || r == '\t':
		case r == 0x200c || r == 0x200d:
			if !joins(prev) || i+1 == len(in) || !joins(in[i+1]) {
				continue
			}
		case r == 0x1f3f4:
			if flag := regionFlagRx.FindString(string(in[i:min(i+7, len(in))])); flag != "" {
				b.WriteString(flag)
				i += len([]rune(flag)) - 1
				prev = r
				continue
			}
		case unicode.IsControl(r) || unicode.Is(hiddenChars, r):
			continue
		}
		b.WriteRune(r)
		prev = r
	}
	return b.String()
}

// plainValue is plainChars for every text in decoded JSON.
func plainValue(v any) any {
	switch x := v.(type) {
	case string:
		return plainChars(x)
	case []any:
		for i := range x {
			x[i] = plainValue(x[i])
		}
	case map[string]any:
		for k, val := range x {
			if p := plainChars(k); p != k {
				delete(x, k)
				k = p
			}
			x[k] = plainValue(val)
		}
	}
	return v
}

// plainJSON is raw with plainValue applied, for answers that are decoded into a struct.
func plainJSON(raw []byte) []byte {
	if !bytes.ContainsFunc(raw, func(r rune) bool { return r == '\\' || r > '~' }) {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return raw // the caller says that it can't be read
	}
	if _, err := dec.Token(); err != io.EOF {
		return raw // trailing non-whitespace tokens
	}
	if b, err := json.Marshal(plainValue(v)); err == nil {
		return b
	}
	return raw
}

// PlainText is plainChars for the rest of the app: one line, without control or hidden characters.
func PlainText(s string) string {
	return strings.NewReplacer("\n", "", "\t", " ").Replace(plainChars(s))
}
