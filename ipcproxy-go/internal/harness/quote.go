package harness

// The presentation of a relayed peer body in a harness that shows text (#2803, §26.20 / §26.20a), ported from
// cli/ipc_proxy.py: hc_normalise, env_tag_neutral (both modes: raw=False for a normalised body, raw=True for Claude
// Code's envelope), hc_neutral_lines and relayed_quoted. Every table is generated from the Python's values
// (texts_gen.go); strings are handled by code point as Python's str is.

import (
	"regexp"
	"strings"
	"unicode"
)

var hcStripRe = regexp.MustCompile(hcStripPattern)

// hcLineBreak is HC_LINE_BREAKS_RE's set after "\r\n": \r, \v, \f, NEL, U+2028, U+2029.
func hcLineBreak(r rune) bool {
	switch r {
	case '\r', '\v', '\f', '\u0085', '\u2028', '\u2029':
		return true
	}
	return false
}

// isCc is unicodedata.category(ch) == "Cc".
func isCc(r rune) bool { return unicode.Is(unicode.Cc, r) }

// HcNormalise is hc_normalise: every line-break variant becomes \n; C0 / C1 controls but \t and \n, bidi controls
// and tag characters are removed, except the three RGI subdivision flags (HcSubdivisionFlags), each kept whole.
func HcNormalise(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.Map(func(r rune) rune {
		if hcLineBreak(r) {
			return '\n'
		}
		return r
	}, text)
	var b strings.Builder
	part := func(s string) {
		s = hcStripRe.ReplaceAllString(s, "")
		for _, r := range s {
			if r == '\n' || r == '\t' || !isCc(r) {
				b.WriteRune(r)
			}
		}
	}
	start := 0
	for i := 0; i < len(text); {
		hit := ""
		for _, f := range HcSubdivisionFlags {
			if strings.HasPrefix(text[i:], f) {
				hit = f
				break
			}
		}
		if hit == "" {
			i++
			continue
		}
		part(text[start:i])
		b.WriteString(hit)
		i += len(hit)
		start = i
	}
	part(text[start:])
	return b.String()
}

// envTagSkip is _env_tag_skip: a zero-width character, and on raw text also what HcNormalise would remove.
func envTagSkip(r rune, raw bool) bool {
	if strings.ContainsRune(EnvTagZeroWidth, r) {
		return true
	}
	return raw && r != '\n' && r != '\t' && (hcStripRe.MatchString(string(r)) || isCc(r))
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// envTagFoldOf is env_tag_neutral's fold of one character: ASCII lowered, ENV_TAG_HYPHENS "-", else its casefold +
// NFKC from envTagFold, or (a character whose fold has nothing of ENV_TAG in it) one character no match can hold.
func envTagFoldOf(r rune) string {
	if r < 0x80 {
		if 'A' <= r && r <= 'Z' {
			r += 'a' - 'A'
		}
		return string(r)
	}
	if strings.ContainsRune(EnvTagHyphens, r) {
		return "-"
	}
	if f, ok := envTagFold[r]; ok {
		return f
	}
	return "\x00"
}

func asciiSplit(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 && c != '\t' && c != '\n') || c == 0x7f {
			return true
		}
	}
	return false
}

// EnvTagNeutral is env_tag_neutral(text, raw=False): every case and look-alike form of EnvTag with an angle bracket
// around it neutralised (the opening bracket before it and the first closing one after it on that line become
// EnvTagNeutralOpen / EnvTagNeutralClose), line by line; text without any comes back unchanged. For a body that
// went through HcNormalise first (HcNeutralLines).
func EnvTagNeutral(text string) string { return envTagNeutral(text, false) }

// EnvTagNeutralRaw is env_tag_neutral(text, raw=True): the same on text that was NOT through HcNormalise (Claude
// Code's envelope, which carries the body as sent): the folded copy also leaves out what HcNormalise would remove
// (bidi and tag characters, C0 / C1 controls but \t and \n), and an ASCII line with such a control in it is folded
// character by character too, so a tag split by one is still found (§26.20a rule 2, ET-5).
func EnvTagNeutralRaw(text string) string { return envTagNeutral(text, true) }

func envTagNeutral(text string, raw bool) string {
	if isASCII(text) && !strings.Contains(strings.ToLower(text), EnvTag) && !asciiSplit(text) {
		return text
	}
	lines := strings.Split(text, "\n")
	changed := false
	nTag := len([]rune(EnvTag))
	nOpen, nClose := []rune(EnvTagNeutralOpen)[0], []rune(EnvTagNeutralClose)[0]
	for n, line := range lines {
		chars := []rune(line)
		var folded []rune
		var at []int // nil: the folded copy's positions are the line's own
		if isASCII(line) && !(raw && asciiSplit(line)) {
			folded = []rune(strings.ToLower(line))
		} else {
			at = []int{}
			for i, ch := range chars {
				if envTagSkip(ch, raw) {
					continue
				}
				for _, fr := range envTagFoldOf(ch) {
					folded = append(folded, fr)
					at = append(at, i)
				}
			}
		}
		tag := []rune(EnvTag)
		find := func(from int) int {
			for k := from; k+nTag <= len(folded); k++ {
				if string(folded[k:k+nTag]) == string(tag) {
					return k
				}
			}
			return -1
		}
		k := find(0)
		if k < 0 {
			continue
		}
		nxt := make([]int, len(chars)+1)
		closeAt := -1
		nxt[len(chars)] = -1
		for i := len(chars) - 1; i >= 0; i-- {
			if strings.ContainsRune(EnvTagClose, chars[i]) {
				closeAt = i
			}
			nxt[i] = closeAt
		}
		floor := 0
		for k >= 0 {
			s, e := k, k+nTag
			if at != nil {
				s, e = at[k], at[k+nTag-1]+1
			}
			b := s - 1
			for b >= floor && envTagSkip(chars[b], true) {
				b--
			}
			if b >= floor && strings.ContainsRune(EnvTagSlash, chars[b]) {
				b--
				for b >= floor && envTagSkip(chars[b], true) {
					b--
				}
			}
			if b >= floor && strings.ContainsRune(EnvTagOpen, chars[b]) {
				chars[b], changed = nOpen, true
			}
			if c := nxt[e]; c >= 0 {
				chars[c], changed = nClose, true
			}
			floor = e
			k = find(k + nTag)
		}
		lines[n] = string(chars)
	}
	if !changed {
		return text
	}
	return strings.Join(lines, "\n")
}

// HcNeutralLines is hc_neutral_lines: HcNormalise, EnvTagNeutral, PeerTextEscapes on a host that isn't "plain",
// then every line, an empty one too, starts with HcQuote.
func HcNeutralLines(text, host string) string {
	text = EnvTagNeutral(HcNormalise(text))
	if host != "plain" {
		for _, ab := range PeerTextEscapes {
			text = strings.ReplaceAll(text, ab[0], ab[1])
		}
	}
	lines := strings.Split(text, "\n")
	for i, ln := range lines {
		lines[i] = HcQuote + ln
	}
	return strings.Join(lines, "\n")
}

// RelayedQuoted is relayed_quoted. Known difference: Go strings hold no lone surrogate (encoding/json decodes a
// "\ud800" escape in a peer's body to U+FFFD), where Python keeps one in a str; Go's prompt then has U+FFFD there.
//
// What it does: a relayed peer message (its RelayFirst line, the body, its RelayLast line) with
// the body through HcNeutralLines for host; anything else comes back unchanged.
func RelayedQuoted(text, host string) string {
	if !strings.HasPrefix(text, RelayFirst) {
		return text
	}
	first, rest, _ := strings.Cut(text, "\n")
	i := strings.LastIndex(rest, "\n")
	if i < 0 {
		return text
	}
	body, last := rest[:i], rest[i+1:]
	if !strings.HasPrefix(last, RelayLast) {
		return text
	}
	return first + "\n" + HcNeutralLines(body, host) + "\n" + last
}

// NameClean is name_clean. Known difference: "printable" here is Go's unicode tables (unicode.IsPrint), Python's
// is CPython's unicodedata (3.12: Unicode 15.0.0); a character assigned in a later Unicode version is printable here
// and removed there. Only a definer name reaches this, and the Go proxy has none yet (no verified sender class).
//
// What it does: printable characters only (no control, line break, bidi, zero-width or tag character),
// no « », whitespace collapsed, cut to n code points; "" when nothing is left.
func NameClean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == '\u00ab' || r == '\u00bb' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return strings.TrimSpace(cutRunes(s, n))
}
