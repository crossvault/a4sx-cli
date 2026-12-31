package proxy

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// How a notice and a relayed message read in the session's window: who and what first, a4sx's own mark and the ids last.

const (
	noticeNameWithin = 60 // ipc_proxy.py NOTICE_NAME_WITHIN
	ownWordsMax      = 60 // ipc_proxy.py OWN_WORDS_MAX
	ownWordsMin      = 6  // ipc_proxy.py OWN_WORDS_MIN
)

var (
	ansiRe = regexp.MustCompile("(?:\x1b\\[|\u009b)[0-?]*[ -/]*[@-~]" +
		"|(?:\x1b[\\]PX^_]|[\u009d\u0090\u0098\u009e\u009f])[^\x07\x1b\u009c]*(?:\x07|\x1b\\\\|\u009c)?" +
		"|\x1b[ -/]*[0-~]")
	relayedRe = func() *regexp.Regexp { // RelayedText's first line
		first, _, _ := strings.Cut(RelayedText, "\n")
		return regexp.MustCompile(`\A` + strings.Replace(regexp.QuoteMeta(first), "%s%s", `([^\s,;«»\[\]]+)((?:,[^\n]*)?)`, 1) + `\z`)
	}()
)

// cutWords is cut_words: words in at most n characters, "…" at the end when something is missing; never cut inside a
// character.
func cutWords(words string, n int) string {
	if utf8.RuneCountInString(words) <= n {
		return words
	}
	out, size := "", 0
	for _, part := range nameParts(words) {
		if size+len(part) > n-1 {
			break
		}
		out, size = out+string(part), size+len(part)
	}
	if strings.TrimSpace(out) == "" {
		return ""
	}
	return strings.TrimRightFunc(out, unicode.IsSpace) + "…"
}

// firstWords is first_words: the first words of a message for the notice its own sender gets: one line, without terminal
// codes, control and bidi characters, at most ownWordsMax characters; "" when nothing is left.
func firstWords(body string) string {
	text := strings.ReplaceAll(harness.HcNormalise(ansiRe.ReplaceAllString(truncRunes(body, 4096), "")), `"`, "'")
	text = strings.Map(func(r rune) rune {
		switch {
		case unicode.In(r, unicode.Z) || r == '\n' || r == '\t':
			return ' '
		case unicode.In(r, unicode.Cs, unicode.Co) || (r != 0x200D && strings.ContainsRune(harness.EnvTagZeroWidth, r)):
			return -1
		}
		return r
	}, text)
	return cutWords(strings.Join(strings.FieldsFunc(text, func(r rune) bool { return r == ' ' }), " "), ownWordsMax)
}

// noticeShown is notice_shown: a notice as the session reads it: the cell it is about and what happened first, a4sx's own
// mark and the message's tag in the last line; words: the message's first words, or "". Without about, or when text
// doesn't start with NoticePrefix, it comes back as it is.
func noticeShown(text, about, words string) string {
	rest, ok := strings.CutPrefix(text, NoticePrefix)
	if about == "" || !ok {
		return text
	}
	said, tag, nl := rpartition(rest, "\n")
	if !nl || !strings.HasPrefix(tag, harness.RelayLast) {
		said, tag = rest, ""
	}
	if !strings.Contains(truncRunes(said, noticeNameWithin), about) {
		said = "«" + about + "»: " + said
	}
	if words != "" {
		said += fmt.Sprintf(OwnWordsText, words)
	}
	return strings.TrimRightFunc(said+"\n"+NoticePrefix+tag, unicode.IsSpace)
}

// shortWithWords is short_with_words: a notice's short form with as many of the message's first words as its line has
// room for.
func shortWithWords(short, words string) string {
	n0 := utf8.RuneCountInString(words)
	for n := n0; n >= max(min(n0, ownWordsMin), 1); n-- {
		cut := cutWords(words, n)
		if cut == "" {
			continue
		}
		got := short + ` ("` + cut + `")`
		o := pyjson.Obj{{K: "text", V: got}, {K: "type", V: "a4sx.notice"}, {K: "authority", V: "a4sx"}}
		if len(pyjson.Compact(o)) < noticeShortLineMax {
			return got
		}
	}
	return short
}

// relayedShown is relayed_shown: a relayed message as Claude Code shows it: who wrote and that it isn't the user first,
// how it came after it. Only the first line changes, and only here, last of all: every check reads RelayedText's form.
// What says "[relayed via a4sx ipc-proxy from NAME" stays whole: the launch line names it, and older programs look for it.
func relayedShown(text string) string {
	first, rest, nl := strings.Cut(text, "\n")
	m := relayedRe.FindStringSubmatch(first)
	if !nl || m == nil {
		return text
	}
	return fmt.Sprintf(RelayedShownText, m[1], m[1], m[2], rest)
}

// keepWords is _keep_words: the first words of an own message, for a later notice about it: in memory only.
func (p *Proxy) keepWords(msgID, body string) {
	words := firstWords(body)
	if words == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ownWords == nil {
		p.ownWords = NewOMap[string, string]()
	}
	if _, ok := p.ownWords.Get(msgID); !ok {
		p.ownWords.Set(msgID, words)
	}
	for p.ownWords.Len() > RcptTrackMax {
		p.ownWords.PopFront()
	}
}

// wordsOf is the first words of the own message a notice with the id nid is about, or "".
func (p *Proxy) wordsOf(nid string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ownWords == nil {
		return ""
	}
	w, _ := p.ownWords.Get(nid[strings.LastIndexByte(nid, '-')+1:])
	return w
}
