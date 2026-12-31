// Package harness implements multi-harness delivery adapters (Go ipc-proxy M3):
// Grok Build (`grok agent --leader stdio`), Codex app-server (RFC 6455 JSON-RPC over Unix socket),
// and ACP cell runners (`agy`, `claude-stream`, `opencode` — newline JSON-RPC over private socket).
package harness

import (
	"os"
	"regexp"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var (
	nameCleanRe  = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	whereCleanRe = regexp.MustCompile("[\x00-\x1f\u007f-\u009f\u2028\u2029\u00ab\u00bb]")
)

// fmtFields is Python's str.format for the named fields of a generated template (one pass: a value is never read
// again as a field).
func fmtFields(tmpl string, kv ...string) string {
	pairs := make([]string, 0, len(kv))
	for i := 0; i+1 < len(kv); i += 2 {
		pairs = append(pairs, "{"+kv[i]+"}", kv[i+1])
	}
	return strings.NewReplacer(pairs...).Replace(tmpl)
}

// cutRunes is Python's s[:n] on a str (code points).
func cutRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// PromptText is cli/ipc_proxy.py grok_prompt_text: the readable first line shared by Grok, Codex and ACP cells,
// then the message with a relayed peer body quoted (RelayedQuoted, for harness's PeerTextHosts entry; a harness not
// in it is "markup"). A claude-stream cell's first line also says the sender's class (SenderClasses; anything
// else is "other", and a class without a verified definer name is "other": fail closed).
func PromptText(fromLabel, text, harness, senderClass, definer string) string {
	host, ok := PeerTextHosts[harness]
	if !ok {
		host = "markup"
	}
	text = RelayedQuoted(text, host)
	name, rest, _ := strings.Cut(fromLabel, " (")
	if strings.HasPrefix(rest, "proxy notice") {
		about := ""
		if strings.HasPrefix(rest, "proxy notice about ") {
			about = rest[len("proxy notice about "):]
		} else if !strings.HasPrefix(name, "a4sx ") {
			about = name
		}
		about = nameCleanRe.ReplaceAllString(about, "")
		if len(about) > 64 {
			about = about[:64]
		}
		if about != "" {
			about = " about \u00ab" + about + "\u00bb"
		}
		return fmtFields(TextNoticeTmpl, "about", about) + "\n\n" + text
	}
	where := ""
	if rest != "" {
		where = " (" + rest
	}
	name = nameCleanRe.ReplaceAllString(name, "")
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		name = "a mesh cell"
	}
	where = cutRunes(whereCleanRe.ReplaceAllString(where, ""), 80)
	first := fmtFields(TextFromTmpl, "name", name, "where", where)
	if harness != "claude-stream" {
		return first + "\n\n" + text
	}
	cls := "other"
	for _, c := range SenderClasses {
		if senderClass == c {
			cls = c
		}
	}
	definer = NameClean(definer, 64)
	if cls != "other" && definer == "" {
		cls = "other"
	}
	phrase := fmtFields(SenderClassPhrases[cls], "definer", definer)
	return first + fmtFields(SenderClassLine, "phrase", phrase) + "\n\n" + text
}

// RefusedErr indicates the harness definitely did NOT take the turn (safe to retry).
type RefusedErr struct {
	Kind string
	Msg  string
}

func (e *RefusedErr) Error() string {
	if e.Msg != "" {
		return e.Kind + ": " + e.Msg
	}
	return e.Kind
}

// UncertainErr indicates the prompt was written and may have been taken (never auto-resend). Err, when set, is
// the failure itself (a Codex turn request with no answer: deliver logs its PyErrName, as Python's OSError).
type UncertainErr struct {
	Kind string
	Msg  string
	Err  error
}

func (e *UncertainErr) Unwrap() error { return e.Err }

func (e *UncertainErr) Error() string {
	if e.Msg != "" {
		return "uncertain(" + e.Kind + "): " + e.Msg
	}
	return "uncertain(" + e.Kind + ")"
}

// BusyErr indicates a Codex thread is running an unsteerable turn.
type BusyErr struct {
	Msg string
}

func (e *BusyErr) Error() string { return e.Msg }

// pfUid is pf.Uid; a var only so a test can make it fail on any OS (every caller refuses on its error).
var pfUid = pf.Uid

// isPrivateEntry: fi is ours (pf.Uid; refused when the user can't be told, as on Windows) and mode go-rwx.
func isPrivateEntry(fi os.FileInfo) bool {
	uid, err := pfUid()
	if err != nil {
		return false
	}
	return pf.FileOwnedBy(fi, uid, 0o077)
}

func pairs(p [][2]string) map[string]string {
	m := make(map[string]string, len(p))
	for _, kv := range p {
		m[kv[0]] = kv[1]
	}
	return m
}
