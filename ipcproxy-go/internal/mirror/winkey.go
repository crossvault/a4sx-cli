package mirror

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// PipePrefix is WIN_PIPE_PREFIX: a mirror's pipe on Windows is PipePrefix + 32 hex characters.
const PipePrefix = `\\.\pipe\LOCAL\cc-msg-`

var ccPipeRx = regexp.MustCompile(`(?i)^[\\/]{2}[.?][\\/]pipe[\\/](?:(LOCAL)[\\/])?([^\\/]+)$`)

// CCSocketKeyHash is cc_socket_key_hash: sha256 hex of a messaging socket path as Claude Code names its
// <pid>.<hash>.key. A pipe name goes to \\.\pipe\<name with A-Z lowercased> (LOCAL\ kept, as local\); anything else
// as it is.
func CCSocketKeyHash(path string) string {
	if m := ccPipeRx.FindStringSubmatch(path); m != nil && m[2] != "." && m[2] != ".." &&
		!strings.HasSuffix(m[2], ".") && !strings.HasSuffix(m[2], " ") {
		name := m[2]
		if m[1] != "" {
			name = `LOCAL\` + m[2]
		}
		path = `\\.\pipe\` + lowerAZ(name)
	}
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])
}

func lowerAZ(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// isAuthLine is _is_auth_line: a JSON object with "type": "auth".
func isAuthLine(ln []byte) bool {
	d, ok := pyjson.LoadsObject(ln)
	return ok && d["type"] == "auth"
}

// lineReader is what authedLine reads from: Read returns what is there, (0, nil) on EOF, errTimeout at the deadline.
type lineReader interface {
	readSome(n int, deadline time.Time) ([]byte, error)
}

// authed is authedLine's answer: the message line, a probe (EOF before any message), a line too long, or one
// without an auth line holding exactly the token (_win_authed_line's REFUSED_TOKEN).
type authed struct {
	line           []byte
	probe, tooLong bool
	refused        bool
}

// authedLine is _win_authed_line: the message line a sender wrote to a mirror pipe whose .key published `token`.
// Claude Code leads with {"type":"auth","token":...}; the line counts only after an auth line with exactly that
// token (compared in constant time).
func authedLine(c lineReader, token string, timeout time.Duration) authed {
	deadline := time.Now().Add(timeout)
	var buf []byte
	ok := false
	for len(buf) <= MaxLine {
		for {
			i := indexNL(buf)
			if i < 0 {
				break
			}
			ln := buf[:i]
			buf = buf[i+1:]
			if isAuthLine(ln) {
				d, _ := pyjson.LoadsObject(ln)
				tok, isStr := d["token"].(string)
				ok = isStr && hmac.Equal([]byte(tok), []byte(token))
				continue
			}
			if len(strings.TrimSpace(string(ln))) == 0 {
				continue
			}
			if ok {
				return authed{line: append([]byte(nil), ln...)}
			}
			return authed{refused: true}
		}
		d, err := c.readSome(65536, deadline)
		if err != nil || len(d) == 0 {
			break
		}
		buf = append(buf, d...)
	}
	if len(buf) > MaxLine {
		return authed{tooLong: true}
	}
	if len(strings.TrimSpace(string(buf))) == 0 || isAuthLine(buf) {
		return authed{probe: true}
	}
	if ok {
		return authed{line: buf}
	}
	return authed{refused: true}
}
