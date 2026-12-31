// Package ccpipe is Claude Code's inbox on Windows as the proxy writes to it: a named pipe
// (\\.\pipe\LOCAL\cc-msg-<32 hex>) that takes an auth line with the token Claude Code published next to its
// session record (<sessions>/<pid>.<sha256 of the pipe name>.key), then one frame line. Ported from
// cli/ipc_proxy.py (cc_socket_key_hash, pf_is_pipe_path, pf_start_matches, Proxy._win_harness_token,
// Proxy._pipe_server_ok, Proxy._deliver_pipe). The path and token helpers are OS-neutral; Send is Windows only.
package ccpipe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// ErrServer is a pipe whose server failed the check (Why says which reason, as _pipe_server_ok's).
type ErrServer struct{ Why string }

func (e *ErrServer) Error() string { return e.Why }

// Handed wraps an error after the frame had started going out: Claude Code may have it (#2177, never sent twice).
type Handed struct{ Err error }

func (e *Handed) Error() string { return e.Err.Error() }
func (e *Handed) Unwrap() error { return e.Err }

// ErrNoKey: needToken and no token: nothing was written (#3303 S-B: an attached session's inbox needs the auth line).
var ErrNoKey = errors.New("harness_no_key")

// ErrPipeBusy is a cross-platform sentinel matching Windows ERROR_PIPE_BUSY (231).
var ErrPipeBusy = errors.New("all pipe instances are busy")

// PipeOpenRetryDelays is the bounded backoff schedule for transient pre-delivery Windows named-pipe open
// errors (os.ErrNotExist / ERROR_PIPE_BUSY): 100ms + 250ms + 500ms + 1s + 1.5s = 3.35s total budget.
var PipeOpenRetryDelays = []time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	1000 * time.Millisecond,
	1500 * time.Millisecond,
}

// IsTransientOpenErr reports a pre-delivery named-pipe open error that may clear briefly
// (ERROR_FILE_NOT_FOUND / os.ErrNotExist or ERROR_PIPE_BUSY). Never true after *Handed.
func IsTransientOpenErr(err error) bool {
	if err == nil {
		return false
	}
	var hd *Handed
	if errors.As(err, &hd) {
		return false
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrPipeBusy) || isPipeBusyOS(err)
}

// PeerProtocols are the session records' peerProtocol values whose inbox frames this writes
// (ATTACH_PIPE_PEER_PROTOCOLS): Claude Code's own mechanism, so only the format this was built against.
var PeerProtocols = []int64{1}

// pipePrefixes is PF_PIPE_PREFIXES (compared lowercased).
var pipePrefixes = []string{`\\.\pipe\`, `\\?\pipe\`, `//./pipe/`}

// IsPipePath is pf_is_pipe_path: a Windows named-pipe path.
func IsPipePath(p string) bool {
	l := strings.ToLower(p)
	for _, pre := range pipePrefixes {
		if strings.HasPrefix(l, pre) {
			return true
		}
	}
	return false
}

var ccPipeRe = regexp.MustCompile(`(?i)^[\\/]{2}[.?][\\/]pipe[\\/](?:(LOCAL)[\\/])?([^\\/]+)$`)
var trailingDotSpace = regexp.MustCompile(`[. ]$`)

// KeyHash is cc_socket_key_hash: the sha256 hex of a messaging socket path as Claude Code names its
// <pid>.<hash>.key: a pipe name goes to \\.\pipe\<name with A-Z lowercased> (LOCAL\ kept as written, A-Z only),
// anything else as it is.
func KeyHash(path string) string {
	if m := ccPipeRe.FindStringSubmatch(path); m != nil && m[2] != "." && m[2] != ".." && !trailingDotSpace.MatchString(m[2]) {
		name := m[2]
		if m[1] != "" {
			name = `LOCAL\` + m[2]
		}
		path = `\\.\pipe\` + asciiLower(name)
	}
	h := sha256.Sum256([]byte(path))
	return hex.EncodeToString(h[:])
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// StartMatches is pf_start_matches: Claude Code's own rule for a Windows procStartFt: equal, or written in the other
// of its two encodings (FILETIME below 3e17, .NET ticks above), which it cannot compare either.
func StartMatches(recorded, actual string) bool {
	if recorded == "" || actual == "" {
		return false
	}
	if recorded == actual {
		return true
	}
	a, err1 := strconv.ParseInt(strings.TrimSpace(recorded), 10, 64)
	b, err2 := strconv.ParseInt(strings.TrimSpace(actual), 10, 64)
	if err1 != nil || err2 != nil {
		return false
	}
	return (a > 300000000000000000) != (b > 300000000000000000)
}

var tokenRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// startString is str() of a record's procStartFt / procStart (a number or a string), "" when absent.
func startString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return ""
	}
	if n, ok := pyjson.Int(v); ok {
		return strconv.FormatInt(n, 10)
	}
	return ""
}

// RecStart is `d.get("procStartFt") or d.get("procStart")` as a string: a record's or key's start ("" when neither
// is set; a falsy procStartFt such as 0 or "" falls through to procStart, as Python's `or`).
func RecStart(d map[string]any) string {
	if v := d["procStartFt"]; !falsy(v) {
		return startString(v)
	}
	return startString(d["procStart"])
}

func falsy(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case string:
		return x == ""
	}
	if n, ok := pyjson.Number(v); ok {
		return n == 0
	}
	return false
}

// HarnessToken is Proxy._win_harness_token: the inbox token Claude Code process `pid` (started at `start`, its
// procStartFt or procStart) published for its pipe `sock` in <sessDir>/<pid>.<hash>.key ({peerToken, procStartFt,
// …}). Key files whose hash is this pipe's come first; a key whose start time is not the process's belongs to an
// earlier process with that pid and is skipped; with needStart (claude-attach, #3303 S-C) a key that names no start
// is skipped too. "" when there is none. The token is never logged.
func HarnessToken(sessDir string, pid int, sock, start string, needStart bool) string {
	ents, err := os.ReadDir(sessDir)
	if err != nil {
		return ""
	}
	abs, _ := filepath.Abs(sock)
	exact := map[string]bool{KeyHash(sock): true}
	for _, p := range []string{sock, filepath.Clean(sock), abs} {
		h := sha256.Sum256([]byte(p))
		exact[hex.EncodeToString(h[:])] = true
	}
	keyRe := regexp.MustCompile(`^` + strconv.Itoa(pid) + `\.([0-9a-f]{64})\.key$`)
	type cand struct {
		name  string
		exact bool
	}
	var cands []cand
	for _, de := range ents {
		if m := keyRe.FindStringSubmatch(de.Name()); m != nil {
			cands = append(cands, cand{de.Name(), exact[m[1]]})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].exact != cands[j].exact {
			return cands[i].exact
		}
		return cands[i].name < cands[j].name
	})
	for _, c := range cands {
		b, err := readSmall(filepath.Join(sessDir, c.name), 4097)
		if err != nil {
			continue
		}
		d, ok := pyjson.LoadsObject(b)
		if !ok {
			continue
		}
		tok, _ := d["peerToken"].(string)
		if !tokenRe.MatchString(tok) {
			continue
		}
		rec := RecStart(d)
		if rec == "" && needStart {
			continue // #3303 S-C: an attached session's key must name its start (§41.I.2.5)
		}
		if rec == "" || StartMatches(rec, start) {
			return tok
		}
	}
	return ""
}

func readSmall(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	k, err := f.Read(buf)
	if k == 0 && err != nil {
		return nil, err
	}
	return buf[:k], nil
}

// AuthLine is the line Claude Code's inbox takes first: json.dumps({"type": "auth", "token": tok}) + "\n".
func AuthLine(tok string) []byte {
	return []byte(pyjson.Dumps(pyjson.Obj{{"type", "auth"}, {"token", tok}}) + "\n")
}
