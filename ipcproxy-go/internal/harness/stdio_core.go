package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

const (
	stdioDefaultStopTimeout = 5 * time.Second
	stdioVersionTimeout     = 5 * time.Second
	stdioDefaultRecvMax     = CodexRecvMax
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// StdioApprovalFunc handles server-to-client approval/permission requests.
// When nil, every server request is strictly refused with JSON-RPC error -32601.
type StdioApprovalFunc func(method string, params map[string]any) (result any, rpcErr map[string]any)

// StdioLine is one newline-delimited JSON-RPC message read from a child's stdout.
type StdioLine struct {
	Msg map[string]any
	Raw string
	Err error
}

// StdioCoreConfig configures a shared direct-child stdio JSON-RPC session.
type StdioCoreConfig struct {
	Label          string // human label for errors, e.g. "Codex", "OpenCode"
	Binary         string
	Args           []string
	Cwd            string
	Env            []string
	StopTimeout    time.Duration
	MaxLineBytes   int
	OnApproval     StdioApprovalFunc
	OnNotification func(method string, params map[string]any)
	Stderr         io.Writer
	// ErrorFn optionally maps a JSON-RPC error object message into a domain error.
	// When nil, a plain one-sentence error is returned.
	ErrorFn func(errObj map[string]any) error
}

// StdioCore owns one direct-child process (Windows Job Object with KILL_ON_JOB_CLOSE
// on Windows, or its own session on POSIX), BOM-free UTF-8 newline-delimited JSON-RPC
// reader/writer, stopReadCh-safe Close(), secret-scrubbing stderr writer, and strictly
// fail-closed approval/permission handling.
type StdioCore struct {
	label        string
	pid          int
	stopTimeout  time.Duration
	maxLineBytes int
	onApproval   StdioApprovalFunc
	onNotify     func(method string, params map[string]any)
	errorFn      func(errObj map[string]any) error

	stdin  io.WriteCloser
	stdout io.ReadCloser
	proc   stdioProc
	waitFn func()

	readCh     chan StdioLine
	readDone   chan struct{}
	stopReadCh chan struct{}
	exitCh     chan struct{}

	nextID int64

	mu     sync.Mutex
	closed bool
}

// StdioCheckVersion runs `<binary> --version` with a short timeout and returns the trimmed first line.
func StdioCheckVersion(ctx context.Context, binary, label string, timeout time.Duration) (string, error) {
	if label == "" {
		label = "Program"
	}
	if timeout <= 0 {
		timeout = stdioVersionTimeout
	}
	if strings.TrimSpace(binary) == "" {
		return "", fmt.Errorf("%s binary path is empty.", label)
	}
	vctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(vctx, binary, "--version")
	cmd.SysProcAttr = grokSysProcAttr()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s version check failed: %s.", label, oneSentence(err.Error()))
	}
	ver := strings.TrimSpace(string(bytes.TrimPrefix(out, utf8BOM)))
	if ver == "" {
		return "", fmt.Errorf("%s version check returned empty output.", label)
	}
	if i := strings.IndexAny(ver, "\r\n"); i >= 0 {
		ver = strings.TrimSpace(ver[:i])
	}
	return ver, nil
}

// StartStdioCore spawns the child process with isolated pipes and starts its reader/waiter goroutines.
func StartStdioCore(cfg StdioCoreConfig) (*StdioCore, error) {
	if strings.TrimSpace(cfg.Binary) == "" {
		return nil, errors.New("stdio binary path is empty")
	}
	label := strings.TrimSpace(cfg.Label)
	if label == "" {
		label = "stdio"
	}
	stopTimeout := cfg.StopTimeout
	if stopTimeout <= 0 {
		stopTimeout = stdioDefaultStopTimeout
	}
	maxLine := cfg.MaxLineBytes
	if maxLine <= 0 {
		maxLine = stdioDefaultRecvMax
	}

	stderr := cfg.Stderr
	if stderr != nil {
		stderr = NewScrubbingWriter(stderr)
	}
	pid, proc, stdinW, stdoutR, waitFn, err := stdioStartProc(cfg.Binary, cfg.Args, cfg.Cwd, cfg.Env, stderr)
	if err != nil {
		return nil, fmt.Errorf("Could not start %s: %s.", label, oneSentence(err.Error()))
	}

	c := &StdioCore{
		label:        label,
		pid:          pid,
		stopTimeout:  stopTimeout,
		maxLineBytes: maxLine,
		onApproval:   cfg.OnApproval,
		onNotify:     cfg.OnNotification,
		errorFn:      cfg.ErrorFn,
		stdin:        stdinW,
		stdout:       stdoutR,
		proc:         proc,
		waitFn:       waitFn,
		readCh:       make(chan StdioLine, 64),
		readDone:     make(chan struct{}),
		stopReadCh:   make(chan struct{}),
		exitCh:       make(chan struct{}),
	}
	go func() {
		defer close(c.exitCh)
		if c.waitFn != nil {
			c.waitFn()
		}
	}()
	go c.readLoop()
	return c, nil
}

func (c *StdioCore) PID() int                 { return c.pid }
func (c *StdioCore) ReadCh() <-chan StdioLine { return c.readCh }
func (c *StdioCore) NextID() int64            { c.nextID++; return c.nextID }
func (c *StdioCore) NotifyCallback(m string, p map[string]any) {
	if c.onNotify != nil {
		c.onNotify(m, p)
	}
}

func (c *StdioCore) sendReadLine(ln StdioLine) bool {
	if c.stopReadCh == nil {
		c.readCh <- ln
		return true
	}
	select {
	case c.readCh <- ln:
		return true
	case <-c.stopReadCh:
		return false
	}
}

func (c *StdioCore) readLoop() {
	defer close(c.readDone)
	defer close(c.readCh)

	br := bufio.NewReaderSize(c.stdout, 64*1024)
	firstLine := true
	for {
		line, err := readBoundedStdioLine(br, c.maxLineBytes, c.label)
		if firstLine {
			line = bytes.TrimPrefix(line, utf8BOM)
			firstLine = false
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if !utf8.Valid(trimmed) {
				c.sendReadLine(StdioLine{Raw: string(trimmed), Err: errors.New("invalid UTF-8 line")})
				return
			}
			var msg map[string]any
			if uerr := json.Unmarshal(trimmed, &msg); uerr != nil || msg == nil {
				c.sendReadLine(StdioLine{Raw: string(trimmed), Err: errors.New("non-JSON line")})
				return
			}
			if !c.sendReadLine(StdioLine{Msg: msg, Raw: string(trimmed)}) {
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				c.sendReadLine(StdioLine{Err: err})
			}
			return
		}
	}
}

func readBoundedStdioLine(br *bufio.Reader, max int, label string) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(buf)+len(frag) > max {
			return nil, fmt.Errorf("%s line exceeded maximum size", label)
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return buf, err
		}
		if err != nil {
			return buf, err
		}
	}
}

// WriteJSON encodes obj as BOM-free UTF-8 JSON followed by a single '\n' and writes it to stdin.
func (c *StdioCore) WriteJSON(obj map[string]any) error {
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	b = bytes.TrimPrefix(b, utf8BOM)
	b = append(b, '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.stdin == nil {
		return fmt.Errorf("%s stdio session is closed", strings.ToLower(c.label))
	}
	_, err = c.stdin.Write(b)
	return err
}

// Notify sends a JSON-RPC 2.0 notification (no id).
func (c *StdioCore) Notify(method string, params any) error {
	if params == nil {
		params = map[string]any{}
	}
	return c.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
}

// HandleServerRequest routes an inbound server-to-client request.
// Strictly fail-closed: when OnApproval is nil, refuses with JSON-RPC error -32601
// ("approval required: refused because no approval handler is configured").
func (c *StdioCore) HandleServerRequest(id any, method string, params map[string]any) error {
	if c.onApproval != nil {
		res, rpcErr := c.onApproval(method, params)
		if rpcErr != nil {
			return c.WriteJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"error":   rpcErr,
			})
		}
		return c.WriteJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result":  res,
		})
	}
	return c.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    -32601,
			"message": "approval required: refused because no approval handler is configured",
		},
	})
}

// Call sends a JSON-RPC 2.0 request and waits for the matching response ID,
// forwarding server requests through HandleServerRequest and notifications through OnNotification.
// Note: does NOT require "jsonrpc":"2.0" on stdout responses (e.g. Codex 0.180.0 omits it).
func (c *StdioCore) Call(ctx context.Context, timeout time.Duration, method string, params map[string]any) (map[string]any, int, error) {
	rid := c.NextID()
	if params == nil {
		params = map[string]any{}
	}
	if err := c.WriteJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      rid,
		"method":  method,
		"params":  params,
	}); err != nil {
		return nil, 0, err
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	approvals := 0
	for {
		select {
		case <-cctx.Done():
			return nil, approvals, fmt.Errorf("timed out waiting for %s response", method)
		case ln, ok := <-c.readCh:
			if !ok {
				return nil, approvals, fmt.Errorf("%s exited unexpectedly", strings.ToLower(c.label))
			}
			if ln.Err != nil {
				return nil, approvals, fmt.Errorf("invalid message from %s: %w", strings.ToLower(c.label), ln.Err)
			}
			mName, hasMethod := ln.Msg["method"].(string)
			id, hasID := ln.Msg["id"]
			if hasID && !hasMethod && sameID(id, rid) {
				if ev, hasErr := ln.Msg["error"]; hasErr && ev != nil {
					e := cxMap(ev)
					if c.errorFn != nil {
						return nil, approvals, c.errorFn(e)
					}
					return nil, approvals, fmt.Errorf("%s refused %s: %s.", c.label, method, oneSentence(pyStr(e["message"])))
				}
				return cxMap(ln.Msg["result"]), approvals, nil
			}
			if hasMethod && hasID {
				approvals++
				if err := c.HandleServerRequest(id, mName, cxMap(ln.Msg["params"])); err != nil {
					return nil, approvals, err
				}
				continue
			}
			if hasMethod {
				c.NotifyCallback(mName, cxMap(ln.Msg["params"]))
			}
		}
	}
}

// Close stops the reader cleanly (closing stopReadCh so a full readCh can never deadlock),
// closes stdin (EOF), waits up to StopTimeout for a clean exit, then kills the Job Object
// (Windows) or process group (POSIX) so zero stray child processes remain.
func (c *StdioCore) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.stopReadCh != nil {
		close(c.stopReadCh)
	}
	stdin := c.stdin
	c.stdin = nil
	stdout := c.stdout
	c.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}

	grace := time.NewTimer(c.stopTimeout)
	select {
	case <-c.exitCh:
		grace.Stop()
	case <-grace.C:
		if c.proc != nil {
			c.proc.kill()
		}
		<-c.exitCh
	}

	if c.proc != nil {
		c.proc.release()
	}
	if stdout != nil {
		_ = stdout.Close()
	}
	<-c.readDone
	return nil
}

// stdioEnvAllowlist lists the only host environment variables inherited by direct stdio
// child processes (matching amdx.py's strict allowlist spirit for Grok). Everything else
// (API keys, tokens, A4SX_*, etc.) is dropped unless explicitly passed in extra.
var stdioEnvAllowlist = map[string]bool{
	"PATH":                    true,
	"PATHEXT":                 true,
	"SYSTEMROOT":              true,
	"WINDIR":                  true,
	"COMSPEC":                 true,
	"SYSTEMDRIVE":             true,
	"PROGRAMDATA":             true,
	"PROGRAMFILES":            true,
	"PROGRAMFILES(X86)":       true,
	"COMMONPROGRAMFILES":      true,
	"COMMONPROGRAMFILES(X86)": true,
	"NUMBER_OF_PROCESSORS":    true,
	"PROCESSOR_ARCHITECTURE":  true,
	"OS":                      true,
	"LANG":                    true,
	"LC_ALL":                  true,
	"LC_CTYPE":                true,
	"TERM":                    true,
	"TZ":                      true,
	"SSL_CERT_FILE":           true,
	"SSL_CERT_DIR":            true,
	"HTTP_PROXY":              true,
	"HTTPS_PROXY":             true,
	"ALL_PROXY":               true,
	"NO_PROXY":                true,
}

func appendNoProxyEntries(existing string, required ...string) string {
	existing = strings.TrimSpace(existing)
	present := make(map[string]bool)
	for _, part := range strings.Split(existing, ",") {
		if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
			present[p] = true
		}
	}
	var add []string
	for _, req := range required {
		r := strings.TrimSpace(req)
		if r == "" {
			continue
		}
		if !present[strings.ToLower(r)] {
			add = append(add, r)
			present[strings.ToLower(r)] = true
		}
	}
	if existing == "" {
		return strings.Join(add, ",")
	}
	if len(add) == 0 {
		return existing
	}
	return existing + "," + strings.Join(add, ",")
}

// StdioIsolatedEnv builds a process environment from a fixed allowlist of safe OS/network
// variables, with isolated HOME/USERPROFILE/APPDATA/LOCALAPPDATA/XDG_*/TEMP/TMP directories
// created under homeDir (mode 0700), localhost entries appended to any existing NO_PROXY,
// and any extra KEY=VALUE overrides (case-insensitive on Windows).
func StdioIsolatedEnv(homeDir string, extra []string) []string {
	override := map[string]string{
		"HOME":            homeDir,
		"USERPROFILE":     homeDir,
		"APPDATA":         filepath.Join(homeDir, "AppData", "Roaming"),
		"LOCALAPPDATA":    filepath.Join(homeDir, "AppData", "Local"),
		"XDG_CONFIG_HOME": filepath.Join(homeDir, ".config"),
		"XDG_DATA_HOME":   filepath.Join(homeDir, ".local", "share"),
		"XDG_STATE_HOME":  filepath.Join(homeDir, ".local", "state"),
		"XDG_CACHE_HOME":  filepath.Join(homeDir, ".cache"),
		"TEMP":            filepath.Join(homeDir, "tmp"),
		"TMP":             filepath.Join(homeDir, "tmp"),
	}
	for _, k := range []string{
		"APPDATA", "LOCALAPPDATA",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
		"TEMP", "TMP",
	} {
		_ = os.MkdirAll(override[k], 0o700)
	}
	type kvEntry struct {
		key string
		val string
	}
	extraOrder := make([]string, 0, len(extra))
	extraLast := make(map[string]kvEntry, len(extra))
	for _, kv := range extra {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			k, v := kv[:idx], kv[idx+1:]
			uk := strings.ToUpper(k)
			if _, ok := extraLast[uk]; !ok {
				extraOrder = append(extraOrder, uk)
			}
			extraLast[uk] = kvEntry{key: k, val: v}
			override[uk] = v
			noteProxyLogin(uk, v)
		}
	}
	var existingNoProxy string
	base := make([]string, 0, len(stdioEnvAllowlist)+len(override)+len(extraOrder))
	seen := make(map[string]bool, len(stdioEnvAllowlist)+len(override))
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		uk := strings.ToUpper(kv[:idx])
		if uk == "NO_PROXY" {
			if existingNoProxy == "" {
				existingNoProxy = kv[idx+1:]
			}
			continue
		}
		if val, ok := override[uk]; ok {
			if !seen[uk] {
				base = append(base, kv[:idx]+"="+val)
				seen[uk] = true
			}
			continue
		}
		if !stdioEnvAllowlist[uk] || seen[uk] {
			continue
		}
		base = append(base, kv)
		seen[uk] = true
		noteProxyLogin(uk, kv[idx+1:])
	}
	if _, hasNoProxy := extraLast["NO_PROXY"]; !hasNoProxy {
		override["NO_PROXY"] = appendNoProxyEntries(existingNoProxy, "127.0.0.1", "localhost")
	}
	for _, uk := range extraOrder {
		if !seen[uk] {
			e := extraLast[uk]
			base = append(base, e.key+"="+e.val)
			seen[uk] = true
		}
	}
	for k, v := range override {
		uk := strings.ToUpper(k)
		if !seen[uk] {
			base = append(base, k+"="+v)
			seen[uk] = true
		}
	}
	return base
}

var (
	stdioBearerRe    = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}`)
	stdioSKRe        = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{8,}`)
	stdioOtherKeyRe  = regexp.MustCompile(`\b(?:ghp|gho|ghs)_[A-Za-z0-9]{10,}|\bxox[baprs]-[A-Za-z0-9\-]{10,}`)
	stdioKVSecretRe  = regexp.MustCompile(`(?i)\b([A-Za-z0-9_]*(?:API_KEY|ACCESS_KEY|PASSWORD|PASSWD|SECRET|TOKEN))\s*=\s*(\\*"[^"]+"|\\*'[^']+'|[^\s"']+)`)
	stdioAuthRe      = regexp.MustCompile(`(?i)\b(Authorization["']?\s*[:=]\s*["']?(?:Basic|Digest|Token)\s+)[^\r\n"']+`)
	stdioBasicRe     = regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/_\-]{4,}={0,2})`)
	stdioJSONSecRe   = regexp.MustCompile(`(?i)("(?:api_key|apiKey|access_token|auth_token|refresh_token|session_token|authorization|password|secret|token)"\s*:\s*")([^"]+)(")`)
	stdioURLSchemeRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://`)
	stdioPEMBeginRe  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	stdioPEMEndRe    = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	stdioPEMBlockRe  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// scrubURLUserInfo redacts credentials in URLs from "://" up to "@":
//   - Pass 1: if "@" appears before the first "/", "?", or "#", redact up to the last "@" before that delimiter.
//   - Pass 2: if "scheme://<left>:<right>" has ":" before the first "/", "?", or "#" and an "@" later in the URL token,
//     redact up to that "@" unless <left>:<right> is a hostname + 1..5 digit port followed by "/", "?", or "#".
func scrubURLUserInfo(s string) string {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s
	}
	var b strings.Builder
	pos := 0
	changed := false
	for pos < len(s) {
		loc := stdioURLSchemeRe.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		authStart := pos + loc[1]

		tokEnd := authStart
		for tokEnd < len(s) {
			ch := s[tokEnd]
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '"' || ch == '<' || ch == '>' || ch == '`' {
				break
			}
			tokEnd++
		}
		tok := s[authStart:tokEnd]
		firstDelim := len(tok)
		for i := 0; i < len(tok); i++ {
			if tok[i] == '/' || tok[i] == '?' || tok[i] == '#' {
				firstDelim = i
				break
			}
		}

		// Pass 1: "@" before first "/", "?", "#".
		redactEnd := -1
		if lastAt := strings.LastIndexByte(tok[:firstDelim], '@'); lastAt >= 0 {
			redactEnd = lastAt
		} else if firstDelim < len(tok) {
			// Pass 2: unencoded "/", "?", "#" in password after "user:".
			auth := tok[:firstDelim]
			if hasColon := strings.IndexByte(auth, ':') > 0; hasColon {
				if lastAtFull := strings.LastIndexByte(tok, '@'); lastAtFull > firstDelim {
					if !isHostAndPort(auth) {
						redactEnd = lastAtFull
					}
				}
			}
		}

		if redactEnd >= 0 {
			if !changed {
				b.Grow(len(s))
				changed = true
			}
			b.WriteString(s[pos:authStart])
			b.WriteString("[REDACTED]")
			pos = authStart + redactEnd
			// Emit the "@" and continue scanning after it.
			b.WriteByte('@')
			pos++
			continue
		}

		if changed {
			b.WriteString(s[pos:tokEnd])
		}
		pos = tokEnd
	}
	if !changed {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

func isHostAndPort(auth string) bool {
	var left, right string
	if strings.HasPrefix(auth, "[") {
		cb := strings.IndexByte(auth, ']')
		if cb <= 0 || cb+1 >= len(auth) || auth[cb+1] != ':' {
			return false
		}
		left = auth[:cb+1]
		right = auth[cb+2:]
	} else {
		colon := strings.IndexByte(auth, ':')
		if colon <= 0 {
			return false
		}
		left = auth[:colon]
		right = auth[colon+1:]
	}
	isHost := strings.Contains(left, ".") || strings.EqualFold(left, "localhost") || (strings.HasPrefix(left, "[") && strings.HasSuffix(left, "]"))
	if !isHost {
		return false
	}
	if len(right) < 1 || len(right) > 5 {
		return false
	}
	for i := 0; i < len(right); i++ {
		if right[i] < '0' || right[i] > '9' {
			return false
		}
	}
	return true
}

// ScrubSecrets redacts bearer tokens, API keys, URL userinfo, PEM private keys, and common secret assignments from logs and errors.
func ScrubSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = hideProxyLogins(s)
	s = stdioPEMBlockRe.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = strings.ReplaceAll(redact.Text(s), redact.Mark, "[REDACTED]")
	s = stdioAuthRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = stdioBasicRe.ReplaceAllStringFunc(s, scrubBasic)
	s = stdioBearerRe.ReplaceAllString(s, "Bearer [REDACTED]")
	s = stdioSKRe.ReplaceAllString(s, "[REDACTED]")
	s = stdioOtherKeyRe.ReplaceAllString(s, "[REDACTED]")
	s = scrubURLUserInfo(s)
	s = stdioKVSecretRe.ReplaceAllString(s, "${1}=[REDACTED]")
	s = stdioJSONSecRe.ReplaceAllString(s, "${1}[REDACTED]${3}")
	return s
}

const (
	scrubbingWriterMaxBuf = 64 * 1024
	scrubbingPEMTailLen   = 128
)

type scrubbingWriter struct {
	mu       sync.Mutex
	w        io.Writer
	buf      []byte
	dropTail []byte
	inPEM    bool
	dropping bool
}

// scanDropLocked follows the private key markers in text that is left out, so that afterwards w.inPEM says
// whether a key is still open. dropTail keeps the end of the text for a marker split over two writes.
func (w *scrubbingWriter) scanDropLocked(data []byte) {
	rest := append(append([]byte(nil), w.dropTail...), data...)
	for {
		re := stdioPEMBeginRe
		if w.inPEM {
			re = stdioPEMEndRe
		}
		loc := re.FindIndex(rest)
		if loc == nil {
			break
		}
		w.inPEM = !w.inPEM
		rest = rest[loc[1]:]
	}
	if len(rest) > scrubbingPEMTailLen {
		rest = rest[len(rest)-scrubbingPEMTailLen:]
	}
	w.dropTail = append(w.dropTail[:0], rest...)
}

// NewScrubbingWriter wraps w so output is buffered and scrubbed one full line at a time,
// hiding multi-line PEM private key blocks. If a single line exceeds 64 KB, it writes
// "[line over 64 KB left out]\n" and drops everything up to the next newline (keeping any
// open BEGIN ... PRIVATE KEY block open). Call Close() on EOF to flush and scrub any
// trailing partial line (does not close w).
func NewScrubbingWriter(w io.Writer) io.WriteCloser {
	if w == nil {
		return nil
	}
	return &scrubbingWriter{w: w}
}

func (w *scrubbingWriter) writeLineLocked(line string) error {
	for line != "" {
		if w.inPEM {
			endLoc := stdioPEMEndRe.FindStringIndex(line)
			if endLoc == nil {
				return nil
			}
			w.inPEM = false
			line = line[endLoc[1]:]
			continue
		}
		begLoc := stdioPEMBeginRe.FindStringIndex(line)
		if begLoc == nil {
			_, err := io.WriteString(w.w, ScrubSecrets(line))
			return err
		}
		if begLoc[0] > 0 {
			if _, err := io.WriteString(w.w, ScrubSecrets(line[:begLoc[0]])); err != nil {
				return err
			}
		}
		rest := line[begLoc[1]:]
		if endLoc := stdioPEMEndRe.FindStringIndex(rest); endLoc != nil {
			if _, err := io.WriteString(w.w, "[REDACTED PRIVATE KEY]"); err != nil {
				return err
			}
			line = rest[endLoc[1]:]
			continue
		}
		if _, err := io.WriteString(w.w, "[REDACTED PRIVATE KEY]\n"); err != nil {
			return err
		}
		w.inPEM = true
		return nil
	}
	return nil
}

func (w *scrubbingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rem := p
	for len(rem) > 0 {
		if w.dropping {
			idx := bytes.IndexByte(rem, '\n')
			if idx < 0 {
				w.scanDropLocked(rem)
				return len(p), nil
			}
			w.scanDropLocked(rem[:idx])
			w.dropTail = w.dropTail[:0]
			w.dropping = false
			rem = rem[idx+1:]
			continue
		}
		idx := bytes.IndexByte(rem, '\n')
		if idx >= 0 {
			chunk := rem[:idx+1]
			rem = rem[idx+1:]
			if len(w.buf)+len(chunk) > scrubbingWriterMaxBuf {
				w.scanDropLocked(w.buf)
				w.scanDropLocked(chunk)
				w.buf = w.buf[:0]
				w.dropTail = w.dropTail[:0]
				if _, err := io.WriteString(w.w, "[line over 64 KB left out]\n"); err != nil {
					return 0, err
				}
				continue
			}
			var line string
			if len(w.buf) > 0 {
				w.buf = append(w.buf, chunk...)
				line = string(w.buf)
				w.buf = w.buf[:0]
			} else {
				line = string(chunk)
			}
			if err := w.writeLineLocked(line); err != nil {
				return 0, err
			}
			continue
		}
		if len(w.buf)+len(rem) > scrubbingWriterMaxBuf {
			w.scanDropLocked(w.buf)
			w.scanDropLocked(rem)
			w.buf = w.buf[:0]
			w.dropping = true
			if _, err := io.WriteString(w.w, "[line over 64 KB left out]\n"); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		w.buf = append(w.buf, rem...)
		break
	}
	return len(p), nil
}

// Close flushes and scrubs any remaining buffered partial line without closing w.
func (w *scrubbingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dropping {
		w.buf = w.buf[:0]
		w.dropTail = w.dropTail[:0]
		w.dropping = false
		return nil
	}
	if len(w.buf) == 0 {
		w.inPEM = false
		return nil
	}
	rem := string(w.buf)
	w.buf = w.buf[:0]
	return w.writeLineLocked(rem)
}

func oneSentence(s string) string {
	s = ScrubSecrets(s)
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "unknown error"
	}
	return s
}
