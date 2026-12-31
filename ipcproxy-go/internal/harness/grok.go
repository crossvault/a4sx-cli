package harness

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	GrokBridgesMax    = 4                  // GROK_BRIDGES_MAX
	GrokSessionsMax   = 64 << 10           // Proxy.GROK_SESSIONS_MAX: active_sessions.json
	GrokRPCS          = 15 * time.Second   // GROK_RPC_S: initialize and session/load together
	GrokAcceptS       = 10 * time.Second   // GROK_ACCEPT_S
	GrokTurnMax       = 1800 * time.Second // GROK_TURN_MAX_S
	GrokLineMax       = 8 << 20            // GROK_LINE_MAX: the longest line taken from the bridge
	GrokEchoN         = 1000               // GROK_ECHO_N (characters)
	GrokLeaderSock    = "leader.sock"      // GROK_LEADER_SOCK
	GrokLeaderLock    = "leader.lock"      // GROK_LEADER_LOCK
	grokLeaderLockMax = 64                 // max bytes read from leader.lock
	grokCwdMax        = 4096               // _grok_record: the longest cwd taken
)

var (
	grokUUIDRe      = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
	grokLeaderPIDRe = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	grokCwdBadRe    = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	grokSlots       = make(chan struct{}, GrokBridgesMax)
	// GROK_STOP_REASONS; grokTookReasons are the ones that count as taken ("cancelled" is reported, not taken)
	grokStopReasons = map[string]bool{
		"end_turn": true, "cancelled": true, "refusal": true, "max_tokens": true, "max_turn_requests": true,
	}
	grokTookReasons = map[string]bool{
		"end_turn": true, "refusal": true, "max_tokens": true, "max_turn_requests": true,
	}
)

// GrokSessionEntry is one active session entry from GROK_HOME/active_sessions.json.
type GrokSessionEntry struct {
	SessionID string
	PID       int
	Cwd       string
}

// pyIntOf is Python's int(x) for a JSON value decoded with UseNumber (a bool is the caller's to refuse): an
// integer, a float truncated, a string of a decimal integer (surrounding whitespace allowed); ok false where
// Python raises. Python's int() also takes "1_000" and non-ASCII digits: those are refused here (fail closed).
func pyIntOf(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n, true
		}
		f, err := x.Float64()
		if err != nil || f != f || f > 9.2e18 || f < -9.2e18 {
			return 0, false
		}
		return int64(f), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}

// pyStrOf is str(x) where only a string, or an integer's digits, can ever match the session id pattern. A JSON
// number without a fraction or an exponent is an int to Python at any size, and its str() is the literal as
// written (JSON allows no leading zero; "-0" is "0"), so a 36-digit one is taken as Python takes it. Any other value
// (a float's str() has "." or "e", None, True, a list) can't match: "".
func pyStrOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		if s := x.String(); !strings.ContainsAny(s, ".eE") {
			if s == "-0" {
				return "0"
			}
			return s
		}
	}
	return ""
}

// pyNonFinite is the value put where Python's json reads NaN, Infinity or -Infinity: an object no reader here
// takes as a number, a string or a list (int(nan) raises, str(nan) is "nan": neither is ever a pid or a session id),
// and still not a valid object key, so a document Python refuses stays refused.
const pyNonFinite = `{"\u0000a4sx-non-finite":0}`

// pyJSONNonFinite rewrites the NaN, Infinity and -Infinity tokens Python's json.loads accepts (outside strings)
// to pyNonFinite, so encoding/json reads the document Python reads. Anything else is left as it is.
func pyJSONNonFinite(raw []byte) []byte {
	if !bytes.Contains(raw, []byte("NaN")) && !bytes.Contains(raw, []byte("Infinity")) {
		return raw
	}
	out := make([]byte, 0, len(raw))
	inStr, esc := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inStr {
			out = append(out, c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		n := 0
		for _, tok := range []string{"NaN", "Infinity", "-Infinity"} {
			if bytes.HasPrefix(raw[i:], []byte(tok)) {
				n = len(tok)
			}
		}
		if n > 0 {
			out = append(out, pyNonFinite...)
			i += n - 1
			continue
		}
		out = append(out, c)
	}
	return out
}

// ReadGrokSession is Proxy._grok_record's reading: GROK_HOME/active_sessions.json opened O_NOFOLLOW|O_NONBLOCK, a
// regular file of ours (fstat of that handle; refused when "ours" can't be told) of at most GrokSessionsMax, a
// JSON list; the entry of wantPID (any when 0) with a well-formed session id whose process is live by its
// pid_start (grokLive). cwd only when a string of at most 4096 characters, absolute, without control characters.
func ReadGrokSession(grokHome string, wantPID int) (*GrokSessionEntry, bool) {
	if grokHome == "" || !filepath.IsAbs(grokHome) {
		return nil, false
	}
	f, err := openNonblockNoFollow(filepath.Join(grokHome, "active_sessions.json"))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > GrokSessionsMax {
		return nil, false
	}
	if uid, err := pfUid(); err != nil || !pf.OwnedPrivateFile(f, fi, uid, 0) {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, GrokSessionsMax+1))
	if err != nil || len(raw) > GrokSessionsMax || !utf8.Valid(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(pyJSONNonFinite(raw))) // json.loads takes NaN / Infinity too
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	entries, ok := doc.([]any)
	if !ok {
		return nil, false
	}
	for _, ev := range entries {
		e, ok := ev.(map[string]any)
		if !ok {
			continue
		}
		rawPid, has := e["pid"]
		rawSid, hasSid := e["session_id"]
		if !has || !hasSid {
			continue
		}
		if _, isBool := rawPid.(bool); isBool {
			continue
		}
		pid, ok := pyIntOf(rawPid)
		if !ok {
			continue
		}
		sid := pyStrOf(rawSid)
		var start *int64
		if rs, has := e["pid_start"]; has && rs != nil {
			if _, isBool := rs.(bool); isBool {
				continue
			}
			n, ok := pyIntOf(rs)
			if !ok {
				continue
			}
			start = &n
		}
		if (wantPID > 0 && pid != int64(wantPID)) || !grokUUIDRe.MatchString(sid) {
			continue
		}
		if pid <= 0 || pid > 1<<31-1 || !grokLive(int(pid), start) {
			continue
		}
		if _, err := pf.ProcStart(int(pid)); err != nil {
			continue
		}
		cwd, _ := e["cwd"].(string)
		if utf8.RuneCountInString(cwd) > grokCwdMax || !filepath.IsAbs(cwd) || grokCwdBadRe.MatchString(cwd) {
			cwd = ""
		}
		return &GrokSessionEntry{SessionID: sid, PID: int(pid), Cwd: cwd}, true
	}
	return nil, false
}

// GrokHadTurn is grok_had_turn: the session has had a turn (a non-empty chat_history.jsonl under
// GROK_HOME/sessions/*/<sid>/; like Python's glob, `*` never matches a name starting with a dot). Unknown is no.
func GrokHadTurn(home, sessionID string) bool {
	ents, err := os.ReadDir(filepath.Join(home, "sessions"))
	if err != nil {
		return false
	}
	for _, de := range ents {
		if strings.HasPrefix(de.Name(), ".") {
			continue
		}
		fi, err := os.Lstat(filepath.Join(home, "sessions", de.Name(), sessionID, "chat_history.jsonl"))
		if err == nil && fi.Size() > 0 {
			return true
		}
	}
	return false
}

// GrokLeaderWhy returns "" when GROK_HOME has a live, private leader of ours:
// on POSIX, GROK_HOME/leader.sock is a private socket of ours;
// on Windows, GROK_HOME is private and GROK_HOME/leader.lock is a private regular file naming
// a live grok.exe process owned by our user SID.
// Returns "leader_missing" or "leader_owner" otherwise.
func GrokLeaderWhy(home string) string {
	if home == "" || !filepath.IsAbs(home) {
		return "leader_owner"
	}
	if runtime.GOOS == "windows" {
		if !GrokHomePrivate(home) {
			return "leader_owner"
		}
		f, err := openRegular(filepath.Join(home, GrokLeaderLock))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "leader_missing"
			}
			return "leader_owner"
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > grokLeaderLockMax {
			return "leader_owner"
		}
		raw, err := io.ReadAll(io.LimitReader(f, grokLeaderLockMax+1))
		if err != nil || len(raw) > grokLeaderLockMax {
			return "leader_owner"
		}
		s := strings.TrimSpace(string(raw))
		if !grokLeaderPIDRe.MatchString(s) {
			return "leader_owner"
		}
		pid, err := strconv.ParseInt(s, 10, 64)
		if err != nil || pid <= 0 || pid > 1<<31-1 {
			return "leader_owner"
		}
		return grokLiveWhy(int(pid), nil)
	}
	hst, err := os.Lstat(home)
	if err != nil || !hst.IsDir() || !pf.IsPrivateOwnedAt(home, hst) {
		return "leader_owner"
	}
	sst, err := os.Lstat(filepath.Join(home, GrokLeaderSock))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "leader_missing"
		}
		return "leader_owner"
	}
	if uid, err := pfUid(); err != nil || sst.Mode()&os.ModeSocket == 0 || !pf.FileOwnedBy(sst, uid, 0) {
		return "leader_owner" // grok_leader_why: a real socket of ours (and refused when "ours" can't be told)
	}
	return ""
}

// grokEnvDrop and grokEnvDropLegacy are grok_bridge_env's prefixes: the first matched as written, the legacy
// ones in any case (amdx.ENV_STRIP_LEGACY_PREFIXES); grokEnvDropName is dropped by its exact name.
var (
	grokEnvDrop       = []string{"A4SX_", "AGENT_MDX_", "ANTHROPIC_", "CLAUDE_", "OPENAI_", "CODEX_", "GROK_", "XAI_"}
	grokEnvDropLegacy = []string{"POLARIS_", "AMDX_"}
	grokEnvClaudeOff  = []string{"MCPS", "HOOKS", "SESSIONS", "AGENTS"}
)

const grokEnvDropName = "EMIT_TOKEN_FILE"

// GrokBridgeEnv is cli/ipc_proxy.py grok_bridge_env: base ("K=V" entries, os.Environ's form) without a4sx's and
// other tools' variables, then GROK_HOME, GROK_AUTH_PATH (when auth is set) and GROK_CLAUDE_{MCPS,HOOKS,SESSIONS,
// AGENTS}_ENABLED=0 (Claude Code's import off). On Windows the names are matched upper-cased, as Python's
// os.environ holds them there. A name given twice keeps its first value, as os.environ does.
func GrokBridgeEnv(home, auth string, base []string) []string {
	hasPrefix := func(k string, ps []string) bool {
		for _, p := range ps {
			if strings.HasPrefix(k, p) {
				return true
			}
		}
		return false
	}
	var env []string
	seen := map[string]bool{}
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		if seen[k] { // os.environ keeps a name's FIRST value (CPython's convertenviron: PyDict_SetDefault)
			continue
		}
		seen[k] = true
		if hasPrefix(k, grokEnvDrop) || hasPrefix(strings.ToUpper(k), grokEnvDropLegacy) || k == grokEnvDropName {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GROK_HOME="+home)
	if auth != "" {
		env = append(env, "GROK_AUTH_PATH="+auth)
	}
	for _, x := range grokEnvClaudeOff {
		env = append(env, "GROK_CLAUDE_"+x+"_ENABLED=0")
	}
	return env
}

// GrokBridge manages one `grok agent --leader stdio` subprocess with a bounded concurrency slot
// and an independent watchdog timer (#2990).
type GrokBridge struct {
	cmd      *exec.Cmd
	proc     *grokProc
	stdin    io.WriteCloser
	qmu      sync.Mutex
	q        []map[string]any // the lines read and not yet taken (Python's unbounded queue.Queue)
	qdone    bool             // the bridge's stdout ended (Python's None)
	qsig     chan struct{}
	nextID   int64
	deadline time.Time
	dog      *time.Timer
	mu       sync.Mutex
	closed   bool
	hasSlot  bool
	done     chan struct{} // closed when the child was reaped
}

func startGrokBridge(exe, home, auth string, turnMax time.Duration) (*GrokBridge, error) {
	select {
	case grokSlots <- struct{}{}:
	default:
		return nil, &RefusedErr{Kind: "busy"}
	}
	if turnMax <= 0 {
		turnMax = GrokTurnMax
	}
	b := &GrokBridge{
		qsig:     make(chan struct{}, 1),
		deadline: time.Now().Add(turnMax),
		hasSlot:  true,
	}
	cmd, proc, stdin, stdout, waitFn, err := grokStartCmd(exe, home, auth)
	if err != nil {
		b.close(true)
		return nil, err
	}
	done := make(chan struct{})
	go func() { // the one reaper: Close waits on done, never on the wait itself (an unreapable child keeps no slot).
		// Process.Wait, not cmd.Wait: that would close stdout under the reader before it read the last lines.
		waitFn()
		close(done)
	}()
	b.mu.Lock()
	b.cmd, b.proc, b.stdin, b.done = cmd, proc, stdin, done
	b.dog = time.AfterFunc(turnMax, func() { b.close(true) })
	b.mu.Unlock()
	go func() { // _GrokBridge._read: a line longer than GrokLineMax ends the bridge
		defer b.push(nil, true)
		defer stdout.Close()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), GrokLineMax)
		for sc.Scan() {
			var doc map[string]any
			if json.Unmarshal(sc.Bytes(), &doc) == nil && doc != nil {
				b.push(doc, false)
			}
		}
	}()
	return b, nil
}

func (b *GrokBridge) send(method string, params map[string]any) (int64, error) {
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	st := b.stdin
	b.mu.Unlock()
	if st == nil {
		return 0, os.ErrClosed
	}
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return 0, err
	}
	_, err = st.Write(append(raw, '\n'))
	return id, err
}

func (b *GrokBridge) push(doc map[string]any, done bool) {
	b.qmu.Lock()
	if done {
		b.qdone = true
	} else {
		b.q = append(b.q, doc)
	}
	b.qmu.Unlock()
	select {
	case b.qsig <- struct{}{}:
	default:
	}
}

// pop is the next line read: (line, true), or (nil, false) with ended true when the bridge's output is over.
func (b *GrokBridge) pop() (map[string]any, bool, bool) {
	b.qmu.Lock()
	defer b.qmu.Unlock()
	if len(b.q) > 0 {
		m := b.q[0]
		b.q = b.q[1:]
		return m, true, false
	}
	return nil, false, b.qdone
}

func (b *GrokBridge) wait(wantID int64, deadline time.Time, seen func(map[string]any) bool) (map[string]any, bool) {
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, false
		}
		msg, got, ended := b.pop()
		if !got {
			if ended {
				return nil, false
			}
			t := time.NewTimer(rem)
			select {
			case <-b.qsig:
			case <-t.C:
			}
			t.Stop()
			continue
		}
		if _, hasMeth := msg["method"]; hasMeth {
			if _, hasID := msg["id"]; !hasID && seen != nil && seen(msg) {
				return map[string]any{"seen": msg}, true
			}
			continue
		}
		if sameID(msg["id"], wantID) {
			_, hasRes := msg["result"]
			_, hasErr := msg["error"]
			if hasRes || hasErr {
				return msg, true
			}
		}
	}
}

// grokReapWait is _GrokBridge.close's wait for the child at each step (`_reaped(3)`); a var so a test can shorten it.
var grokReapWait = 3 * time.Second

// Close is _GrokBridge.close(): stdin closed (the polite end), then up to grokReapWait for the child to go; then
// SIGTERM to its process group (it runs in a session of its own) and grokReapWait, then SIGKILL to the group and
// grokReapWait. The slot is given back whatever happens, a child that can't be reaped (D state) included. Safe
// to call again and from any goroutine; only the first call signals.
func (b *GrokBridge) Close() { b.close(false) }

// close: force (the watchdog, a failed start) skips the polite stdin close and its wait, as Python's close(force).
func (b *GrokBridge) close(force bool) {
	b.mu.Lock()
	first := !b.closed
	b.closed = true
	dog := b.dog
	cmd := b.cmd
	proc := b.proc
	var st io.WriteCloser
	if first {
		st = b.stdin
		b.stdin = nil
	}
	done := b.done
	b.mu.Unlock()
	defer b.free()
	if first && proc != nil {
		defer proc.release()
	}

	if dog != nil {
		dog.Stop()
	}
	if st != nil {
		if force { // no polite close first; the pipe is still let go at the end (Go's pipe write never holds a lock)
			defer func() { _ = st.Close() }()
		} else {
			_ = st.Close()
		}
	}
	if cmd == nil || cmd.Process == nil {
		return
	}
	reaped := func() bool {
		t := time.NewTimer(grokReapWait)
		defer t.Stop()
		select {
		case <-done:
			return true
		case <-t.C:
			return false
		}
	}
	if !first || (!force && reaped()) {
		return
	}
	for _, hard := range []bool{false, true} {
		proc.end(cmd.Process, hard)
		if reaped() {
			return
		}
	}
}

// free is _GrokBridge._free: the slot back, once.
func (b *GrokBridge) free() {
	b.mu.Lock()
	had := b.hasSlot
	b.hasSlot = false
	b.mu.Unlock()
	if had {
		<-grokSlots
	}
}

func randPromptID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// GrokInject sends text into a live Grok session via `grok agent --leader stdio`.
// Returns "queued", "echoed", or "answered:<reason>".
func GrokInject(exe, home, sessionID, cwd, text, auth string, acceptTimeout time.Duration) (string, error) {
	if acceptTimeout <= 0 {
		acceptTimeout = GrokAcceptS
	}
	if why := GrokLeaderWhy(home); why != "" {
		return "", &RefusedErr{Kind: why}
	}
	b, err := startGrokBridge(exe, home, auth, GrokTurnMax)
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			b.Close()
		}
	}()

	rpcDead := time.Now().Add(GrokRPCS)
	idInit, err := b.send("initialize", map[string]any{
		"protocolVersion": 1,
		"clientCapabilities": map[string]any{
			"fs":       map[string]any{"readTextFile": false, "writeTextFile": false},
			"terminal": false,
		},
	})
	if err != nil {
		return "", err
	}
	initResp, ok := b.wait(idInit, rpcDead, nil)
	if _, isErr := initResp["error"]; !ok || isErr {
		return "", &RefusedErr{Kind: "initialize"}
	}
	if res, ok := initResp["result"].(map[string]any); !ok || (res["protocolVersion"] != float64(1) && res["protocolVersion"] != true) {
		return "", &RefusedErr{Kind: "protocol"}
	}

	if cwd == "" {
		cwd, _ = os.UserHomeDir()
	}
	idLoad, err := b.send("session/load", map[string]any{
		"sessionId":  sessionID,
		"cwd":        cwd,
		"mcpServers": []any{},
	})
	if err != nil {
		return "", err
	}
	loadResp, ok := b.wait(idLoad, rpcDead, nil)
	if _, isErr := loadResp["error"]; !ok || isErr {
		return "", &RefusedErr{Kind: "session_load"}
	}

	promptID := randPromptID()
	head := cutRunes(text, GrokEchoN) // text[:GROK_ECHO_N], in characters
	took := func(m map[string]any) bool {
		meth, _ := m["method"].(string)
		params, _ := m["params"].(map[string]any)
		if params == nil {
			return false
		}
		if v, has := params["sessionId"]; has && v != sessionID { // params.get("sessionId", session_id) == session_id
			return false
		}
		if meth == "_x.ai/queue/changed" {
			raw, _ := json.Marshal(params)
			if len(raw) > 65536 {
				raw = raw[:65536]
			}
			return strings.Contains(string(raw), promptID)
		}
		if meth == "session/update" || meth == "_x.ai/session/update" {
			upd, _ := params["update"].(map[string]any)
			if upd == nil || upd["sessionUpdate"] != "user_message_chunk" {
				return false
			}
			content, _ := upd["content"].(map[string]any)
			txt, isTxt := content["text"].(string)
			return isTxt && cutRunes(txt, GrokEchoN) == head
		}
		return false
	}

	pid, err := b.send("session/prompt", map[string]any{
		"sessionId": sessionID,
		"prompt":    []map[string]any{{"type": "text", "text": text}},
		"_meta":     map[string]any{"promptId": promptID},
	})
	if err != nil {
		return "", &UncertainErr{Kind: "broken", Msg: err.Error()}
	}
	got, ok := b.wait(pid, time.Now().Add(acceptTimeout), took)
	if _, isErr := got["error"]; ok && isErr {
		return "", &UncertainErr{Kind: "prompt_error"}
	}
	if ok && got["seen"] == nil {
		res, _ := got["result"].(map[string]any)
		reason, _ := res["stopReason"].(string)
		if !grokTookReasons[reason] { // "answered_" + the reason when GROK_STOP_REASONS has it ("cancelled")
			if grokStopReasons[reason] {
				return "", &UncertainErr{Kind: "answered_" + reason}
			}
			return "", &UncertainErr{Kind: "answered_other"}
		}
		return "answered:" + reason, nil
	}
	how := "echoed"
	if ok {
		if sm, _ := got["seen"].(map[string]any); sm != nil && sm["method"] == "_x.ai/queue/changed" {
			how = "queued"
		}
	}
	keep = true
	go func() {
		defer b.Close()
		b.wait(pid, b.deadline, nil)
	}()
	if !ok {
		return "", &UncertainErr{Kind: "not_confirmed"}
	}
	return how, nil
}
