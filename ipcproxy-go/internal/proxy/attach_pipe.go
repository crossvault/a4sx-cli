package proxy

// Pipe-first delivery for claude-attach and the session's own inbound setting (D-B), ported from cli/ipc_proxy.py
// as #3303 has it (attach_pipe_on, attach_cc_managed_settings, attach_cc_inbound, attach_read_mode,
// attach_inbound_verdict, attach_pipe_class, attach_pipe_holds, attach_cc_sessions_dir, Proxy._attach_pipe_record,
// Proxy._attach_verdict_for, Proxy._deliver_attach), spec §41.I.2.5 (v0.12.25).
//
// - The session's crossSessionInbound comes first, on every path and every OS: refuse -> nack refused_by_host, hold
//   (or an unknown value, or a layer that exists but can't be read) -> nack held_by_host; never the watcher instead.
// - On Windows a peer message may go into the bound session's own inbox pipe instead of to a watcher, only when the
//   newest live reg bound to this cell has its own record naming a pipe of peerProtocol 1, a key naming its start,
//   a pipe server that is the session's process as this user, and a recorded mode whose class takes the message's
//   stamp. Otherwise the watcher path, and with no watcher `offline` / `not_ready`.
// - `rcpt inbox` only after the whole frame was written; a failure after it started going out is uncertain and the
//   message is never written again (pipe or watcher).

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	AttachPipeEnv     = "A4SX_ATTACH_PIPE" // "0": no inbox delivery for claude-attach (the watcher only)
	attachSettingsMax = 1 << 20            // bytes read of one settings layer
)

// attachPermClass is ATTACH_PERM_CLASS (#3303 B1): Claude Code's parity classes for cross-session messages. `plan`
// is left out on purpose (it counts as bypassing in some sessions only): unknown, so no pipe.
var attachPermClass = map[string]string{"bypassPermissions": "bypass", "default": "prompting",
	"acceptEdits": "prompting", "auto": "prompting", "dontAsk": "prompting"}

// attachPipeCacheS is ATTACH_PIPE_CACHE_S: seconds one lookup of the bound session's inbox is reused.
var attachPipeCacheS = 1.0

var attachSidRe = regexp.MustCompile(`\A[A-Za-z0-9._-]{1,128}\z`)

// attachPipeOn is attach_pipe_on: Windows only (Claude Code's inbox there is a named pipe), unless
// A4SX_ATTACH_PIPE=0. A variable so tests on every OS can run the pipe path against a fake send.
var attachPipeOn = func() bool { return attachWin && os.Getenv(AttachPipeEnv) != "0" }

// attachPipeSend writes one frame into the inbox pipe (ccpipe.Send on Windows). A variable for the same reason.
var attachPipeSend = attachPipeSendOS

// pipeRetryDelays and pipeRetrySleep control bounded pre-delivery retries on transient Windows named-pipe
// open errors (os.ErrNotExist / ERROR_PIPE_BUSY); replaceable in tests so unit tests run fast.
type pipeDeadKey struct {
	pid  int
	pipe string
}

var (
	pipeRetryDelays  = ccpipe.PipeOpenRetryDelays
	pipeRetrySleep   = time.Sleep
	pipeDeadCooldown = 30 * time.Second
	pipeNow          = time.Now
)

func pipeDeadKeyOf(h map[string]any, pipe string) pipeDeadKey {
	pid, _ := recPid(h)
	return pipeDeadKey{pid: pid, pipe: pipe}
}

func (p *Proxy) pipeInCooldown(h map[string]any, pipe string) bool {
	p.pipeDeadMu.Lock()
	defer p.pipeDeadMu.Unlock()
	if p.pipeDeadUntil == nil {
		return false
	}
	k := pipeDeadKeyOf(h, pipe)
	until, ok := p.pipeDeadUntil[k]
	if !ok {
		return false
	}
	if !pipeNow().Before(until) {
		delete(p.pipeDeadUntil, k)
		return false
	}
	return true
}

func (p *Proxy) pipeMarkDead(h map[string]any, pipe string) {
	p.pipeDeadMu.Lock()
	defer p.pipeDeadMu.Unlock()
	if p.pipeDeadUntil == nil {
		p.pipeDeadUntil = map[pipeDeadKey]time.Time{}
	}
	p.pipeDeadUntil[pipeDeadKeyOf(h, pipe)] = pipeNow().Add(pipeDeadCooldown)
}

func (p *Proxy) pipeClearDead(h map[string]any, pipe string) {
	p.pipeDeadMu.Lock()
	defer p.pipeDeadMu.Unlock()
	if p.pipeDeadUntil != nil {
		delete(p.pipeDeadUntil, pipeDeadKeyOf(h, pipe))
	}
}

// attachManagedSettings is attach_cc_managed_settings: where Claude Code reads managed settings on this platform.
var attachManagedSettings = func() []string {
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		pfd := os.Getenv("ProgramFiles")
		if pfd == "" {
			pfd = `C:\Program Files`
		}
		return []string{filepath.Join(pd, "ClaudeCode", "managed-settings.json"),
			filepath.Join(pfd, "ClaudeCode", "managed-settings.json")}
	case "darwin":
		return []string{"/Library/Application Support/ClaudeCode/managed-settings.json"}
	}
	return []string{"/etc/claude-code/managed-settings.json"}
}

// attachCCInbound is attach_cc_inbound: the session's crossSessionInbound from the layers the proxy can see, as a
// set of "accept" / "hold" / "refuse". Only the exact string "accept" from a user or managed layer counts as accept;
// "hold" and "refuse" count from every layer; any other value, a non-string, or a layer that exists but can't be
// read is "hold"; unset everywhere is the empty set (the host's default).
func attachCCInbound(ccConfig, cwd string) map[string]bool {
	out := map[string]bool{}
	type layer struct {
		path     string
		acceptOK bool
	}
	var layers []layer
	if ccConfig != "" {
		layers = append(layers, layer{filepath.Join(ccConfig, "settings.json"), true})
	}
	if cwd != "" && filepath.IsAbs(cwd) {
		layers = append(layers, layer{filepath.Join(cwd, ".claude", "settings.json"), false},
			layer{filepath.Join(cwd, ".claude", "settings.local.json"), false})
	}
	managed := attachManagedSettings()
	all := append([]string(nil), managed...)
	for _, m := range managed {
		d := filepath.Join(filepath.Dir(m), "managed-settings.d")
		ents, err := os.ReadDir(d)
		if err != nil {
			// only a folder that isn't there is skipped (Python's FileNotFoundError). Windows answers ReadDir on a
			// regular file with ERROR_PATH_NOT_FOUND, which errors.Is counts as not-exist, where Python's listdir
			// gets ERROR_DIRECTORY (NotADirectoryError: hold); so a not-exist answer is checked with Stat (M1b
			// review S1)
			if _, serr := os.Stat(d); !errors.Is(err, os.ErrNotExist) || serr == nil || !errors.Is(serr, os.ErrNotExist) {
				out["hold"] = true
			}
			continue
		}
		var names []string
		for _, e := range ents {
			if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			all = append(all, filepath.Join(d, n))
		}
	}
	for _, m := range all {
		layers = append(layers, layer{m, true})
	}
	for _, l := range layers {
		v, state := attachSettingsValue(l.path)
		switch state {
		case "absent", "unset":
			continue
		case "bad":
			out["hold"] = true
			continue
		}
		switch v {
		case "accept":
			if l.acceptOK {
				out["accept"] = true
			}
		case "hold", "refuse":
			out[v] = true
		default:
			out["hold"] = true
		}
	}
	return out
}

// attachSettingsValue reads crossSessionInbound from one settings file: (value, "set") with value "" for any
// non-string or unknown value; "absent" (no such file), "unset" (no key), "bad" (exists but unreadable, not JSON,
// not an object). Python's open(encoding="utf-8-sig") + json.loads(f.read(1 << 20)): one leading UTF-8 BOM is
// skipped (Windows tools such as PowerShell write one; #3303, the review's VM finding).
func attachSettingsValue(path string) (string, string) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "absent"
		}
		return "", "bad"
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, attachSettingsMax))
	if err != nil || !utf8.Valid(raw) {
		return "", "bad"
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	data, ok := pyjson.LoadsObject(raw)
	if !ok {
		return "", "bad"
	}
	v, has := data["crossSessionInbound"]
	if !has {
		return "", "unset"
	}
	s, _ := v.(string)
	switch s {
	case "accept", "hold", "refuse":
		return s, "set"
	}
	return "?", "set"
}

// attachReadMode is attach_read_mode (#3303 S-A): the permission mode session sid's own hooks last wrote
// (<attach dir>/modes/<sid>.json), else "" (unknown: no pipe).
func attachReadMode(dir, sid string) string {
	if !attachSidRe.MatchString(sid) || sid == "." || sid == ".." {
		return ""
	}
	m := attachReadJSON(filepath.Join(dir, "modes", sid+".json"))
	if id, has := m["session_id"]; has && id != sid { // another session's (an older hook writes no id)
		return ""
	}
	v, _ := m["perm_mode"].(string)
	return v
}

// attachInboundVerdict is attach_inbound_verdict (D-B): "refuse", "hold", or "".
func attachInboundVerdict(in map[string]bool) string {
	if in["refuse"] {
		return "refuse"
	}
	if in["hold"] {
		return "hold"
	}
	return ""
}

// attachPipeClass is attach_pipe_class (#3303 B1): "accept", "bypass" / "prompting" (the recorded mode's class),
// or "" when the host may hold messages in a way the proxy can't predict (then no pipe).
func attachPipeClass(permMode string, in map[string]bool) string {
	for k := range in {
		if k != "accept" {
			return ""
		}
	}
	if in["accept"] {
		return "accept"
	}
	return attachPermClass[permMode]
}

// attachPipeHolds is attach_pipe_holds (#3303 B1): the host would hold a message stamped mode in a session of
// class cls.
func attachPipeHolds(cls, mode string) bool {
	if cls == "accept" {
		return false
	}
	return (cls == "bypass") != (mode == "bypass")
}

// attachCCSessionsDir is attach_cc_sessions_dir: <cc_config>/sessions when the reg recorded an absolute config
// dir, else this proxy's CLAUDE_CONFIG_DIR, else ~/.claude.
func attachCCSessionsDir(ccConfig any) string {
	if s, ok := ccConfig.(string); ok && s != "" && filepath.IsAbs(s) {
		return filepath.Join(s, "sessions")
	}
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "sessions")
	}
	return filepath.Join(expandUser("~"), ".claude", "sessions")
}

// attachCfgDir: the reg's own config dir when absolute, else the fallback's (dirname of attachCCSessionsDir).
func attachCfgDir(ccConfig any, sdir string) string {
	if s, ok := ccConfig.(string); ok && filepath.IsAbs(s) {
		return s
	}
	return filepath.Dir(sdir)
}

// attachPipeRecord is _attach_pipe_record: the newest live session bound to this cell whose own record names an
// inbox pipe it may take messages through, as a Claude-shaped record carrying that pipe; a record with "verdict"
// when its settings refuse or hold (D-B); else nil (the watcher path). Looked up at most once per attachPipeCacheS.
func (p *Proxy) attachPipeRecord() map[string]any {
	if !attachPipeOn() {
		return nil
	}
	ep := p.attachEndpoint()
	if ep == nil {
		return nil
	}
	now := mono()
	p.attachPipeMu.Lock()
	if p.attachPipeHit && now-p.attachPipeAt < attachPipeCacheS {
		r := p.attachPipeVal
		p.attachPipeMu.Unlock()
		return r
	}
	p.attachPipeMu.Unlock()
	out, noInbox, unread := p.attachPipeLookup(ep)
	p.attachPipeMu.Lock()
	p.attachNoInbox = noInbox
	p.attachPipeHit, p.attachPipeAt, p.attachPipeVal = !unread, now, out // unread: nothing is kept
	p.attachPipeMu.Unlock()
	return out
}

// attachPipeForget drops the cached lookup (Python's self._attach_pipe_cache = None).
func (p *Proxy) attachPipeForget() {
	p.attachPipeMu.Lock()
	p.attachPipeHit, p.attachPipeVal = false, nil
	p.attachPipeMu.Unlock()
}

// attachPipeLookup is attachPipeRecord without its cache: the record, or nil and the bound session when it runs but no inbox
// can be used now. unread: the newest session's record can't be read just now; it still decides (N-A), so the watcher path
// applies for now, and nothing is told of a session (sessionNow asks for the one seen last, if it still runs).
func (p *Proxy) attachPipeLookup(ep *attachEndpoint) (out map[string]any, noInbox *pinnedHarness, unread bool) {
	_, regs := attachRegs(ep.dir)
	sort.SliceStable(regs, func(i, j int) bool { return regs[i].seq > regs[j].seq })
	seen := map[string]bool{}
	for _, reg := range regs {
		k := strconv.Itoa(reg.pid) + "\x00" + reg.start
		if seen[k] {
			continue
		}
		seen[k] = true
		sid, bd, ok := attachResolve(ep.dir, reg.pid, reg.start)
		if !ok || bd["instance_id"] != ep.iid || !attachLive(reg.pid, reg.start) {
			continue
		}
		base := map[string]any{"pid": reg.pid, "procStart": reg.start, "harness": AttachHarness, "name": p.Agent,
			"sessionId": sid, "status": "idle"}
		sdir := attachCCSessionsDir(reg.record["cc_config"])
		r, no := p.readRecord(filepath.Join(sdir, strconv.Itoa(reg.pid)+".json"))
		if no {
			return nil, nil, true
		}
		if r == nil {
			return nil, nil, false // N-A: the newest bound live session decides, never an older one
		}
		if rp, ok := recPid(r); !ok || rp != reg.pid || r["sessionId"] != sid {
			return nil, nil, false
		}
		if !ccpipe.StartMatches(ccpipe.RecStart(r), reg.start) {
			return nil, nil, false
		}
		runs := &pinnedHarness{reg.pid, reg.start} // its process and its own record: it is there, whatever its inbox
		pipe, _ := r["messagingSocketPath"].(string)
		if !ccpipe.IsPipePath(pipe) || !attachPeerProtocolOK(r["peerProtocol"]) {
			return nil, runs, false // the host's own mechanism: only the inbox format this was built against
		}
		cwd, _ := reg.record["cwd"].(string)
		inbound := attachCCInbound(attachCfgDir(reg.record["cc_config"], sdir), cwd)
		if v := attachInboundVerdict(inbound); v != "" { // D-B: the session itself, so a peer's message is refused
			base["verdict"] = v
			return base, nil, false
		}
		cls := attachPipeClass(attachReadMode(ep.dir, sid), inbound)
		if cls == "" {
			return nil, runs, false // B1: the host may hold what goes in: the watcher path (N-A: the newest reg decides)
		}
		base["messagingSocketPath"], base["ccSessions"], base["permClass"] = pipe, sdir, cls
		return base, nil, false
	}
	return nil, nil, false
}

// attachPeerProtocolOK: `peerProtocol in ATTACH_PIPE_PEER_PROTOCOLS` (1 == 1.0 == True in Python; a JSON true is
// taken as 1 there too).
func attachPeerProtocolOK(v any) bool {
	var n float64
	switch x := v.(type) {
	case bool:
		if x {
			n = 1
		}
	default:
		f, ok := pyjson.Number(v)
		if !ok {
			return false
		}
		n = f
	}
	for _, want := range ccpipe.PeerProtocols {
		if n == float64(want) {
			return true
		}
	}
	return false
}

// attachVerdictFor is _attach_verdict_for: D-B for a watcher's session, from its reg (this host pid and start, its
// session id); with no reg, the layers the proxy can read (managed ones and the fallback config dir, no folder).
func (p *Proxy) attachVerdictFor(h map[string]any) string {
	ep := p.attachEndpoint()
	if ep == nil {
		return ""
	}
	pid, okPid := recPid(h)
	start := attachStartString(h["procStart"])
	sid, _ := h["sessionId"].(string)
	if !okPid {
		return "hold" // can't tell what the session's settings say: fail closed
	}
	_, regs := attachRegs(ep.dir)
	var reg *attachReg
	for i := range regs {
		r := &regs[i]
		if r.pid == pid && r.start == start && r.sid == sid && (reg == nil || r.seq > reg.seq) {
			reg = r
		}
	}
	if reg == nil {
		// #3303 re-review BLOCK 2 (§41.I.2.5): no reg still decides by the layers it can read
		return attachInboundVerdict(attachCCInbound(filepath.Dir(attachCCSessionsDir(nil)), ""))
	}
	cwd, _ := reg.record["cwd"].(string)
	return attachInboundVerdict(attachCCInbound(attachCfgDir(reg.record["cc_config"], attachCCSessionsDir(nil)), cwd))
}

// attachStartString is str(h.get("procStart")).
func attachStartString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case nil:
		return "None"
	}
	if n, ok := pyjson.Int(v); ok {
		return strconv.FormatInt(n, 10)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// attachWatchRecord is _attach_watch_record: the newest live watcher's session and claude process, else nil.
func (p *Proxy) attachWatchRecord() map[string]any {
	ep := p.attachEndpoint()
	if ep == nil {
		return nil
	}
	w := ep.newest()
	if w == nil {
		return nil
	}
	sid := ep.sidOf(w) // under ep.mu (M1a review B1)
	return map[string]any{"pid": w.pid, "procStart": w.start, "harness": AttachHarness, "name": p.Agent,
		"sessionId": sid, "status": "idle"}
}

// attachToken is _win_harness_token for an attached session: its own config dir's key, which must name its start.
func attachToken(h map[string]any) string {
	pid, _ := recPid(h)
	sock, _ := h["messagingSocketPath"].(string)
	sdir, _ := h["ccSessions"].(string)
	return ccpipe.HarnessToken(sdir, pid, sock, attachStartString(h["procStart"]), true)
}

// deliverAttachPipe is _deliver_attach (#3303): D-B first, then the inbox pipe when the record carries one and the
// message may go there, else the watcher (deliverAttachWatch). A message goes to the pipe or the watcher, never
// both.
func (p *Proxy) deliverAttachPipe(h map[string]any, fromLabel, mirrorSock, mode, text, msgID string,
	o deliverOpts) bool {
	isPeer := o.ctl == nil && strings.HasPrefix(text, harness.RelayFirst)
	if isPeer {
		// D-B: never around what the person set the host to do with messages from other sessions
		verdict, has := h["verdict"].(string)
		if !has {
			verdict = p.attachVerdictFor(h)
		}
		if verdict != "" {
			why := "held_by_host"
			if verdict == "refuse" {
				why = "refused_by_host"
			}
			p.Event("attach_host_setting", "reason", why, "msg_id", msgID)
			if o.info != nil {
				o.info.Nack = why
			}
			return false
		}
	}
	toWatch := func() map[string]any {
		w := p.attachWatchRecord()
		if w == nil {
			p.Event("drop", "reason", "attach_no_watcher", "msg_id", msgID)
		}
		return w
	}
	if _, has := h["verdict"]; has { // a4sx's own notice to a session whose setting refuses or holds: the watcher
		if h = toWatch(); h == nil {
			return false
		}
	}
	pipe, _ := h["messagingSocketPath"].(string)
	if pipe != "" && o.ctl == nil {
		cls, _ := h["permClass"].(string)
		if attachPipeHolds(cls, mode) { // B1: the host would hold it and tell no one: the watcher
			p.Event("attach_pipe_skip", "reason", "would_hold", "msg_id", msgID)
			if h = toWatch(); h == nil {
				return false
			}
			pipe = ""
		}
	}
	if pipe != "" && attachToken(h) == "" { // S2: no key, nothing goes into the pipe: the watcher, before any write
		pid, _ := recPid(h)
		p.Event("harness_no_key", "pid", pid)
		p.attachPipeForget()
		if h = toWatch(); h == nil {
			return false
		}
		pipe = ""
	}
	if pipe != "" {
		ptext := harness.EnvTagNeutralRaw(text)
		if len(text) > AttachTextMax || len(ptext) > AttachTextMax {
			p.Event("drop", "reason", "too_large_after_normalise", "msg_id", msgID) // §41.I.2.4/5: before and after
			return false
		}
		// after the check: the order it is read in never makes a message too large
		ptext = harness.EnvTagNeutralRaw(relayedShown(noticeShown(text, o.about, o.words)))
		// N1: a notice or control frame (no info) gets a local one, so a failure after its write started is never
		// taken for "nothing went out" (the watcher would get a second copy)
		pinfo := o.info
		if pinfo == nil {
			pinfo = &deliverInfo{}
		}
		ok, retryable, lastErr := p.deliverPipeOnce(h, pipe, fromLabel, mirrorSock, mode, ptext, msgID, o.nativeID, o.ctl, pinfo, true, true)
		if ok {
			p.pipeClearDead(h, pipe)
			return ok
		}
		if pinfo.Uncertain {
			return ok
		}
		p.attachPipeForget() // the pipe failed before anything went out: drop cached pipe lookup
		if retryable {
			if p.pipeInCooldown(h, pipe) {
				if lastErr != nil {
					p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(lastErr), "msg_id", msgID)
				}
			} else {
				// Bounded pre-delivery retry for both stale pipe names (restarted receiver) and transiently
				// missing/busy same-name pipes. Never retries after *ccpipe.Handed / Uncertain.
				curH := h
				lastPipe := pipe
				immediateUsed := false
				logged := false
				brokeOnVerdict := false
				handleVerdict := func(fresh map[string]any) (refused, stop bool) {
					if fresh == nil {
						return false, false
					}
					v, hasVerdict := fresh["verdict"]
					if !hasVerdict {
						return false, false
					}
					if isPeer {
						if verdict, _ := v.(string); verdict != "" {
							why := "held_by_host"
							if verdict == "refuse" {
								why = "refused_by_host"
							}
							p.Event("attach_host_setting", "reason", why, "msg_id", msgID)
							if o.info != nil {
								o.info.Nack = why
							}
							return true, true
						}
					}
					brokeOnVerdict = true
					return false, true
				}
				for _, delay := range pipeRetryDelays {
					p.attachPipeForget()
					p.forgetPipeRecord(curH)
					fresh := p.attachPipeRecord()
					if refused, stop := handleVerdict(fresh); stop {
						if refused {
							return false
						}
						break
					}
					var newPipe string
					if fresh != nil {
						newPipe, _ = fresh["messagingSocketPath"].(string)
					}
					if newPipe == "" || newPipe == lastPipe || immediateUsed {
						pipeRetrySleep(delay)
						p.attachPipeForget()
						p.forgetPipeRecord(curH)
						fresh = p.attachPipeRecord()
						if refused, stop := handleVerdict(fresh); stop {
							if refused {
								return false
							}
							break
						}
						if fresh != nil {
							newPipe, _ = fresh["messagingSocketPath"].(string)
						} else {
							newPipe = ""
						}
					} else {
						immediateUsed = true
					}
					if fresh == nil || newPipe == "" {
						continue
					}
					cls, _ := fresh["permClass"].(string)
					if (o.ctl == nil && attachPipeHolds(cls, mode)) || attachToken(fresh) == "" {
						continue
					}
					curH = fresh
					lastPipe = newPipe
					ok, retryable, lastErr = p.deliverPipeOnce(fresh, newPipe, fromLabel, mirrorSock, mode, ptext, msgID, o.nativeID, o.ctl, pinfo, true, true)
					if ok {
						p.pipeClearDead(fresh, newPipe)
						return ok
					}
					if pinfo.Uncertain {
						return ok
					}
					p.attachPipeForget()
					if !retryable {
						logged = true
						break
					}
				}
				if !logged {
					if !brokeOnVerdict {
						p.pipeMarkDead(curH, lastPipe)
						if pipeDeadKeyOf(curH, lastPipe) != pipeDeadKeyOf(h, pipe) {
							p.pipeMarkDead(h, pipe)
						}
					}
					if lastErr != nil {
						p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(lastErr), "msg_id", msgID)
					}
				}
			}
		}
		if h = p.attachWatchRecord(); h == nil {
			return false
		}
	}
	return p.deliverAttach(h, fromLabel, mode, text, msgID, o)
}

// harnessToken is _win_harness_token: the inbox token Claude Code published next to its session record (in
// h["ccSessions"] when set, else p.sessions). With needStart (claude-attach, #3303 S-C) a key without a start is
// skipped.
func (p *Proxy) harnessToken(h map[string]any, needStart bool) string {
	pid, _ := recPid(h)
	sock, _ := h["messagingSocketPath"].(string)
	sdir, _ := h["ccSessions"].(string)
	if sdir == "" {
		sdir = p.sessions
	}
	return ccpipe.HarnessToken(sdir, pid, sock, ccpipe.RecStart(h), needStart)
}

// deliverPipe is _deliver_pipe with rec (#3303 S-B): the record the caller checked, used as it is; the pipe's
// server is checked (pid and user) before the key or the frame go out; without the key nothing is written.
func (p *Proxy) deliverPipe(h map[string]any, path, fromLabel, mirrorSock, mode, text, msgID, nativeID string,
	ctl pyjson.Obj, info *deliverInfo) bool {
	return p.deliverPipeWith(h, path, fromLabel, mirrorSock, mode, text, msgID, nativeID, ctl, info, true)
}

// isPipeNotFound reports a pre-delivery transient named-pipe open error (ERROR_FILE_NOT_FOUND /
// os.ErrNotExist or ERROR_PIPE_BUSY), never a post-write *ccpipe.Handed error.
func isPipeNotFound(err error) bool {
	return ccpipe.IsTransientOpenErr(err)
}

// forgetPipeRecord drops the cached session JSON for h so the next lookup reads live disk state.
func (p *Proxy) forgetPipeRecord(h map[string]any) {
	if h == nil {
		return
	}
	pid, ok := recPid(h)
	if !ok {
		return
	}
	sdir, _ := h["ccSessions"].(string)
	if sdir == "" {
		sdir = p.sessions
	}
	if sdir == "" {
		return
	}
	path := filepath.Join(sdir, strconv.Itoa(pid)+".json")
	p.recMu.Lock()
	delete(p.recCache, path)
	p.recMu.Unlock()
}

// deliverPipeWith is _deliver_pipe for both attached sessions (needToken true, #3303 S-B) and launched Windows Claude
// cells (needToken false, #3647). The pipe's server is checked (pid and user) before the key or the frame go out.
func (p *Proxy) deliverPipeWith(h map[string]any, path, fromLabel, mirrorSock, mode, text, msgID, nativeID string,
	ctl pyjson.Obj, info *deliverInfo, needToken bool) bool {
	ok, _, _ := p.deliverPipeOnce(h, path, fromLabel, mirrorSock, mode, text, msgID, nativeID, ctl, info, needToken, false)
	return ok
}

// deliverPipeOnce performs one pipe write attempt. When deferNotFoundLog is true and the open fails before delivery
// with pipe-not-found, it returns (false, true, err) without logging a drop so the caller can refresh and retry once.
func (p *Proxy) deliverPipeOnce(h map[string]any, path, fromLabel, mirrorSock, mode, text, msgID, nativeID string,
	ctl pyjson.Obj, info *deliverInfo, needToken, deferNotFoundLog bool) (bool, bool, error) {
	var fr pyjson.Obj
	if ctl != nil {
		fr = ctl
	} else {
		var err error
		if fr, err = ccproto.NativeFrame(mirrorSock, fromLabel, mode, text, nativeID); err != nil {
			p.Event("drop", "reason", "harness_unreachable:ValueError", "msg_id", msgID)
			return false, false, err
		}
	}
	pid, _ := recPid(h)
	tok := func() string { return p.harnessToken(h, false) }
	if needToken {
		tok = func() string { return attachToken(h) }
	}
	err := attachPipeSend(path, pid, tok, needToken, []byte(pyjson.Dumps(fr)+"\n"))
	if err != nil {
		var se *ccpipe.ErrServer
		var hd *ccpipe.Handed
		switch {
		case errors.As(err, &se):
			p.Event("drop", "reason", se.Why, "msg_id", msgID)
		case errors.Is(err, ccpipe.ErrNoKey):
			p.Event("harness_no_key", "pid", pid)
		case errors.As(err, &hd):
			if info != nil {
				info.Uncertain = true // #2177: the frame had started going out: it may be there
			}
			p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(hd.Err), "msg_id", msgID)
		case deferNotFoundLog && isPipeNotFound(err):
			return false, true, err
		default:
			p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(err), "msg_id", msgID)
		}
		return false, false, err
	}
	if info != nil {
		info.Uncertain = false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode)
	return true, false, nil
}
