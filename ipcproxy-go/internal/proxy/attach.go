package proxy

// claude-attach (cc-live-attach, spec draft §41.I): a Claude Code session a4sx didn't launch is this cell's harness.
// Ported from cli/ipc_proxy.py: ATTACH_* constants, attach_read_json, _attach_regs, attach_resolve, attach_live,
// attach_prune, AttachWatcher, AttachEndpoint, AttachHandler, Proxy.start_attach, _attach_record and
// _deliver_attach_watch, attach_single_instance. The session's `cc-plugin watch` reads one JSON line per message
// from GET /v1/watch; its MCP tools call /v1/status, /v1/peers and /v1/send. Pipe-first delivery (Windows inbox,
// #3303) is not in this port yet: every message goes to the watcher.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The ATTACH_* constants of cli/ipc_proxy.py.
const (
	AttachHarness      = "claude-attach"
	AttachFileMax      = 1 << 20 // bytes of one attach file
	AttachHeaderMax    = 8192    // bytes of a request's headers
	AttachReqTimeout   = 5 * time.Second
	AttachBodyMax      = 256 * 1024 // bytes of a request body (a 32 KiB text, JSON-escaped)
	AttachTextMax      = 32 * 1024  // bytes of a message's text, before and after the transform (§41.I.2.4)
	AttachRecheck      = time.Second
	AttachAlreadyExit  = 17 // a second proxy of the same cell: nothing to do, not a failure (a4sx keeps waiting)
	attachLockWait     = 5 * time.Second
	attachLockInterval = 50 * time.Millisecond
)

var (
	attachFromDropRe = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	AttachIIDRe      = regexp.MustCompile(`\Ains_[A-Za-z0-9]{1,64}\z`)
)

// attachReadJSON is attach_read_json: a JSON object from an attach file (a regular file, never through a link,
// at most AttachFileMax), else nil.
func attachReadJSON(path string) map[string]any {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY|attachONonblock, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, AttachFileMax+1))
	if err != nil || len(raw) > AttachFileMax {
		return nil
	}
	m, ok := pyjson.LoadsObject(raw)
	if !ok {
		return nil
	}
	return m
}

type attachReg struct {
	pid    int
	start  string
	sid    string
	seq    int64
	fork   bool
	record map[string]any
}

// attachRegs is _attach_regs: sessions.json and its well-formed regs.
func attachRegs(dir string) (map[string]any, []attachReg) {
	s := attachReadJSON(filepath.Join(dir, "sessions.json"))
	if s == nil {
		s = map[string]any{}
	}
	list, _ := s["regs"].([]any)
	var out []attachReg
	for _, x := range list {
		r, ok := x.(map[string]any)
		if !ok {
			continue
		}
		pid, okPid := pyjson.Int(r["host_pid"])
		start, okStart := r["proc_start"].(string)
		sid, okSid := r["session_id"].(string)
		seq, okSeq := pyjson.Int(r["seq"])
		if _, isBool := r["host_pid"].(bool); isBool || !okPid || !okStart || !okSid || !okSeq {
			continue
		}
		if _, isBool := r["seq"].(bool); isBool {
			continue
		}
		out = append(out, attachReg{pid: int(pid), start: start, sid: sid, seq: seq, fork: truthy(r["fork"]), record: r})
	}
	return s, out
}

// attachResolve is attach_resolve (§2.2, the same algorithm as amdx's _cca_resolve): the session the claude process
// (pid, start) runs and its binding, or ok false (unbound). The newest reg of exactly that pid and start (Windows:
// a start of "" or "0" is none); its session's binding; a fork's reg never inherits a binding older than itself.
func attachResolve(dir string, pid int, start string) (string, map[string]any, bool) {
	if attachWin && (start == "" || start == "0") {
		return "", nil, false
	}
	var reg *attachReg
	_, regs := attachRegs(dir)
	for i := range regs {
		r := &regs[i]
		if r.pid == pid && r.start == start && (reg == nil || r.seq > reg.seq) {
			reg = r
		}
	}
	if reg == nil {
		return "", nil, false
	}
	b := attachReadJSON(filepath.Join(dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	bd, _ := sess[reg.sid].(map[string]any)
	if bd == nil {
		return "", nil, false
	}
	bseq, okSeq := pyjson.Int(bd["seq"])
	if _, isBool := bd["seq"].(bool); isBool || !okSeq {
		return "", nil, false
	}
	if _, ok := bd["instance_id"].(string); !ok {
		return "", nil, false
	}
	if reg.fork && bseq <= reg.seq {
		return "", nil, false
	}
	return reg.sid, bd, true
}

// attachLive is attach_live: the process pid runs and started at start (proc_start's exact string).
func attachLive(pid int, start string) bool {
	if pid <= 0 {
		return false
	}
	s, err := pf.ProcStart(pid)
	return err == nil && s == start
}

// attachLock takes the exclusive lock of the open lock file f, waiting up to attachLockWait (Python's pf_lock
// blocks; a lock held that long belongs to a stuck process, and the callers here then do nothing).
func attachLock(f *os.File) bool {
	deadline := time.Now().Add(attachLockWait)
	for {
		err := pf.LockNB(f.Fd())
		if err == nil {
			return true
		}
		if !errors.Is(err, pf.ErrLocked) || time.Now().After(deadline) {
			return false
		}
		time.Sleep(attachLockInterval)
	}
}

// attachPrune is attach_prune: drop from sessions.json the regs whose claude process is gone (a crash, no
// session-end), under attach.lock. True when one went. Never panics.
func attachPrune(dir string) bool {
	f, err := pf.OpenNoFollow(filepath.Join(dir, "attach.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return false
	}
	defer f.Close()
	if !attachLock(f) {
		return false
	}
	s, regs := attachRegs(dir)
	type key struct {
		pid   int
		start string
	}
	live := map[key]bool{}
	var keep []any
	for _, r := range regs {
		k := key{r.pid, r.start}
		if _, seen := live[k]; !seen {
			live[k] = attachLive(r.pid, r.start)
		}
		if live[k] {
			keep = append(keep, r.record)
		}
	}
	all, _ := s["regs"].([]any)
	if len(keep) == len(regs) && len(regs) == len(all) {
		return false
	}
	seq, ok := pyjson.Int(s["seq"])
	if _, isBool := s["seq"].(bool); !ok || isBool {
		seq = 0
	}
	if keep == nil {
		keep = []any{}
	}
	doc := pyjson.Obj{{K: "v", V: 1}, {K: "seq", V: seq}, {K: "regs", V: keep}}
	path := filepath.Join(dir, "sessions.json")
	tmp := fmt.Sprintf("%s.%s.tmp", path, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, path, pyjson.Compact(doc)) == nil
}

// attachRunLock holds the attached cell's run lock for the whole life of this process.
var attachRunLock *os.File

func attachRunLockPath(dir, iid string) string { return filepath.Join(dir, "cells", iid+".run.lock") }

// AttachSingleInstance is attach_single_instance: the attached cell's run lock is taken FIRST, before anything in
// the state dir is touched: <attach dir>/cells/<iid>.run.lock, held for the process's life. Held by another proxy:
// this one exits at once (AttachAlreadyExit) and touches nothing.
func AttachSingleInstance(dir, iid string) {
	if dir == "" || !AttachIIDRe.MatchString(iid) {
		return // StartAttach refuses it with its own line
	}
	cells := filepath.Join(dir, "cells")
	if err := pf.MkdirAllPrivate(cells); err != nil {
		die(ExitConfig, fmt.Sprintf(AttachRunLockText, pf.StrError(err)))
	}
	f, err := pf.OpenNoFollow(attachRunLockPath(dir, iid), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		die(ExitConfig, fmt.Sprintf(AttachRunLockText, pf.StrError(err)))
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		f.Close()
		if errors.Is(err, pf.ErrLocked) {
			os.Stderr.WriteString(AttachAlreadyText)
			os.Exit(AttachAlreadyExit)
		}
		die(ExitConfig, fmt.Sprintf(AttachRunLockText, pf.StrError(err)))
	}
	attachRunLock = f
}

// attachWatcher is AttachWatcher: one `cc-plugin watch` connection: its session, its claude process and the
// connection its lines go to.
type attachWatcher struct {
	sid    string // guarded by the endpoint's mu once the watcher is added (the watch follows /clear): ep.sidOf
	pid    int
	start  string
	conn   net.Conn
	mesh   any // the binding's mesh name (or id), normalised; nil when it has none
	origin string
	t      time.Time

	mu      sync.Mutex
	closed  bool
	leaving bool // the watch is ending: no more messages, only its control line (M1a review 2)
}

// send writes data whole: (written, any byte went out). A write that fails after a byte went out leaves the
// line maybe delivered (the caller marks it uncertain, never sends it twice).
func (w *attachWatcher) send(data []byte) (bool, bool) {
	return w.write(data, false)
}

// sendCtl writes an a4sx.ctl line: also to a watch that is ending (that line is how it hears why).
func (w *attachWatcher) sendCtl(data []byte) (bool, bool) {
	return w.write(data, true)
}

// stopDelivery marks the watch as ending: from here on send refuses (nothing went out, so a delivery takes the
// not_ready path), and the endpoint no longer counts it as live.
func (w *attachWatcher) stopDelivery() {
	w.mu.Lock()
	w.leaving = true
	w.mu.Unlock()
}

func (w *attachWatcher) write(data []byte, ctl bool) (bool, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || (w.leaving && !ctl) {
		return false, false
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(AttachReqTimeout))
	n, err := w.conn.Write(data)
	if err != nil || n < len(data) {
		w.closeLocked()
		return false, n > 0
	}
	return true, true
}

func (w *attachWatcher) close() {
	w.mu.Lock()
	w.closeLocked()
	w.mu.Unlock()
}

func (w *attachWatcher) closeLocked() {
	if w.closed {
		return
	}
	w.closed = true
	_ = w.conn.Close()
}

func (w *attachWatcher) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed || w.leaving
}

func ctlLine(code string) []byte {
	return []byte(pyjson.Compact(pyjson.Obj{{K: "type", V: "a4sx.ctl"}, {K: "code", V: code}}) + "\n")
}

// attachEndpoint is AttachEndpoint: the claude-attach endpoint of one proxy (§2.3): the HTTP server, the token,
// the watchers, the state file.
type attachEndpoint struct {
	shutdownFn func() // test hook; nil: p.Shutdown
	p          *Proxy
	dir        string
	iid        string
	token      string
	statePath  string
	port       int
	srv        *http.Server

	mu        sync.Mutex
	watchers  map[string]*attachWatcher // session id -> its watcher (at most one per session)
	startedAt time.Time                 // when the endpoint began serving (post-attach send readiness window)

	msgMu sync.Mutex // the message store (attach_msgs.go), its own lock: a delivery never waits on ep.mu for it

	exeOnce sync.Once // identity's executable and its sha256, read once (Python caches proxy_file_sha)
	exe     string
	exeSha  any
}

func newAttachEndpoint(p *Proxy, dir, iid string) *attachEndpoint {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return &attachEndpoint{p: p, dir: dir, iid: iid, token: hex.EncodeToString(b[:]),
		statePath: filepath.Join(dir, "cells", iid+".json"), watchers: map[string]*attachWatcher{}}
}

func (ep *attachEndpoint) start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	ep.port = ln.Addr().(*net.TCPAddr).Port
	ep.srv = &http.Server{Handler: ep, ReadHeaderTimeout: AttachReqTimeout, MaxHeaderBytes: AttachHeaderMax,
		ErrorLog: nil}
	ep.markStarted()
	go func() { _ = ep.srv.Serve(ln) }()
	return ep.writeState()
}

// attachSendReadyMax caps how long POST /v1/send waits right after attach for
// initial peer discovery / route announcement before refusing with 404 no_peer.
// Nothing ever waits longer than 1 second.
var (
	attachSendReadyMax  = 900 * time.Millisecond
	attachSendReadyStep = 10 * time.Millisecond
)

func (ep *attachEndpoint) markStarted() {
	ep.mu.Lock()
	ep.startedAt = time.Now()
	ep.mu.Unlock()
}

func (ep *attachEndpoint) attachReadyDeadline() (time.Time, bool) {
	ep.mu.Lock()
	startedAt := ep.startedAt
	ep.mu.Unlock()
	if startedAt.IsZero() {
		return time.Time{}, false
	}
	maxWait := attachSendReadyMax
	if maxWait > time.Second {
		maxWait = time.Second
	}
	if maxWait <= 0 {
		return time.Time{}, false
	}
	deadline := startedAt.Add(maxWait)
	if !time.Now().Before(deadline) {
		return time.Time{}, false
	}
	return deadline, true
}

func (p *Proxy) sendTargetDeniedNow(toS string) bool {
	aid := p.cellAid(toS)
	if aid != "" && (p.flows.Denied(p.me(), Who{Aid: aid, Name: toS}) || p.deniedHere(toS, aid)) {
		return true
	}
	if p.mesh != nil && p.namedForbidden(toS) {
		return true
	}
	return false
}

// checkPeerReady performs one non-blocking readiness check for waitForPeer.
// done is true when waiting should stop (either peer is ready, a relay cap
// refusal applies, or the proxy/target is stopping/denied).
func (p *Proxy) checkPeerReady(toS, msgID string) (done, ready bool, capRefusal pyjson.Obj, hasCap bool) {
	if p.stopping.Load() {
		return true, false, nil, false
	}
	if p.WantMirror(toS) {
		return true, true, nil, false
	}
	if ans, ok := p.relayCapRefusal(toS, msgID); ok {
		return true, false, ans, true
	}
	if p.sendTargetDeniedNow(toS) {
		return true, false, nil, false
	}
	if p.mesh != nil {
		if stopped, _, _, _ := p.mesh.AttachState(); stopped {
			return true, false, nil, false
		}
	}
	return false, false, nil, false
}

// waitForPeer waits briefly right after attach for toS to become addressable
// (e.g., during the initial ~50ms mesh bootstrap / peer sync / route announce),
// hard-capped so nothing ever waits longer than 1 second.
func (ep *attachEndpoint) waitForPeer(toS, msgID string) (ready bool, capRefusal pyjson.Obj, hasCap bool) {
	p := ep.p
	if done, ready, capRefusal, hasCap := p.checkPeerReady(toS, msgID); done {
		return ready, capRefusal, hasCap
	}
	deadline, ok := ep.attachReadyDeadline()
	if !ok {
		return false, nil, false
	}
	step := attachSendReadyStep
	if step <= 0 {
		step = 10 * time.Millisecond
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		wait := step
		if rem < wait {
			wait = rem
		}
		if timer == nil {
			timer = time.NewTimer(wait)
		} else {
			timer.Reset(wait)
		}
		<-timer.C
		if done, ready, capRefusal, hasCap := p.checkPeerReady(toS, msgID); done {
			return ready, capRefusal, hasCap
		}
	}
	_, ready, capRefusal, hasCap = p.checkPeerReady(toS, msgID)
	return ready, capRefusal, hasCap
}

// identity is what this proxy is, in its own words, for a4sx's "is it this build's" check: the Go build says
// impl go, its executable and that file's sha256, and its --mesh-client-version (W1c teaches amdx to read them).
var (
	procExeOnce sync.Once
	procExePath string
	procExeSha  string
)

func computeProcExeIdentity() (string, string) {
	procExeOnce.Do(func() {
		procExePath, _ = os.Executable()
		if procExePath == "" {
			return
		}
		f, err := os.Open(procExePath)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			procExeSha = hex.EncodeToString(h.Sum(nil))
		}
	})
	return procExePath, procExeSha
}

func prewarmExeIdentity() {
	go computeProcExeIdentity()
}

func (ep *attachEndpoint) identity() pyjson.Obj {
	ep.exeOnce.Do(func() {
		ep.exe, ep.exeSha = computeProcExeIdentity()
	})
	exe, sha := ep.exe, ep.exeSha
	mc, _ := ep.p.conf["mesh"].(map[string]any)
	var cv any
	if s, ok := mc["client_version"].(string); ok {
		cv = s
	}
	return pyjson.Obj{{K: "impl", V: "go"}, {K: "version", V: Version}, {K: "exe", V: nilIfEmpty(exe)}, {K: "exe_sha", V: sha},
		{K: "client_version", V: cv}}
}

func (ep *attachEndpoint) meshID() any {
	mc, _ := ep.p.conf["mesh"].(map[string]any)
	if s, ok := mc["mesh_id"].(string); ok {
		return s
	}
	return nil
}

func (ep *attachEndpoint) writeState() error {
	start, _ := pf.ProcStart(os.Getpid())
	st := pyjson.Obj{{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "proc_start", V: start}, {K: "port", V: ep.port},
		{K: "token", V: ep.token}, {K: "cell", V: ep.p.Agent}, {K: "mesh_id", V: ep.meshID()},
		{K: "instance_id", V: ep.iid}, {K: "started_at", V: time.Now().UTC().Format("2006-01-02T15:04:05Z")},
		{K: "day0_ws", V: false}}
	st = append(st, ep.identity()...)
	if err := pf.MkdirAllPrivate(filepath.Dir(ep.statePath)); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", ep.statePath, TokenHex(8))
	return fsx.WritePrivateReplace(tmp, ep.statePath, pyjson.Compact(st))
}

// stop ends every watch and removes the state file when it is still this process's.
func (ep *attachEndpoint) stop() {
	ep.mu.Lock()
	ws := make([]*attachWatcher, 0, len(ep.watchers))
	for _, w := range ep.watchers {
		ws = append(ws, w)
	}
	ep.watchers = map[string]*attachWatcher{}
	ep.mu.Unlock()
	for _, w := range ws {
		w.close()
	}
	if ep.srv != nil {
		_ = ep.srv.Close()
	}
	st := attachReadJSON(ep.statePath)
	if pid, ok := pyjson.Int(st["pid"]); ok && int(pid) == os.Getpid() && st["token"] == ep.token {
		_ = os.Remove(ep.statePath)
	}
}

func (ep *attachEndpoint) addWatcher(w *attachWatcher) {
	ep.mu.Lock()
	old := ep.watchers[w.sid]
	ep.watchers[w.sid] = w
	ep.mu.Unlock()
	if old != nil && old != w { // at most one live watch per session: the new one wins, the old one hears why
		old.stopDelivery()
		old.sendCtl(ctlLine("replaced"))
		old.close()
	}
}

// attachWatchEndHook runs between a watch leaving the endpoint and its control line (tests force a delivery there).
var attachWatchEndHook = func() {}

// detachWatcher takes w out of the endpoint's map (when it is still the session's watcher), without closing it.
func (ep *attachEndpoint) detachWatcher(w *attachWatcher) {
	ep.mu.Lock()
	if ep.watchers[w.sid] == w {
		delete(ep.watchers, w.sid)
	}
	ep.mu.Unlock()
}

func (ep *attachEndpoint) removeWatcher(w *attachWatcher) {
	ep.mu.Lock()
	if ep.watchers[w.sid] == w {
		delete(ep.watchers, w.sid)
	}
	ep.mu.Unlock()
	w.close()
}

func (ep *attachEndpoint) live() []*attachWatcher {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	var out []*attachWatcher
	for _, w := range ep.watchers {
		if !w.isClosed() {
			out = append(out, w)
		}
	}
	return out
}

func (ep *attachEndpoint) newest() *attachWatcher {
	var best *attachWatcher
	for _, w := range ep.live() {
		if best == nil || w.t.After(best.t) {
			best = w
		}
	}
	return best
}

func (ep *attachEndpoint) watcher(sid string) *attachWatcher {
	ep.mu.Lock()
	w := ep.watchers[sid]
	ep.mu.Unlock()
	if w == nil || w.isClosed() {
		return nil
	}
	return w
}

// watcherOfHost: a live watch of the same claude process (pid, start), whatever session id it began with.
func (ep *attachEndpoint) watcherOfHost(pid int, start string) *attachWatcher {
	for _, w := range ep.live() {
		if w.pid == pid && w.start == start {
			return w
		}
	}
	return nil
}

func (ep *attachEndpoint) count() int { return len(ep.live()) }

// sidOf is w's session id, read under ep.mu: the watch's recheck moves it (/clear, /compact) while a delivery or
// Harness() reads it (M1a review B1).
func (ep *attachEndpoint) sidOf(w *attachWatcher) string {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	return w.sid
}

// parseHost reads an X-A4sx-Host header, "<pid>:<proc start>".
func parseHost(h string) (int, string, bool) {
	if len(h) > 128 {
		return 0, "", false
	}
	pidS, start, sep := strings.Cut(strings.TrimSpace(h), ":")
	if !sep || pidS == "" || len(pidS) > 10 {
		return 0, "", false
	}
	for _, c := range pidS {
		if c < '0' || c > '9' {
			return 0, "", false
		}
	}
	pid, err := strconv.Atoi(pidS)
	if err != nil {
		return 0, "", false
	}
	return pid, start, true
}

// identify is AttachEndpoint.identify: (session id, binding) of the caller's session when it is bound to THIS
// cell, else ok false.
func (ep *attachEndpoint) identify(h string) (string, map[string]any, bool) {
	pid, start, ok := parseHost(h)
	if !ok || !attachLive(pid, start) {
		return "", nil, false
	}
	sid, bd, ok := attachResolve(ep.dir, pid, start)
	if !ok || bd["instance_id"] != ep.iid {
		return "", nil, false
	}
	return sid, bd, true
}

// boundElsewhere: another session holds this cell's binding now (a rebind).
func (ep *attachEndpoint) boundElsewhere() bool {
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	for _, v := range sess {
		if bd, ok := v.(map[string]any); ok && bd["instance_id"] == ep.iid {
			return true
		}
	}
	return false
}

// peers: the cells this cell can message now (the names the proxy would give a mirror).
func (ep *attachEndpoint) peers() []string {
	p := ep.p
	p.mu.Lock()
	names := map[string]bool{}
	for n := range p.byName {
		names[n] = true
	}
	for n := range p.mirrors {
		names[n] = true
	}
	for n := range p.cells {
		names[n] = true
	}
	p.mu.Unlock()
	if p.mesh != nil {
		for _, n := range p.mesh.OnDemandPeerNames() {
			names[n] = true
		}
	}
	out := []string{}
	for n := range names {
		if p.WantMirror(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func wantPeerDetails(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	d := r.URL.Query().Get("detail")
	return d == "1" || strings.EqualFold(d, "true")
}

// peerDetails builds structured metadata for each reachable peer name using only
// existing live link state and verified §2.6 peer records (zero wire protocol changes).
func (ep *attachEndpoint) peerDetails(names []string) []any {
	p := ep.p
	p.mu.Lock()
	liveNames := make(map[string]bool, len(p.byName))
	origins := make(map[string]string, len(p.byName))
	for n, k := range p.byName {
		liveNames[n] = true
		if rt := p.routes[k]; rt != nil {
			origins[n] = rt.Origin
		}
	}
	m := p.mesh
	p.mu.Unlock()

	var recs map[string]mesh.PeerRecord
	if m != nil {
		recs = m.PeerRecordsByName()
	}

	details := make([]any, 0, len(names))
	for _, n := range names {
		connected := liveNames[n]
		rec, hasRec := recs[n]
		if o := origins[n]; hasRec && o != "" && o != rec.InstanceID {
			// the name leads to another cell now (one of this computer): nothing of that record is its own
			rec, hasRec = mesh.PeerRecord{}, false
		}
		presence := rec.Presence
		if presence == "" {
			if connected {
				presence = "online"
			} else {
				presence = "offline"
			}
		}
		online := connected || (hasRec && presence != "away" && presence != "offline")
		kind := rec.Kind
		if kind == "" {
			kind = "agent"
		}
		obj := pyjson.Obj{
			{K: "name", V: n},
			{K: "online", V: online},
			{K: "connected", V: connected},
			{K: "presence", V: presence},
			{K: "kind", V: kind},
		}
		if rec.Role != "" {
			obj = append(obj, pyjson.KV{K: "role", V: rec.Role})
		}
		if hasRec && rec.HasOwn {
			obj = append(obj, pyjson.KV{K: "own", V: rec.Own})
		}
		if rec.Person != "" {
			obj = append(obj, pyjson.KV{K: "person", V: rec.Person})
		}
		if rec.MeshID != "" {
			obj = append(obj, pyjson.KV{K: "mesh_id", V: rec.MeshID})
		}
		details = append(details, obj)
	}
	return details
}

// meshState is mesh_state: ("up" | "connecting" | "stopped" | "off", why or nil).
func (ep *attachEndpoint) meshState() (string, any, bool) {
	p := ep.p
	if _, ok := p.conf["mesh"].(map[string]any); !ok {
		return "off", nil, false
	}
	m := p.mesh
	if m == nil {
		if p.meshOff && p.meshOffWhy != "" {
			return "stopped", p.meshOffWhy, false
		}
		return "connecting", nil, false
	}
	stopped, why, registered, noOut := m.AttachState()
	if stopped {
		if why == "" {
			why = "stopped"
		}
		return "stopped", why, noOut
	}
	if registered {
		return "up", nil, noOut
	}
	return "connecting", nil, noOut
}

func (ep *attachEndpoint) status(bound, watching bool) pyjson.Obj {
	return ep.statusDetail(bound, watching, false)
}

func (ep *attachEndpoint) statusDetail(bound, watching, detailLinks bool) pyjson.Obj {
	p := ep.p
	var name any
	b := attachReadJSON(filepath.Join(ep.dir, "bindings.json"))
	sess, _ := b["sessions"].(map[string]any)
	for _, v := range sess {
		if bd, ok := v.(map[string]any); ok && bd["instance_id"] == ep.iid {
			if s, ok := bd["mesh_name"].(string); ok {
				name = s
			}
		}
	}
	links, linkList := p.linkStatusSnapshot()
	state, why, noOut := ep.meshState()
	var again, relay any
	if state != "stopped" && p.mesh != nil {
		if down := p.mesh.Restarting(); len(down) > 0 { // parts of the mesh connection that are started again: never "up" then
			l := make([]any, len(down))
			for i, d := range down {
				l[i] = d
			}
			again, state, why = l, "connecting", p.mesh.PartText()
		}
		if up, offered := p.mesh.RelayState(); offered {
			relay = up
		}
	}
	counters, rates := p.metrics.snapshot()
	st := pyjson.Obj{{K: "cell", V: p.Agent}, {K: "mesh_id", V: ep.meshID()}, {K: "mesh_name", V: name},
		{K: "instance_id", V: ep.iid}, {K: "links", V: links},
		{K: "watchers", V: ep.count()}, {K: "bound", V: bound},
		{K: "watching", V: watching},
		// #3303 S4: data only: the bound session takes messages through its own inbox pipe right now
		{K: "inbox", V: attachPipeOn() && p.attachPipeRecord() != nil},
		{K: "day0_ws", V: false}, {K: "mesh", V: state}, {K: "mesh_why", V: why},
		{K: "no_out_rules", V: noOut}}
	if again != nil {
		st = append(st, pyjson.KV{K: "mesh_restarting", V: again})
	}
	st = append(st, pyjson.KV{K: "relay_up", V: relay})
	st = append(st, pyjson.Obj{{K: "counters", V: counters}, {K: "rates", V: rates}}...)
	if detailLinks {
		st = append(st, pyjson.KV{K: "link_list", V: linkList})
	}
	return append(st, ep.identity()...)
}

// send is POST /v1/send: (status, answer). Sent as this proxy's own cell; the caller's `from` is never read. pid and
// start: the caller's checked process ("": not named). notices: the caller reads `notice` in the answer.
func (ep *attachEndpoint) send(to, text any, pid int, start string, notices bool) (int, pyjson.Obj) {
	p := ep.p
	toS, ok1 := to.(string)
	textS, ok2 := text.(string)
	if !ok1 || !ok2 || toS == "" || len(toS) > 128 || strings.TrimSpace(textS) == "" {
		return 400, pyjson.Obj{{K: "error", V: "bad"}}
	}
	if len(textS) > AttachTextMax {
		return 413, pyjson.Obj{{K: "error", V: "too_large"}}
	}
	if strings.Contains(textS, EnvTag) {
		return 400, pyjson.Obj{{K: "error", V: "bad"}}
	}
	msgID := ULID() + "." + p.launch
	if ready, ans, hasCap := ep.waitForPeer(toS, msgID); !ready {
		if hasCap {
			return 200, ans
		}
		return 404, pyjson.Obj{{K: "error", V: "no_peer"}}
	}
	okSend := true
	ans := pyjson.Obj{{K: "ok", V: true}, {K: "msg_id", V: msgID}}
	a := p.sendForTool(toS, textS, msgID, pid, start, notices) // rules, holds, refusals: inside
	if a != nil && a.failed {
		okSend = false
	}
	ans = a.into(ans, notices)
	ans = ans.Set("ok", okSend)
	return 200, ans
}

// ServeHTTP is AttachHandler: the Origin refusal (403) before the token (401) for every method, then the routes.
// Never logs: a token may be in a request line.
func (ep *attachEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if e := recover(); e != nil { // never a stack trace in proxy.log for one request
			ep.p.Event("attach_error", "error", "panic")
			attachReply(w, 500, pyjson.Obj{{K: "error", V: "failed"}})
		}
	}()
	// headers over AttachHeaderMax in total: 431 before anything else, as Python's parse_request (sum of
	// len(name) + len(value) + 4 per header line; Go keeps Host apart). net/http itself refuses past
	// MaxHeaderBytes plus its 4096-byte slack, with its own plain-text 431.
	hsize := 0
	if r.Host != "" {
		hsize += len("Host") + len(r.Host) + 4
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			hsize += len(k) + len(v) + 4
		}
	}
	if hsize > AttachHeaderMax {
		attachReply(w, 431, pyjson.Obj{{K: "error", V: "headers_too_large"}})
		return
	}
	if _, has := r.Header["Origin"]; has { // HAP-LA-01: a browser page, whatever its origin ("null" too)
		attachReply(w, 403, pyjson.Obj{{K: "error", V: "origin"}})
		return
	}
	auth := r.Header.Get("Authorization")
	tok, okBearer := strings.CutPrefix(auth, "Bearer ")
	if !okBearer || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(ep.token)) != 1 {
		attachReply(w, 401, pyjson.Obj{{K: "error", V: "unauthorized"}})
		return
	}
	path, _, _ := strings.Cut(r.URL.Path, "?")
	switch r.Method {
	case http.MethodGet:
		ep.get(w, r, path)
	case http.MethodPost:
		ep.post(w, r, path)
	default:
		attachReply(w, 405, pyjson.Obj{{K: "error", V: "method"}})
	}
}

func (ep *attachEndpoint) get(w http.ResponseWriter, r *http.Request, path string) {
	hdr, hasHdr := r.Header["X-A4sx-Host"]
	h := ""
	if hasHdr && len(hdr) > 0 {
		h = hdr[0]
	}
	switch path {
	case "/v1/status":
		var sid string
		var bound bool
		if hasHdr {
			sid, _, bound = ep.identify(h)
		}
		var wt *attachWatcher
		if bound {
			if wt = ep.watcher(sid); wt == nil {
				pid, start, _ := parseHost(h)
				wt = ep.watcherOfHost(pid, start)
			}
		}
		detailLinks := r.URL.Query().Get("detail") == "links"
		st := ep.statusDetail(bound, wt != nil, detailLinks)
		var origin any
		if wt != nil {
			origin = wt.origin
		}
		out := append(st, pyjson.KV{K: "watch_origin", V: origin})
		if bound && chatAsks(r) {
			out = ep.p.attachSendRefusals(out)
		}
		attachReply(w, 200, out)
	case "/v1/peers":
		peers := ep.peers()
		list := make([]any, len(peers))
		for i, n := range peers {
			list[i] = n
		}
		out := pyjson.Obj{{K: "peers", V: list}}
		if wantPeerDetails(r) {
			out = append(out, pyjson.KV{K: "peer_details", V: ep.peerDetails(peers)})
		}
		if hasHdr {
			if _, _, bound := ep.identify(h); bound {
				out = ep.p.attachSendRefusals(out)
			}
		}
		attachReply(w, 200, out)
	case "/v1/watch":
		if !hasHdr {
			attachReply(w, 409, pyjson.Obj{{K: "error", V: "unbound"}})
			return
		}
		sid, bd, ok := ep.identify(h)
		if !ok {
			attachReply(w, 409, pyjson.Obj{{K: "error", V: "unbound"}})
			return
		}
		ep.watch(w, r, h, sid, bd)
	default:
		if strings.HasPrefix(path, "/v1/message/") { // read_message: only the session bound to THIS cell (#3343)
			if !hasHdr {
				attachReply(w, 409, pyjson.Obj{{K: "error", V: "unbound"}})
				return
			}
			if _, _, ok := ep.identify(h); !ok {
				attachReply(w, 409, pyjson.Obj{{K: "error", V: "unbound"}})
				return
			}
			if m := ep.readMessage(strings.TrimPrefix(path, "/v1/message/")); m != nil {
				attachReply(w, 200, ep.p.attachSendRefusals(m))
				return
			}
		}
		attachReply(w, 404, pyjson.Obj{{K: "error", V: "not_found"}})
	}
}

func (ep *attachEndpoint) post(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/v1/shutdown" { // `mesh cell stop` on Windows, which has no signal that lets a process end its work
		if r.Host != fmt.Sprintf("127.0.0.1:%d", ep.port) { // never under another name for this computer
			attachReply(w, 403, pyjson.Obj{{K: "error", V: "host"}})
			return
		}
		attachReply(w, 200, pyjson.Obj{{K: "ok", V: true}})
		fn := ep.shutdownFn
		if fn == nil {
			fn = ep.p.Shutdown
		}
		go func() {
			time.Sleep(10 * time.Millisecond) // the answer goes first
			fn()
		}()
		return
	}
	if path != "/v1/send" {
		attachReply(w, 404, pyjson.Obj{{K: "error", V: "not_found"}})
		return
	}
	hdr, hasHdr := r.Header["X-A4sx-Host"]
	if !hasHdr || len(hdr) == 0 {
		attachReply(w, 409, pyjson.Obj{{K: "error", V: "unbound"}})
		return
	}
	if _, _, ok := ep.identify(hdr[0]); !ok {
		attachReply(w, 409, pyjson.Obj{{K: "error", V: "unbound"}})
		return
	}
	if r.ContentLength < 0 {
		attachReply(w, 400, pyjson.Obj{{K: "error", V: "bad"}})
		return
	}
	if r.ContentLength > AttachBodyMax {
		attachReply(w, 413, pyjson.Obj{{K: "error", V: "too_large"}})
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(AttachReqTimeout))
	raw, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		attachReply(w, 400, pyjson.Obj{{K: "error", V: "bad"}})
		return
	}
	body, ok := pyjson.LoadsObject(raw)
	if !ok {
		attachReply(w, 400, pyjson.Obj{{K: "error", V: "bad"}})
		return
	}
	pid, start, _ := parseHost(hdr[0])
	code, ans := ep.send(body["to"], body["text"], pid, start, pyjson.IsTrue(body["notices"])) // any `from` is ignored
	if gone := ep.p.answerUnread(r, body["to"], ans); code == 200 && !gone {
		ans = ep.p.attachSendRefusals(ans)
	}
	attachReply(w, code, ans)
}

// answerUnread: has the tool that asked gone? Then nobody reads the answer to its send: what stands in it is told as if no
// tool had waited, and the refusals that wait in the store stay there.
func (p *Proxy) answerUnread(r *http.Request, to any, ans pyjson.Obj) bool {
	if r.Context().Err() == nil {
		return false
	}
	if n, _ := ans.Get("notice"); n != nil {
		no, _ := n.(pyjson.Obj)
		text, _ := no.Get("text")
		failed, _ := no.Get("failed")
		mid, _ := ans.Get("msg_id")
		if f, ok := failed.(bool); ok && f {
			p.recordSendRefusal(fmt.Sprint(mid), fmt.Sprint(to), "refused", fmt.Sprint(text))
		}
		p.sayFrom(fmt.Sprint(to), fmt.Sprint(text), "notice-"+fmt.Sprint(mid))
	}
	return true
}

// watch is AttachHandler._watch: the response headers, then the raw connection carries one JSON line per message
// until the watcher closes it, the binding moves away (a4sx.ctl rebound / unbound), or a newer watch replaces it.
func (ep *attachEndpoint) watch(w http.ResponseWriter, r *http.Request, h, sid string, bd map[string]any) {
	mesh := ""
	if s, ok := bd["mesh_name"].(string); ok && s != "" {
		mesh = s
	} else if v := bd["mesh_id"]; !attachFalsy(v) { // Python: str(mesh or "")
		mesh = pyStr(v)
	}
	mesh = harness.HcNormalise(mesh)
	if utf8.RuneCountInString(mesh) > 64 {
		mesh = string([]rune(mesh)[:64])
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		attachReply(w, 500, pyjson.Obj{{K: "error", V: "failed"}})
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	head := "HTTP/1.0 200 OK\r\nServer: a4sx-ipc-proxy\r\nDate: " + time.Now().UTC().Format(http.TimeFormat) +
		"\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
	if _, err := rw.WriteString(head); err != nil || rw.Flush() != nil {
		conn.Close()
		return
	}
	origin := r.Header.Get("X-A4sx-Watch-Origin")
	if origin != "plugin" && origin != "manual" {
		origin = "unknown"
	}
	pid, start, _ := parseHost(h)
	var meshV any
	if mesh != "" {
		meshV = mesh
	}
	wt := &attachWatcher{sid: sid, pid: pid, start: start, conn: conn, mesh: meshV, origin: origin, t: time.Now()}
	ep.addWatcher(wt)
	ep.p.Event("attach_watch", "on", true)
	ep.p.Event("watch_started", "origin", origin) // once per watch, in the proxy's log (never on the stream)
	gone := make(chan struct{})
	go func() { // the watcher closing its end (EOF or an error) ends the watch; what it sends is ignored
		defer close(gone)
		buf := make([]byte, 4096)
		br := bufio.NewReader(conn)
		for {
			if _, err := br.Read(buf); err != nil {
				return
			}
		}
	}()
	var why string
	tick := time.NewTicker(AttachRecheck)
	defer tick.Stop()
loop:
	for !wt.isClosed() {
		select {
		case <-gone:
			break loop
		case <-tick.C:
		}
		if wt.isClosed() {
			break
		}
		now, _, ok := ep.identify(h)
		if !ok {
			why = "unbound"
			if ep.boundElsewhere() {
				why = "rebound"
			}
			break
		}
		if now != wt.sid { // the same claude process, a new session (clear/compact carried the binding)
			ep.mu.Lock()
			if ep.watchers[wt.sid] == wt {
				delete(ep.watchers, wt.sid)
			}
			wt.sid = now
			ep.watchers[now] = wt
			ep.mu.Unlock()
		}
	}
	// M1a review 2: no message reaches a watch that is ending. It stops taking messages and leaves the endpoint
	// BEFORE its control line goes out; a delivery in between is refused (not_ready), never written after it was
	// told to stop.
	wt.stopDelivery()
	ep.detachWatcher(wt)
	attachWatchEndHook()
	if why != "" {
		wt.sendCtl(ctlLine(why))
	}
	ep.removeWatcher(wt)
	var whyV any
	if why != "" {
		whyV = why
	}
	ep.p.Event("attach_watch", "on", false, "why", whyV)
}

func attachReplyErr(w http.ResponseWriter, code int, obj pyjson.Obj) error {
	data := []byte(pyjson.Compact(obj))
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	hd.Set("Content-Length", strconv.Itoa(len(data)))
	hd.Set("Cache-Control", "no-store")
	hd.Set("Connection", "close")
	hd.Set("Server", "a4sx-ipc-proxy")
	w.WriteHeader(code)
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func attachReply(w http.ResponseWriter, code int, obj pyjson.Obj) {
	_ = attachReplyErr(w, code, obj)
}

// StartAttach is Proxy.start_attach: prune sessions.json of dead claude processes, then serve the endpoint (§2.3)
// and write <attach dir>/cells/<iid>.json (port, token, pid, start). A failure ends this proxy: nothing could
// reach it.
func (p *Proxy) StartAttach() {
	dir, _ := p.conf["attach_dir"].(string)
	iid := p.attachCell()
	if dir == "" || !AttachIIDRe.MatchString(iid) {
		die(ExitConfig, AttachCellText)
	}
	attachPrune(dir)
	ep := newAttachEndpoint(p, dir, iid)
	if err := ep.start(); err != nil {
		p.Event("attach_off", "error", pf.PyErrName(err))
		ep.stop()
		die(ExitConfig, fmt.Sprintf(AttachEndpointText, pf.PyErrName(err)))
	}
	p.mu.Lock()
	p.attachEP = ep
	p.mu.Unlock()
	p.Event("attach_on", "port", ep.port)
}

// attachCell is the attached cell's instance id, in Python's start_attach order: the config's attach_cell, else
// --mesh-cell.
func (p *Proxy) attachCell() string {
	return attachCellOf(p.conf)
}

func attachCellOf(conf map[string]any) string {
	if s, ok := conf["attach_cell"].(string); ok && s != "" {
		return s
	}
	if mc, ok := conf["mesh"].(map[string]any); ok {
		if s, ok := mc["cell"].(string); ok {
			return s
		}
	}
	return ""
}

// attachFalsy is Python's `not v` for a JSON value.
func attachFalsy(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	if n, ok := pyjson.Number(v); ok {
		return n == 0
	}
	return false
}

func (p *Proxy) attachEndpoint() *attachEndpoint {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.attachEP
}

// attachRecord is _attach_record: a claude-attach cell's harness as a Claude-shaped record: on Windows the bound
// session itself while its inbox pipe can take messages (attachPipeRecord), else the newest live watcher's session
// and claude process while one is connected, else nil (presence withdrawn; a message gets `offline` /
// `not_ready`, §8.2a step 9).
func (p *Proxy) attachRecord() map[string]any {
	if r := p.attachPipeRecord(); r != nil {
		return r
	}
	return p.attachWatchRecord()
}

// deliverAttach is _deliver_attach_watch: a mesh message (or a4sx's own notice) to the session's watcher as ONE
// JSON line (§2.4): a peer's body through HcNeutralLines (markup), marked as a remote peer's, never its user's;
// `from` is the proxy's verified sender name. True only once every byte of the line was written; a write that
// failed after a byte went out is uncertain (never sent twice). Every failure is a drop with a fixed reason.
func (p *Proxy) deliverAttach(h map[string]any, fromLabel, mode, text, msgID string, o deliverOpts) bool {
	if o.ctl != nil { // a sender notice's control frame: notices come as text turns
		p.Event("drop", "reason", "attach_no_ctl", "msg_id", msgID)
		return false
	}
	ep := p.attachEndpoint()
	sid, _ := h["sessionId"].(string)
	var w *attachWatcher
	if ep != nil {
		w = ep.watcher(sid)
	}
	if w == nil {
		p.Event("drop", "reason", "attach_no_watcher", "msg_id", msgID)
		return false
	}
	var line pyjson.Obj
	_, rest, _ := strings.Cut(text, "\n")
	raw, last, nl := rpartition(rest, "\n")
	if strings.HasPrefix(text, harness.RelayFirst) && nl && strings.HasPrefix(last, harness.RelayLast) {
		body := harness.HcNeutralLines(raw, harness.PeerTextHosts[AttachHarness])
		if len(raw) > AttachTextMax || len(body) > AttachTextMax {
			p.Event("drop", "reason", "too_large_after_normalise", "msg_id", msgID)
			return false
		}
		name, _, _ := strings.Cut(fromLabel, " (")
		name = attachFromDropRe.ReplaceAllString(name, "")
		if len(name) > 64 {
			name = name[:64]
		}
		var echo any
		if MsgIDRe.MatchString(msgID) {
			echo = msgID
		}
		// read from the left, in a window that cuts it off: who, what, that it isn't the user, the text; then the rest
		line = pyjson.Obj{{K: "from", V: name}, {K: "type", V: "a4sx.peer_message"}, {K: "authority", V: "none"},
			{K: "note", V: AttachNote}, {K: "body", V: body}, {K: "to", V: p.Agent}, {K: "mesh", V: w.mesh},
			{K: "received_at", V: time.Now().UTC().Format("2006-01-02T15:04:05Z")}, {K: "msg_id", V: echo}}
		// #3309/#3343: the raw text and its metadata go to the cell's private message store, so read_message gives
		// the whole text when the watch line had to be short (never lost on a restart)
		if echo != nil {
			ra, _ := line.Get("received_at")
			ep.storeMessage(pyjson.Obj{{K: "msg_id", V: echo}, {K: "from", V: name}, {K: "to", V: p.Agent},
				{K: "mesh", V: w.mesh}, {K: "received_at", V: ra}, {K: "raw", V: raw}})
		}
	} else { // a4sx's own notice (no relay lines): its text, normalised and tag-neutral
		// the message's first words only in the short form: the watch keeps a long full text on the disk
		line = pyjson.Obj{{K: "text", V: harness.EnvTagNeutral(harness.HcNormalise(noticeShown(text, o.about, "")))},
			{K: "type", V: "a4sx.notice"}, {K: "authority", V: "a4sx"}, {K: "to", V: p.Agent}}
		if o.short != "" { // for the watch, where the full line is too long (ccplugin's formatNoticeLineObj)
			line = append(line, pyjson.KV{K: "short", V: harness.EnvTagNeutral(harness.HcNormalise(shortWithWords(o.short, o.words)))})
		}
	}
	data := []byte(pyjson.Compact(line) + "\n")
	ok, began := w.send(data)
	if !ok {
		if began && o.info != nil {
			o.info.Uncertain = true
		}
		p.Event("drop", "reason", "attach_write_failed", "msg_id", msgID)
		return false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", AttachHarness)
	return true
}
