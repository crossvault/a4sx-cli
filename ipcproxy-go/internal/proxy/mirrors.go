package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mirror"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// supervisor runs every child spawn on one OS thread that never exits: PR_SET_PDEATHSIG fires when the creating
// thread ends, so the mirrors and link commands die with the proxy and never earlier.
type supervisor struct {
	jobs chan func()
	gid  int64
}

func newSupervisor() *supervisor {
	s := &supervisor{jobs: make(chan func(), 64)}
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread() // never unlocked: this goroutine owns its thread for the process's lifetime
		s.gid = goid()
		close(ready)
		for job := range s.jobs {
			job()
		}
	}()
	<-ready
	return s
}

// run is _on_sup: fn on the supervisor thread; nil after SupervisorWaitS. ok false means no result: the call was
// abandoned, or fn panicked (logged as supervisor_error), which the caller treats alike (a wedged supervisor must not hang
// every caller for good). onAbandon runs on the supervisor once fn finishes, when the caller gave up.
func run[T any](p *Proxy, fn func() T, onAbandon func(T)) (T, bool) {
	s := p.sup
	if goid() == s.gid {
		return fn(), true
	}
	var mu sync.Mutex
	done := make(chan struct{})
	var res T
	finished, abandoned := false, false
	s.jobs <- func() {
		defer func() {
			if r := recover(); r != nil {
				p.Event("supervisor_error", "error", "Exception")
			}
			close(done)
		}()
		v := fn()
		mu.Lock()
		res, finished = v, true
		ab := abandoned
		mu.Unlock()
		if ab && onAbandon != nil {
			onAbandon(v)
		}
	}
	t := time.NewTimer(time.Duration(SupervisorWaitS * float64(time.Second)))
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		mu.Lock()
		if !finished {
			abandoned = true
		}
		f := finished
		mu.Unlock()
		p.Event("supervisor_timeout", "fn", "?")
		if !f {
			var zero T
			return zero, false
		}
	}
	mu.Lock()
	defer mu.Unlock()
	return res, finished
}

// spawnLinkCmd starts a link command with `stdio` as its stdin and stdout, on the supervisor thread.
func (p *Proxy) spawnLinkCmd(cmd []string, stdio *os.File) *exec.Cmd {
	c, _ := run(p, func() *exec.Cmd {
		x := exec.Command(cmd[0], cmd[1:]...)
		x.Stdin, x.Stdout, x.Stderr = stdio, stdio, os.Stderr // stderr inherited, as Popen does
		pf.SetPdeathsig(x)
		if err := x.Start(); err != nil {
			return nil
		}
		go func() { _ = x.Wait() }()
		return x
	}, func(x *exec.Cmd) {
		if x != nil {
			_ = x.Process.Kill()
		}
	})
	return c
}

// Mirror is the proxy's side of one mirror process: its pid, socket and control channel (stdin), its report
// stream (stdout).
type Mirror struct {
	cmd      *exec.Cmd
	ctl      *os.File // the mirror's stdin: closed, it cleans up and exits
	out      *os.File
	Sock     string
	Pid      int
	Aid      string
	Deliver  bool
	wlock    sync.Mutex
	dead     chan struct{}
	deadOnce sync.Once
	readerID int64
	gone     bool // #3123: down or removed; nothing more is handed to it (under Proxy.mu)
}

func (m *Mirror) alive() bool {
	select {
	case <-m.dead:
		return false
	default:
		return true
	}
}

func (m *Mirror) markDead() { m.deadOnce.Do(func() { close(m.dead) }) }

func (m *Mirror) stop() { _ = m.ctl.Close() }

func (m *Mirror) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-m.dead:
		return true
	case <-t.C:
		return false
	}
}

func (m *Mirror) terminate() {
	if m.alive() && m.cmd.Process != nil {
		pf.Terminate(m.cmd.Process)
	}
}

// chanWrite is _chan_write: data to the mirror's control channel within timeout, never blocking past it.
func (m *Mirror) chanWrite(data []byte, timeout time.Duration) error {
	_ = m.ctl.SetWriteDeadline(time.Now().Add(timeout))
	_, err := m.ctl.Write(data)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &timeoutErr{}
	}
	return err
}

type timeoutErr struct{}

func (*timeoutErr) Error() string   { return "mirror control channel full" }
func (*timeoutErr) Timeout() bool   { return true }
func (*timeoutErr) Temporary() bool { return true }

// usesMirrors reports whether this proxy's harness uses per-peer Claude Code mirror helper processes
// (cc-socks sockets and session records). Pull/HTTP-only attach harnesses (`mcp-attach`, `agy-attach`)
// communicate exclusively over their loopback attach endpoint and never use mirror helpers.
func (p *Proxy) usesMirrors() bool {
	// Intentional fail-safe default: preserve legacy mirror behavior if receiver or config is nil.
	if p == nil || p.conf == nil {
		return true
	}
	hk, _ := p.conf["harness"].(string)
	switch NormalizeMCPHarnessKind(hk) {
	case MCPAttachHarness, AgyAttachHarness:
		return false
	default:
		return true
	}
}

// EnsureMirror is ensure_mirror: a live mirror of name, spawned on the supervisor when there is none.
func (p *Proxy) EnsureMirror(name string) *Mirror {
	if !p.usesMirrors() {
		return nil
	}
	p.mu.Lock()
	m := p.mirrors[name]
	p.mu.Unlock()
	if m != nil && m.alive() {
		return m
	}
	m, _ = run(p, func() *Mirror { return p.ensureMirror(name) }, nil)
	return m
}

// DropMirror is drop_mirror.
func (p *Proxy) DropMirror(name string) {
	if !p.usesMirrors() {
		return
	}
	run(p, func() bool { p.dropMirror(name); return true }, nil)
}

func (p *Proxy) ensureMirror(name string) *Mirror {
	if !p.usesMirrors() {
		return nil
	}
	t0 := mono()
	defer func() {
		if took := mono() - t0; took > 5.0 {
			p.Event("supervisor_blocked", "name", name, "seconds", round2(took))
		}
	}()
	p.mu.Lock()
	m := p.mirrors[name]
	held, isHeld := p.mirrorFail[name]
	p.mu.Unlock()
	if m != nil && m.alive() {
		return m
	}
	if isHeld && mono() < held[1] {
		return nil
	}
	aid := p.cellAid(name)
	return p.spawnMirror(name, aid)
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func (p *Proxy) mirrorBackoff(name, why string) {
	p.mu.Lock()
	n := p.mirrorFail[name][0] + 1
	delay := math.Min(ZygoteBackoffMaxS, MirrorBackoffStartS*math.Pow(2, n-1)) * (0.5 + float64(RandBelow(1000))/1000)
	p.mirrorFail[name] = [2]float64{n, mono() + delay}
	p.mu.Unlock()
	p.retrySyncAt(delay)
	why = pySlice(why, 0, 80)
	p.Event("mirror_backoff", "name", name, "fails", int(n), "retry_s", round2(delay), "error", why)
}

func (p *Proxy) spawnMirror(name, aid string) *Mirror {
	if !p.usesMirrors() {
		return nil
	}
	if p.testSpawnMirror != nil {
		return p.testSpawnMirror(name, aid)
	}
	self, err := os.Executable()
	if err != nil {
		p.mirrorBackoff(name, err.Error())
		return nil
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		p.mirrorBackoff(name, pf.StrError(err))
		return nil
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		p.mirrorBackoff(name, pf.StrError(err))
		return nil
	}
	cmd := exec.Command(self, "mirror", name, p.sessions, p.sockdir, ccproto.MirrorSid(aid, name))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, os.Stderr // stderr inherited, as the Python mirrors' is
	cmd.Env = append(os.Environ(), mirror.ParentEnv+"="+strconv.Itoa(os.Getpid()))
	pf.SetPdeathsig(cmd)
	err = cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		p.mirrorBackoff(name, pf.StrError(err))
		return nil
	}
	m := &Mirror{cmd: cmd, ctl: inW, out: outR, Pid: cmd.Process.Pid, Aid: aid, dead: make(chan struct{})}
	timer := time.AfterFunc(time.Duration(MirrorReadyTimeoutS*float64(time.Second)), m.terminate)
	br := bufio.NewReaderSize(outR, 65536)
	line, rerr := br.ReadBytes('\n')
	timer.Stop()
	ready, _ := pyjson.LoadsObject(bytes.TrimRight(line, "\n"))
	pid, pidOK := pyjson.Int(ready["pid"])
	if rerr != nil || ready == nil || !truthy(ready["ready"]) || !pidOK {
		m.terminate()
		inW.Close()
		outR.Close()
		go func() { _ = cmd.Wait() }()
		p.Event("mirror_error", "name", name)
		p.retrySyncAt(1.0)
		return nil
	}
	m.Sock, _ = ready["sock"].(string)
	m.Pid = int(pid)
	m.Deliver = pyjson.IsTrue(ready["deliver"])
	p.mu.Lock()
	delete(p.mirrorFail, name)
	p.mirrors[name] = m
	p.mu.Unlock()
	started := make(chan struct{})
	go func() {
		m.readerID = goid()
		close(started)
		p.mirrorReader(name, m, br)
	}()
	<-started
	p.Event("mirror_up", "name", name, "pid", m.Pid)
	return m
}

func (p *Proxy) dropMirror(name string) {
	p.mu.Lock()
	m := p.mirrors[name]
	delete(p.mirrors, name)
	p.mu.Unlock()
	if m != nil {
		p.mirrorGone(m) // #3123 (#3036 C10): before the stop and its up to 3 s wait
		m.stop()
		if !m.wait(3 * time.Second) {
			m.terminate()
		}
		p.Event("mirror_down", "name", name)
	}
}

func (p *Proxy) mirrorReader(name string, m *Mirror, br *bufio.Reader) {
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			p.mirrorLine(name, m, bytes.TrimRight(line, "\n"))
		}
		if err != nil {
			break
		}
	}
	m.markDead()
	p.mirrorGone(m) // #3123: no answer comes from it any more
	_ = m.out.Close()
	_ = m.ctl.Close()
	done := make(chan struct{})
	go func() { _ = m.cmd.Wait(); close(done) }()
	t := time.NewTimer(5 * time.Second)
	select { // a mirror process of ours: no zombie left behind
	case <-done:
	case <-t.C:
	}
	t.Stop()
	p.mu.Lock()
	lost := p.mirrors[name] == m
	if lost {
		delete(p.mirrors, name)
	}
	p.mu.Unlock()
	if lost {
		p.Event("mirror_lost", "name", name, "pid", m.Pid)
		p.RequestSync()
	}
}

func (p *Proxy) mirrorLine(name string, m *Mirror, line []byte) {
	ev, ok := pyjson.LoadsObject(line)
	if !ok {
		p.Event("drop", "reason", "mirror_error:"+jsonErrName(line), "name", name)
		return
	}
	if _, has := ev["rid"]; has {
		p.mirrorDelivered(ev)
		return
	}
	if r, has := ev["refused"]; has && truthy(r) {
		p.Event("drop", "reason", "mirror_"+pyStr(r), "name", name, "pid", ev["peer_pid"])
		p.outcome("out", name, nil, nil, "refused", "bad_token")
		return
	}
	pp, okP := pyjson.Int(ev["peer_pid"])
	data, okD := ev["data"].(string)
	if !okP || !okD {
		cls := "KeyError"
		if _, has := ev["peer_pid"]; has {
			if _, has2 := ev["data"]; has2 {
				cls = "TypeError"
			}
		}
		p.Event("drop", "reason", "mirror_error:"+cls, "name", name)
		return
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				p.Event("drop", "reason", "mirror_error:"+panicName(r), "name", name)
			}
		}()
		p.fromHarness(name, m, int(pp), data)
	}()
}

func jsonErrName(line []byte) string {
	if _, err := pyjson.Loads(line); err != nil {
		return "JSONDecodeError"
	}
	return "AttributeError" // valid JSON but not an object: ev.get fails in Python
}

func panicName(r any) string {
	if e, ok := r.(error); ok && errors.Is(e, ccproto.ErrValue) {
		return "ValueError"
	}
	return "Exception"
}

func pyStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if b, ok := v.(bool); ok {
		if b {
			return "True"
		}
		return "False"
	}
	return pyjson.Dumps(v)
}

func (p *Proxy) wantOfflineMirror(name string) bool {
	aid := p.cellAid(name)
	gm := p.grantsMesh(aid)
	if gm != nil { // an offline or restarting cell keeps its row while this cell may message it
		return !p.flows.Denied(p.me(), Who{Aid: aid, Name: name}) && gm.GrantsCheck(aid, nil, "message", "out") == ""
	}
	if p.offlineFlow(name) {
		return true
	}
	// #2318: an unlinked peer reachable on demand via the relay is still addressable.
	if p.mesh != nil {
		if odAid := p.mesh.OnDemandAid(name); odAid != "" && !p.flows.Denied(p.me(), Who{Aid: odAid, Name: name}) {
			return true
		}
	}
	return false
}

// WantMirror is want_mirror (local mode): the harness gets a peer row for a peer it may message now.
func (p *Proxy) WantMirror(name string) bool {
	p.mu.Lock()
	aid, known := p.byName[name]
	p.mu.Unlock()
	if !known {
		return p.wantOfflineMirror(name)
	}
	if p.usesMirrors() && p.rcptPending(name) {
		return true
	}
	gm := p.grantsMesh(aid)
	if gm != nil { // §26.6: a cell it may message, or answer inside a conversation that cell started
		return !p.flows.Denied(p.me(), Who{Aid: aid, Name: name}) && p.grantsMaySend(gm, aid, false) == ""
	}
	if !p.senderChk {
		return true
	}
	f := p.Flow(p.Agent, name)
	if f == "" {
		// N1: route may have dropped between the byName snapshot and p.Flow(); keep mirror if offline flow allows
		p.mu.Lock()
		_, stillLive := p.byName[name]
		p.mu.Unlock()
		if !stillLive {
			return p.wantOfflineMirror(name)
		}
	}
	return f == "direct" || (f == "reply" && p.windowOpen(name, p.Agent))
}

// SyncMirrors brings the mirrors in line with routes and flows. One pass at a time: a call made while a pass runs
// makes that pass run once more, so any number of callers cost at most two passes.
func (p *Proxy) SyncMirrors() {
	p.syncAgain.Store(true)
	for p.syncAgain.Load() && p.syncPassMu.TryLock() {
		p.syncAgain.Store(false)
		func() {
			defer p.syncPassMu.Unlock()
			p.syncOnce()
		}()
	}
}

// RequestSync asks the syncer for a pass (from a goroutine that must not do it itself).
func (p *Proxy) RequestSync() {
	select {
	case p.syncWanted <- struct{}{}:
	default:
	}
}

func (p *Proxy) retrySyncAt(delay float64) {
	p.mu.Lock()
	t := mono() + delay
	if p.syncRetry == nil || t < *p.syncRetry {
		p.syncRetry = &t
	}
	p.mu.Unlock()
}

func (p *Proxy) syncer() {
	for range p.syncWanted {
		func() {
			defer func() {
				if r := recover(); r != nil {
					p.Event("sync_error", "error", "Exception")
				}
			}()
			p.SyncMirrors()
		}()
	}
}

func (p *Proxy) syncOnce() {
	if !p.usesMirrors() {
		p.mu.Lock()
		hasPending := len(p.pending) > 0
		p.mu.Unlock()
		if hasPending {
			p.FlushNotices()
		}
		return
	}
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
	if p.mesh != nil { // #2318: a relay-only peer linked on demand gets its row before any link (else no send)
		for _, n := range p.mesh.OnDemandPeerNames() {
			names[n] = true
		}
	}
	wanted := map[string]bool{}
	for n := range names {
		if p.WantMirror(n) {
			wanted[n] = true
			p.mu.Lock()
			m := p.mirrors[n]
			p.mu.Unlock()
			cur := p.cellAid(n)
			if m != nil && cur != "" && m.Aid != cur {
				p.Event("mirror_peer_changed", "name", n)
				p.DropMirror(n)
			}
			p.EnsureMirror(n)
		} else {
			p.mu.Lock()
			_, has := p.mirrors[n]
			p.mu.Unlock()
			if has {
				p.DropMirror(n)
			}
		}
	}
	p.mu.Lock()
	for n := range p.mirrorFail {
		if !wanted[n] {
			delete(p.mirrorFail, n)
		}
	}
	hasPending := len(p.pending) > 0
	p.mu.Unlock()
	if hasPending {
		p.FlushNotices()
	}
}

// cellAid is cell_aid: the aid of name's live route, else remembered mesh cell within CellKeepS.
// L13: else the aid of the cell the registry lists under that name, though no route leads to it yet.
func (p *Proxy) cellAid(name string) string {
	p.mu.Lock()
	aid, ok := p.byName[name]
	if !ok {
		if c := p.cellRecLocked(name); c != nil {
			aid, ok = c.aid, true
		}
	}
	p.mu.Unlock()
	if ok || p.mesh == nil {
		return aid
	}
	return p.mesh.RecordAid(name)
}

// goid is the current goroutine's id (from its stack header "goroutine N ["): the Python proxy's "am I this
// mirror's reader thread?" check (a delivery from inside that reader must not wait on the reader itself).
func goid() int64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	b := bytes.TrimPrefix(buf[:n], []byte("goroutine "))
	if i := bytes.IndexByte(b, ' '); i > 0 {
		id, _ := strconv.ParseInt(string(b[:i]), 10, 64)
		return id
	}
	return -1
}
