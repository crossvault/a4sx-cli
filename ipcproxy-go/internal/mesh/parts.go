package mesh

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// An unexpected error (a panic) in one part of the mesh connection: only that part is started again (MeshMode._guarded), and
// only after asking anew whether this cell may come back (askAnew). The waits before it, each up to a quarter shorter or
// longer, so that many cells don't ask at once; then every partSlow, without an end. A part that ran partFresh failed anew.
// As MESH_PART_* in ipc_proxy.py.
const (
	partFresh     = 600 * time.Second
	partTellAfter = 3 // from this failure in a row on, the person is told
)

var ( // tests shorten these
	partWaits    = []time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, 60 * time.Second}
	partSlow     = 300 * time.Second
	partSettled  = 10 * time.Second // started again and running this long: not shown as failed any more
	partLockWait = 5 * time.Second
)

// partWhy is MESH_PART_WHY.
var partWhy = map[string]string{"disk_full": MeshPartWhyDiskFullText, "no_access": MeshPartWhyNoAccessText,
	"no_answer": MeshPartWhyNoAnswerText, "not_let_in": MeshPartWhyNotLetInText, "not_bound": MeshPartWhyNotBoundText,
	"key_missing": MeshPartWhyKeyMissingText, "unexpected_error": MeshPartWhyUnexpectedText}

// partDown is a part that failed: at is zero while it waits, then when it was started again.
type partDown struct {
	at, since time.Time
	why       string
	told      bool
}

// partWaitFor is mesh_part_wait: the wait after failure n in a row.
func partWaitFor(n int) time.Duration {
	wait := partSlow
	if n <= len(partWaits) {
		wait = partWaits[n-1]
	}
	return time.Duration(float64(wait) * (0.75 + rand.Float64()/2))
}

// partWhyOf is mesh_part_why.
func partWhyOf(v any) string {
	err, ok := v.(error)
	switch {
	case ok && diskFull(err):
		return "disk_full"
	case ok && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS)):
		return "no_access"
	}
	return "unexpected_error"
}

// failure is what a part ended with, unexpectedly.
type failure struct {
	what  string
	code  string
	why   string // a key of partWhy
	stack string
}

// caught runs fn; nil when it returned (on purpose: signed out, revoked, stopped).
func caught(fn func()) (f *failure) {
	defer func() {
		if r := recover(); r != nil {
			f = &failure{what: fmt.Sprint(r), code: "panic", why: partWhyOf(r), stack: string(debug.Stack())}
			if _, ok := r.(runtime.Error); ok {
				f.code = "runtime_error"
			}
		}
	}()
	fn()
	return nil
}

// ending reads the one mark for "wants to end" under its lock. Stop and stopMode set it there before they close anything: an
// ordered end often arrives as an error too.
func (m *Mode) ending() bool {
	if m.ctx != nil && m.ctx.Err() != nil {
		return true
	}
	m.mu.Lock()
	stopped := m.stopped
	m.mu.Unlock()
	h, ok := m.Host.(interface{ Stopping() bool })
	return stopped || ok && h.Stopping()
}

// guarded runs a part until it returns on purpose or the mesh mode ends. After an unexpected error it waits, asks anew
// whether this cell may come back, and starts the part again, here in the same goroutine: the old one is over then. failed
// (may be nil) closes what the part had open, before anything else.
func (m *Mode) guarded(part string, fn, failed func()) {
	n := 0
	for {
		began := time.Now()
		f := caught(fn)
		if f == nil {
			return
		}
		m.locksOrEnd(part, f)
		if m.ending() {
			return
		}
		if time.Since(began) >= partFresh {
			n = 0
		}
		n++
		if failed != nil {
			_ = caught(failed)
		}
		why := f.why
		for {
			wait := partWaitFor(n)
			m.partDown(part, why, n, wait, f)
			if !m.sleepCtx(wait) || m.ending() {
				return
			}
			why, f = m.askAnew(part), nil
			if m.ending() {
				return
			}
			if why == "" {
				break
			}
			n++
		}
		m.partsMu.Lock()
		if d := m.partsDown[part]; d != nil {
			d.at = time.Now()
		}
		m.partsMu.Unlock()
		m.Host.Event("mesh_part_restarted", "reason", part, "count", n)
	}
}

// askAnew is MeshMode._ask_anew: may this cell come back? "": yes. Else why not now (a key of partWhy), to be asked again
// after the next wait. A final answer ends the mesh mode here (ending). Never from memory: this computer's own files first,
// then the server with a new token (revoked, removed, signed out, moved: mintOrStop ends the mesh mode), and its keys, its
// list and with it the rules; the links that are still there are judged by them at once.
func (m *Mode) askAnew(part string) (why string) {
	ask := m.askAnewOnce
	if m.testAsk != nil {
		ask = m.testAsk
	}
	if f := caught(func() { why = ask(part) }); f != nil {
		m.locksOrEnd(part, f)
		return f.why
	}
	return why
}

func (m *Mode) askAnewOnce(part string) string {
	if why := m.hereStill(); why != "" || m.ending() {
		return why
	}
	if part == "start" {
		return "" // the bootstrap asks the server all of this itself
	}
	m.mu.Lock()
	before := m.tokenAt
	m.mu.Unlock()
	if !m.mintOrStop() {
		return "" // ended
	}
	m.mu.Lock()
	fresh := m.tokenAt != before
	m.mu.Unlock()
	keys := m.JWKS.Fetch
	if m.testFetchKeys != nil {
		keys = m.testFetchKeys
	}
	if !fresh || !keys(m.ctx) || m.pollRevocations(0) != nil {
		return "no_answer"
	}
	own := m.OwnOK()
	m.recheckLinks()
	switch own {
	case "revoked", "mesh_inactive": // newer than the token: the next try's mint says which end it is, or a pause
		return "not_let_in"
	case "revocation_stale", "token_expired":
		return "no_answer"
	}
	return ""
}

// hereStill is MeshMode._here_still: this computer's side. Another proxy that serves the cell now ends this mesh mode.
func (m *Mode) hereStill() string {
	if m.Ident != nil {
		for _, p := range []string{m.Ident.KeyPath, m.Ident.CertDER} {
			if _, err := os.Stat(p); p != "" && errors.Is(err, os.ErrNotExist) {
				return "key_missing"
			}
		}
	}
	h, ok := m.Host.(interface {
		CellHere() (why string, taken bool)
	})
	if !ok {
		return ""
	}
	why, taken := h.CellHere()
	if taken {
		m.stopMode("cell_in_use", "proxy")
		return ""
	}
	return why
}

// startPart starts a part once: a bootstrap that is started again after an unexpected error finds the parts that run
// already, and never starts a second one beside them.
func (m *Mode) startPart(part string, fn, failed func()) {
	m.partsMu.Lock()
	defer m.partsMu.Unlock()
	if m.partsStarted[part] {
		return
	}
	if m.partsStarted == nil {
		m.partsStarted = map[string]bool{}
	}
	m.partsStarted[part] = true
	go m.guarded(part, fn, failed)
}

// task runs one job beside the parts (one link, one dial, one handshake): an unexpected error ends that job only, as a
// thread of its own does in Python. failed (may be nil) tidies up after it.
func (m *Mode) task(what string, fn, failed func()) {
	f := caught(fn)
	if f == nil {
		return
	}
	m.locksOrEnd(what, f)
	if failed != nil {
		_ = caught(failed)
	}
	m.Host.Event("mesh_task_failed", "reason", what, "code", f.code)
	sayFailure(what, f)
}

// partDown says it: one event each time (the waits keep it rare), the error and its stack in the log for the 1st, 2nd, 4th
// ... in a row, the peer view at once, and the person from partTellAfter on (that needs no log, and no disk).
func (m *Mode) partDown(part, why string, n int, wait time.Duration, f *failure) {
	m.partsMu.Lock()
	if m.partsDown == nil {
		m.partsDown = map[string]*partDown{}
	}
	d := m.partsDown[part]
	if d == nil {
		d = &partDown{since: time.Now()}
		m.partsDown[part] = d
	}
	d.at, d.why = time.Time{}, why
	tell := n >= partTellAfter && !d.told
	d.told = d.told || tell
	m.partsMu.Unlock()
	code := why
	if f != nil {
		code = f.code
	}
	_ = caught(func() {
		m.Host.Event("mesh_part_failed", "reason", part, "code", code, "count", n, "wait_s", float64(wait.Milliseconds())/1000)
		if f != nil && n&(n-1) == 0 {
			sayFailure(part, f)
		}
	})
	if tell {
		_ = caught(func() { m.Host.OnMeshLocalNotice("mesh-part-down", m.PartText(), true) })
	}
	_ = caught(m.writePeerView)
}

// partsNow are the parts that wait, or were started again less than partSettled ago. One that has run longer is forgotten,
// and the person hears that it's back if they heard that it was gone.
func (m *Mode) partsNow() (names []string, first partDown) {
	m.partsMu.Lock()
	back, still := false, false
	for p, d := range m.partsDown {
		if d.at.IsZero() || time.Since(d.at) < partSettled {
			names = append(names, p)
			still = still || d.told
			if first.since.IsZero() || d.since.Before(first.since) {
				first = *d
			}
			continue
		}
		back = back || d.told
		delete(m.partsDown, p)
	}
	m.partsMu.Unlock()
	sort.Strings(names)
	if back && !still {
		go m.task("notice", func() { m.Host.OnMeshLocalNotice("mesh-part-back", MeshPartBackText, true) }, nil)
	}
	return names, first
}

// Restarting names the parts that failed and are started again (MeshMode.restarting).
func (m *Mode) Restarting() []string {
	names, _ := m.partsNow()
	return names
}

// PartText is MeshMode.part_text, "" without a failed part.
func (m *Mode) PartText() string {
	names, d := m.partsNow()
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf(MeshPartDownText, d.since.Format("15:04"), partWhy[d.why])
}

// RelayState: whether the relay listens for this cell, and whether the server offers one to it at all.
func (m *Mode) RelayState() (up, offered bool) {
	_, offered = m.relayClaim()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.relayUp, offered
}

func sayFailure(what string, f *failure) {
	lines := strings.Split(strings.TrimSpace(f.stack), "\n")
	if len(lines) > 24 {
		lines = lines[:24]
	}
	_, _ = os.Stderr.WriteString("ipc-proxy: mesh: " + printable(fmt.Sprintf(MeshPartFailedText, what, f.what), 1000) + "\n" +
		"ipc-proxy:   " + strings.Join(lines, "\nipc-proxy:   ") + "\n")
}

// freeWithin: nobody holds l for good.
func freeWithin(l *sync.Mutex, d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if l.TryLock() {
			l.Unlock()
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// locksOrEnd: a panic between a Lock and its Unlock leaves the lock held for good. Going on would hang the cell while it
// still looks connected, so the proxy ends then, where its launcher sees it and says so.
func (m *Mode) locksOrEnd(what string, f *failure) {
	ok := freeWithin(&m.mu, partLockWait) && freeWithin(&m.partsMu, partLockWait) && freeWithin(&m.peerViewMu, partLockWait) &&
		freeWithin(&m.policyMu, partLockWait)
	if h, has := m.Host.(interface{ LocksFree(time.Duration) bool }); ok && has {
		ok = h.LocksFree(partLockWait)
	}
	if !ok {
		sayFailure(what, f)
		partEnd("mesh_lock_held:" + what)
	}
}

var partEnd = func(why string) { panic(why) } // a test stands in here

// relayFailed: the relay's connection is closed and the relay counted as down before anything else, so our record drops
// the `relay` marker and the next start never has a second connection beside the old one.
func (m *Mode) relayFailed() {
	m.mu.Lock()
	ws, was := m.relayListenWS, m.relayUp
	m.relayListenWS, m.relayUp = nil, false
	m.mu.Unlock()
	m.relaySettled.Store(true)
	if ws != nil {
		_ = ws.Close(1000, "leaving")
	}
	m.Host.Event("relay_down")
	if was {
		m.publishSoon()
	}
}
