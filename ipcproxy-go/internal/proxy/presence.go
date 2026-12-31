package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// PresenceGraceS is PRESENCE_GRACE_S: how long a cell stays announced while its session isn't found but its process
// hasn't ended: one look can fail (the record being written, a lookup in between two sessions). A process that ended
// signs the cell off at once.
var PresenceGraceS = 15.0

// sessionNow is _session_now: this cell's session while it runs, else nil. Not the same as Harness() (h), which says
// where a message can be handed over now: a claude-attach session whose permission mode isn't known (after a
// compaction, until its hooks record it again), or is one a4sx doesn't write to (plan), is there all the same. So is one
// that was seen here, whose process runs on and stays bound to this cell, while nobody watches for it. Its peers'
// messages wait (not_ready).
func (p *Proxy) sessionNow(h map[string]any) *pinnedHarness {
	if h == nil {
		if p.conf["harness"] != AttachHarness {
			return nil
		}
		if attachPipeOn() {
			p.attachPipeMu.Lock()
			got := p.attachNoInbox
			p.attachPipeMu.Unlock()
			if got != nil {
				return got
			}
		}
		p.presenceMu.Lock()
		defer p.presenceMu.Unlock()
		if bound, _ := p.sessionBound(p.sessionLast); bound && !sessionEnded(p.sessionLast) {
			return p.sessionLast
		}
		return nil
	}
	pid, _ := recPid(h)
	st, err := pf.ProcStart(pid)
	if err != nil {
		st = ""
	}
	return &pinnedHarness{pid, st}
}

// sessionEnded is _session_ended: no session was seen yet, or the process of the one last seen has ended for sure. A
// look that fails for another reason is no proof.
func sessionEnded(last *pinnedHarness) bool {
	if last == nil {
		return true
	}
	st, err := pf.ProcStart(last.pid)
	if err == nil {
		return st != last.start
	}
	return runtime.GOOS != "linux" || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// sessionBound is _session_bound: does the process last seen still belong to this cell? claude-attach: its session's
// binding decides, as for every call of it: no when it is gone or names another cell; known is false when that can't be
// told now (no entry for the process, or a file that can't be read). A launched Claude Code: yes. Other harnesses: not
// known.
func (p *Proxy) sessionBound(last *pinnedHarness) (bound, known bool) {
	if kind, _ := p.conf["harness"].(string); kind != AttachHarness {
		is := kind == "" || kind == "claude"
		return is, is
	}
	ep := p.attachEndpoint()
	if ep == nil || last == nil {
		return false, false
	}
	if _, bd, ok := attachResolve(ep.dir, last.pid, last.start); ok {
		return bd["instance_id"] == ep.iid, true
	}
	_, regs := attachRegs(ep.dir)
	for _, r := range regs {
		if r.pid == last.pid && r.start == last.start {
			return false, attachReadJSON(filepath.Join(ep.dir, "bindings.json")) != nil
		}
	}
	return false, false
}

// setPresent (under presenceMu): the cell is there, or isn't. Every link is to hear it (tellPresence, once the lock is free).
func (p *Proxy) setPresent(present bool, kv ...any) {
	a := &awayTime{total: p.awayS()}
	if !present {
		a.off, a.since = true, p.queueMono()
	}
	p.away.Store(a)
	p.harnessOn.Store(present)
	p.Event("harness", append([]any{"present", present}, kv...)...)
	for _, l := range p.linkList() {
		l.annDue.Store(true)
	}
}

// MeshPresence is MeshMode.presence (mesh.Host): "online" while this cell's session is there, else "away": no session
// yet, two with its name, or an attached one that doesn't listen. Only for show: who may send and what is kept doesn't
// depend on it. mcp-attach is "online", as before; agy-attach is "online" only while a live conversation binding is active.
func (p *Proxy) MeshPresence() string {
	switch p.conf["harness"] {
	case AgyAttachHarness:
		if ep := p.agyAttachEndpoint(); ep != nil {
			if _, _, _, _, ok := ep.activeBinding(); ok {
				return "online"
			}
		}
		return "away"
	case MCPAttachHarness:
		return "online"
	}
	if p.harnessPresent() {
		return "online"
	}
	return "away"
}

// awayTime: how long the cell was signed off, up to since, when that began (off).
type awayTime struct {
	total, since float64
	off          bool
}

// awayS is _away: for how many seconds this cell has been signed off so far, all times together.
func (p *Proxy) awayS() float64 {
	a := p.away.Load()
	if a == nil {
		return 0
	}
	if a.off && !p.harnessPresent() {
		return a.total + p.queueMono() - a.since
	}
	return a.total
}

// awayMost is _away_most: was this cell signed off for more than half of the time it waited?
func (p *Proxy) awayMost(it *queueItem) bool {
	return it.since > 0 && 2*(p.awayS()-it.awayS) > p.queueMono()-it.since
}

// presenceTick is presence_tick, from the main loop: announce the cell when its session is found; sign it off when the
// session's process has ended or belongs to another cell, or when it wasn't found for PresenceGraceS from the first look
// that missed it. One look that finds nothing proves nothing.
func (p *Proxy) presenceTick(h map[string]any) {
	p.presenceMu.Lock()
	last := p.sessionLast
	p.presenceMu.Unlock()
	changed := p.presenceStep(p.sessionNow(h), last)
	for _, l := range p.linkList() {
		if changed || l.annFailed.Load() {
			p.tellPresence(l)
		}
	}
}

// presenceStep decides, and says whether the state changed. s: what the look found; last: the session last seen when
// it began.
func (p *Proxy) presenceStep(s, last *pinnedHarness) bool {
	p.presenceMu.Lock() // a send of the session itself never falls between the decision and the change
	defer p.presenceMu.Unlock()
	if p.leaving.Load() { // the stop signs the cell off itself, last (stayToSend)
		return false
	}
	now := mono()
	keep := s != nil
	if keep {
		p.sessionUnseen = false
		if s.start != "" && p.sessionLast == last { // else a send named a newer one during the look
			p.sessionLast = s
		}
	} else {
		if p.harnessPresent() && !p.sessionUnseen {
			p.sessionUnseen, p.unseenAt = true, now
			p.Event("harness_unseen")
		}
		keep = p.harnessPresent() && now-p.unseenAt < PresenceGraceS
		if keep && p.sessionLast != nil {
			bound, known := p.sessionBound(p.sessionLast)
			keep = !sessionEnded(p.sessionLast) && (bound || !known)
		}
	}
	changed := keep != p.harnessPresent()
	if changed {
		p.setPresent(keep)
	}
	return changed
}

// sessionProven is session_proven: the session just sent something (pid, start: its process, when the caller checked
// it): it runs, whatever the last look said. A cell that was signed off is announced again before the message goes out.
func (p *Proxy) sessionProven(pid int, start string) {
	p.presenceMu.Lock()
	p.sessionUnseen = false
	if start != "" {
		p.sessionLast = &pinnedHarness{pid, start}
	}
	changed := !p.harnessPresent()
	if changed {
		p.setPresent(true, "by", "send")
	}
	p.presenceMu.Unlock()
	if changed { // each link by itself: the message waits only for its own (sendOutMesh)
		for _, l := range p.linkList() {
			go p.tellPresence(l)
		}
	}
}

// knownSession is the pid of the session last seen here while its process runs on and still belongs to this cell, else 0.
func (p *Proxy) knownSession() int {
	p.presenceMu.Lock()
	defer p.presenceMu.Unlock()
	if bound, _ := p.sessionBound(p.sessionLast); !bound || sessionEnded(p.sessionLast) {
		return 0
	}
	return p.sessionLast.pid
}

// sendToolWait is how long POST /v1/send (notices=true) waits for an immediate rcpt or nack
// from a rcpt-capable receiver before returning.
var sendToolWait = 2 * time.Second

// sendAnswer collects what a4sx says about one send of the mesh tool at once (refused, or queued), for its answer.
// delivered: the other cell confirmed it.
type sendAnswer struct {
	text      string
	failed    bool
	waitReply bool          // frame went out on wire to a rcpt-capable peer
	pullOnly  bool          // destination advertised pull_only
	target    string        // destination peer name
	delivered bool          // true once rcpt inbox (no notice text) arrived
	done      chan struct{} // closed once a reply arrives (guarded by p.mu + closed)
	closed    bool
	// cantConfirm: the other cell's a4sx is too old to confirm anything
	cantConfirm bool
}

// into puts what is known about the send into the answer of POST /v1/send: a notice, else (with notices) `state`.
func (a *sendAnswer) into(ans pyjson.Obj, notices bool) pyjson.Obj {
	switch {
	case a != nil && a.text != "":
		return append(ans, pyjson.KV{K: "notice", V: pyjson.Obj{{K: "text", V: a.text}, {K: "failed", V: a.failed}}})
	case a != nil && a.delivered:
		return append(ans, pyjson.KV{K: "state", V: "delivered"})
	case a != nil && a.cantConfirm:
		return append(ans, pyjson.KV{K: "state", V: "cant_confirm"})
	case notices:
		return append(ans, pyjson.KV{K: "state", V: "unconfirmed"})
	}
	return ans
}

func (a *sendAnswer) finishLocked() {
	if a != nil && a.done != nil && !a.closed {
		a.closed = true
		close(a.done)
	}
}

// answerNotice: the mesh tool waits for the outcome of msgID: the notice goes into its answer, and is then never said a
// second time. False when none waits.
func (p *Proxy) answerNotice(msgID, text string, failed bool) bool {
	return p.answerNoticeIf(msgID, text, failed, false)
}

// answerNoticeIf is _answer_send_notice. waiting: only while the tool waits for the other cell's word.
func (p *Proxy) answerNoticeIf(msgID, text string, failed, waiting bool) bool {
	if _, ok := senderNoticeText(text); !ok {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.sendAnswers[msgID]
	if a == nil || (waiting && !a.waitReply) {
		return false
	}
	if a.text != "" {
		a.text += "\n\n"
	}
	a.text, a.failed = a.text+text, a.failed || failed
	a.finishLocked()
	return true
}

// answerDelivered signals a waiting sendForTool caller that a plain rcpt inbox arrived (no notice text).
func (p *Proxy) answerDelivered(msgID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.sendAnswers[msgID]
	if a == nil {
		return false
	}
	a.delivered = true
	a.finishLocked()
	return true
}

// sendForTool sends a message of the mesh tool: the caller's checked process (pid, start; "" when it names none) shows
// that the session runs. With notices the answer carries what a4sx says about the send at once, or what the other cell
// says within sendToolWait; without (an older a4sx) that comes as a notice of its own.
func (p *Proxy) sendForTool(to, text, msgID string, pid int, start string, notices bool) *sendAnswer {
	p.sessionProven(pid, start)
	if !notices {
		p.sendOut(to, text, msgID)
		return nil
	}
	p.mu.Lock()
	if p.sendAnswers == nil {
		p.sendAnswers = map[string]*sendAnswer{}
	}
	a := &sendAnswer{done: make(chan struct{})}
	p.sendAnswers[msgID] = a
	p.mu.Unlock()
	p.sendOut(to, text, msgID)
	p.mu.Lock()
	needWait := a.text == "" && !a.delivered && a.waitReply
	done := a.done
	p.mu.Unlock()
	if needWait {
		timer := time.NewTimer(sendToolWait)
		select {
		case <-done:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
	p.mu.Lock()
	delete(p.sendAnswers, msgID) // what comes later is a notice of its own (or durable refusal store)
	hasText := a.text != ""
	delivered := a.delivered
	pullOnly := a.pullOnly
	target := a.target
	out := &sendAnswer{text: a.text, failed: a.failed, delivered: a.delivered, cantConfirm: a.cantConfirm}
	p.mu.Unlock()
	if hasText {
		return out
	}
	if !delivered && pullOnly {
		return &sendAnswer{
			text:   NoticePrefix + pyFormat(RcptTexts["sent_pull_only"], map[string]string{"p": target}),
			failed: false,
		}
	}
	if delivered || out.cantConfirm {
		return out
	}
	return nil
}
