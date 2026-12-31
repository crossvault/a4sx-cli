package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

type recCached struct {
	key pf.StatKey
	rec map[string]any
}

// recUnread is a session record that can't be read: since when, and whether the log said so.
type recUnread struct {
	at   float64
	said bool
}

const recUnreadLogS = 15 // REC_UNREAD_LOG_S: one that can't be read for longer than this is said in the log

// linkLoop: err is about links that lead back to themselves (Windows: ERROR_CANT_RESOLVE_FILENAME).
func linkLoop(err error) bool {
	var en syscall.Errno
	return errors.Is(err, syscall.ELOOP) || runtime.GOOS == "windows" && errors.As(err, &en) && en == 1921
}

// recPid is int(r["pid"]) (an int, a numeric string, a float truncated); ok false where Python raises.
func recPid(r map[string]any) (int, bool) {
	switch x := r["pid"].(type) {
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	if n, ok := pyjson.Int(r["pid"]); ok {
		return int(n), true
	}
	if f, ok := pyjson.Number(r["pid"]); ok {
		return int(f), true
	}
	return 0, false
}

// record is _record: readRecord, with nil also for a record that can't be read just now (for a caller to whom both
// mean "not this one, now").
func (p *Proxy) record(path string) map[string]any {
	r, _ := p.readRecord(path)
	return r
}

// readRecord is _record_read: the session record at path, parsed once per (ino, mtime, size) once the file has settled
// (pf.StatSettled); nil if missing, broken (also a folder or a loop of links) or a mirror's. unread: it is there but
// can't be read just now, which is never remembered: the next call reads again. Once that has lasted more than
// recUnreadLogS, the log gets one line for the file, and no other until it could be read again: while it lasts, there
// may be no harness, and then nothing is delivered.
func (p *Proxy) readRecord(path string) (r map[string]any, unread bool) {
	r, err := p.parseRecord(path)
	say := false
	p.recMu.Lock()
	if err == nil {
		delete(p.recUnread, path)
	} else {
		now := mono()
		if p.recClock != nil {
			now = p.recClock()
		}
		u, ok := p.recUnread[path]
		if !ok {
			u.at = now
		}
		say = !u.said && now-u.at > recUnreadLogS
		u.said = u.said || say
		if p.recUnread == nil {
			p.recUnread = map[string]recUnread{}
		}
		p.recUnread[path] = u
	}
	p.recMu.Unlock()
	if say {
		p.Event("session_record_unread", "path", path, "error", pf.PyErrName(err))
	}
	return r, err != nil
}

// parseRecord is readRecord without its line in the log. err: why the record can't be read just now.
func (p *Proxy) parseRecord(path string) (r map[string]any, err error) {
	now := time.Now()
	fi, err := os.Stat(path)
	if err != nil {
		p.recMu.Lock()
		delete(p.recCache, path)
		p.recMu.Unlock()
		if notThere(err) || linkLoop(err) {
			return nil, nil
		}
		return nil, err
	}
	if fi.IsDir() { // no session writes that: broken, not unread
		p.recMu.Lock()
		delete(p.recCache, path)
		p.recMu.Unlock()
		return nil, nil
	}
	key := pf.KeyOf(fi)
	p.recMu.Lock()
	hit, ok := p.recCache[path]
	if ok && hit.key != key {
		delete(p.recCache, path) // whatever the read below says, the older value never comes back
	}
	p.recMu.Unlock()
	if ok && hit.key == key {
		return hit.rec, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if notThere(err) {
			return nil, nil
		}
		return nil, err
	}
	m, ok := pyjson.LoadsObject(b)
	if !ok { // broken now (it may be half written): never kept. The file needn't change again once it is whole, so it is
		return nil, nil // read again
	}
	cwd, isStr := m["cwd"].(string)
	if _, okPid := recPid(m); okPid && isStr && !strings.HasPrefix(cwd, ccproto.MirrorCwd) {
		r = m
	}
	if pf.StatSettled(fi, now) {
		p.recMu.Lock()
		p.recCache[path] = recCached{key, r}
		p.recMu.Unlock()
	}
	return r, nil
}

func (p *Proxy) liveRec(r map[string]any) bool {
	if r == nil {
		return false
	}
	pid, ok := recPid(r)
	if !ok {
		return false
	}
	st, err := pf.ProcStart(pid)
	if err != nil {
		return false
	}
	return liveRecStartMatches(r, st)
}

// records is _records: the live session records named want (anyName: all). unread: the live processes whose record
// can't be read just now; each may be one more of them.
func (p *Proxy) records(want string, anyName bool) (out []map[string]any, unread []int) {
	ents, err := os.ReadDir(p.sessions)
	if err != nil {
		return nil, nil
	}
	here := map[string]bool{}
	for _, de := range ents {
		here[de.Name()] = true
	}
	p.recMu.Lock()
	for path := range p.recUnread { // a file that is gone: a later one of its name is another one
		if filepath.Dir(path) == filepath.Clean(p.sessions) && !here[filepath.Base(path)] {
			delete(p.recUnread, path)
		}
	}
	p.recMu.Unlock()
	for _, de := range ents {
		n := de.Name()
		if !recordRe.MatchString(n) {
			continue
		}
		r, no := p.readRecord(filepath.Join(p.sessions, n))
		if no {
			if pid, err := strconv.Atoi(strings.TrimSuffix(n, ".json")); err == nil {
				if _, err := pf.ProcStart(pid); err == nil { // else left behind by a process that is gone
					unread = append(unread, pid)
				}
			}
		}
		if r == nil {
			continue
		}
		if !anyName {
			if s, ok := r["name"].(string); !ok || s != want {
				continue
			}
		}
		if !p.liveRec(r) {
			continue
		}
		out = append(out, r)
	}
	return out, unread
}

// Harness is the fronted harness: pinned by --harness-pid, else the one unique record named like the agent,
// pinned until that process exits. Two matching records (an impostor) mean no harness.
func (p *Proxy) Harness() map[string]any {
	if hk, _ := p.conf["harness"].(string); hk != "" && hk != "claude" {
		switch hk {
		case "grok":
			return p.grokRecord()
		case "codex":
			return p.codexRecord()
		case "agy", "claude-stream", "opencode":
			return p.acpRecord(hk)
		case AttachHarness: // cc-live-attach: the session watching, if any
			return p.attachRecord()
		case AgyAttachHarness: // agy-attach: live bound Antigravity session, if any
			return p.agyAttachRecord()
		case MCPAttachHarness: // mcp-attach: pull-capable MCP host with durable inbox
			return p.mcpAttachRecord()
		}
	}
	if p.harnessPid != 0 {
		r := p.record(filepath.Join(p.sessions, strconv.Itoa(p.harnessPid)+".json"))
		if p.liveRec(r) {
			if pid, _ := recPid(r); pid == p.harnessPid {
				return r
			}
		}
		return p.winHarnessChild()
	}
	want := p.Agent
	if s, ok := p.conf["harness_name"].(string); ok {
		want = s
	}
	recs, unread := p.records(want, false)
	p.mu.Lock()
	pinned := p.pinned
	p.mu.Unlock()
	if pinned != nil {
		if st, err := pf.ProcStart(pinned.pid); err == nil && st == pinned.start {
			for _, r := range recs {
				if pid, _ := recPid(r); pid == pinned.pid {
					return r
				}
			}
			return nil
		}
		p.mu.Lock()
		p.pinned = nil
		p.mu.Unlock()
	}
	if len(unread) > 0 && len(recs) < 2 {
		return nil // one more may have the name: nobody is pinned until every record could be read
	}
	p.mu.Lock()
	wasAmbiguous := p.ambiguous
	p.ambiguous = len(recs) > 1
	p.mu.Unlock()
	if len(recs) > 1 {
		if !wasAmbiguous {
			var pids []int
			for _, r := range recs {
				pid, _ := recPid(r)
				pids = append(pids, pid)
			}
			sortInts(pids)
			p.Event("harness_ambiguous", "pids", pids)
		}
		return nil
	}
	if len(recs) == 1 {
		pid, _ := recPid(recs[0])
		st, err := pf.ProcStart(pid) // as the check above reads it, whichever way the record writes it (procStartFt)
		if err != nil || !liveRecStartMatches(recs[0], st) {
			return nil // it ended during this look
		}
		p.mu.Lock()
		p.pinned = &pinnedHarness{pid, st}
		p.mu.Unlock()
		return recs[0]
	}
	return nil
}

func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// deliverOpts are deliver()'s optional arguments.
type deliverOpts struct {
	nativeID string
	info     *deliverInfo
	ctl      pyjson.Obj // a control frame to write instead of a message
	// notice (#3123 review D1): a proxy-authored notice (a mesh notice such as link-down, a sender notice, a
	// widening, flows or launcher notice), not a peer's message: when the mirror it was handed to goes down before
	// it answers, the proxy writes it itself (a second copy of a notice is harmless, a lost one is not); a message
	// is never written twice. A control frame (ctl) counts as a notice.
	notice bool
	// short: a notice's short form (shortNotice), for a watch whose line can't take the full text.
	short string
	// about, words: the cell a notice is about, and the first words of the own message it is about (noticeShown). Never
	// in the text itself: whoever keeps or logs a notice keeps the text.
	about, words string
	// quiet: a notice that starts no chat, whatever it says.
	quiet bool
}

// deliverInfo: Uncertain after a false when the line was handed over but no answer came (it may be there); Nack
// after a false is the reason to refuse it with (claude-attach D-B: refused_by_host / held_by_host), never retried.
type deliverInfo struct {
	Uncertain bool
	Nack      string
	NoRcpt    bool   // agy-attach (§41.J.3): uncertain failure sends neither rcpt nor retryable nack
	BadFrame  bool   // agy-attach (§41.J.3): unstorable msg_id -> rcpt dropped bad_frame / nack bad_frame
	Drop      string // agy-attach: durable store refusal detail (e.g. "queue_full") -> final rcpt dropped
	PullOnly  bool   // agy-attach: stored in pull-only fallback without push wake -> rcpt inbox pull_only
}

// Deliver is deliver(): one frame into the harness's inbox, from the mirror of mirrorSock when it can (Claude
// Code's receipt then reaches the mirror), else from the proxy itself.
func (p *Proxy) Deliver(fromLabel, mirrorSock, mode, text, msgID string, o deliverOpts) bool {
	h := p.Harness()
	if h == nil {
		p.Event("drop", "reason", "no_harness", "msg_id", msgID)
		return false
	}
	if hk, _ := h["harness"].(string); hk != "" && hk != "claude" {
		switch hk {
		case "grok":
			return p.deliverGrok(h, fromLabel, mode, text, msgID, o)
		case "codex":
			return p.deliverCodex(h, fromLabel, mode, text, msgID, o)
		case "agy", "claude-stream", "opencode":
			return p.deliverACP(h, hk, fromLabel, mode, text, msgID, o)
		case AttachHarness: // cc-live-attach: one JSON line to the session's watcher
			return p.deliverAttachPipe(h, fromLabel, mirrorSock, mode, text, msgID, o)
		case AgyAttachHarness: // agy-attach: private store + verified pointer wakeup / pull fallback
			return p.deliverAgyAttach(h, fromLabel, mode, text, msgID, o)
		case MCPAttachHarness: // mcp-attach: durable private per-cell inbox (pull-first)
			return p.deliverMCPAttach(h, fromLabel, mode, text, msgID, o)
		}
	}
	// #2803 / §26.20a rule 2 (every host), as Proxy.deliver: in Claude Code's envelope the body stays as sent (not
	// quoted), but the envelope tag's case and look-alike forms are neutralised (raw: the text was never through
	// HcNormalise, so bidi, tag and control characters splitting a form are seen through too). The intake's check
	// is the exact tag only; a text without any form comes back as the very same string.
	if ep, _ := h["entrypoint"].(string); ep != "antigravity" { // its plugin makes its own first lines
		text = relayedShown(noticeShown(text, o.about, o.words))
	}
	text = harness.EnvTagNeutralRaw(text)
	inbox, _ := h["messagingSocketPath"].(string)
	if attachWin && ccpipe.IsPipePath(inbox) { // #3647: Windows Claude's inbox is a named pipe, not an AF_UNIX socket
		pinfo := o.info
		if pinfo == nil {
			pinfo = &deliverInfo{}
		}
		ok, retryable, lastErr := p.deliverPipeOnce(h, inbox, fromLabel, mirrorSock, mode, text, msgID, o.nativeID, o.ctl, pinfo, false, true)
		if ok {
			p.pipeClearDead(h, inbox)
			return ok
		}
		if pinfo.Uncertain {
			return ok
		}
		if retryable {
			if p.pipeInCooldown(h, inbox) {
				if lastErr != nil {
					p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(lastErr), "msg_id", msgID)
				}
				return false
			}
			curH := h
			lastPipe := inbox
			immediateUsed := false
			logged := false
			for _, delay := range pipeRetryDelays {
				p.forgetPipeRecord(curH)
				h2 := p.Harness()
				var inbox2 string
				if h2 != nil {
					inbox2, _ = h2["messagingSocketPath"].(string)
				}
				if !ccpipe.IsPipePath(inbox2) || inbox2 == lastPipe || immediateUsed {
					pipeRetrySleep(delay)
					p.forgetPipeRecord(curH)
					h2 = p.Harness()
					if h2 != nil {
						inbox2, _ = h2["messagingSocketPath"].(string)
					} else {
						inbox2 = ""
					}
				} else {
					immediateUsed = true
				}
				if h2 == nil || !ccpipe.IsPipePath(inbox2) {
					continue
				}
				curH = h2
				lastPipe = inbox2
				ok, retryable, lastErr = p.deliverPipeOnce(h2, inbox2, fromLabel, mirrorSock, mode, text, msgID, o.nativeID, o.ctl, pinfo, false, true)
				if ok {
					p.pipeClearDead(h2, inbox2)
					return ok
				}
				if pinfo.Uncertain {
					return ok
				}
				if !retryable {
					logged = true
					break
				}
			}
			if !logged {
				p.pipeMarkDead(curH, lastPipe)
				if pipeDeadKeyOf(curH, lastPipe) != pipeDeadKeyOf(h, inbox) {
					p.pipeMarkDead(h, inbox)
				}
				if lastErr != nil {
					p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(lastErr), "msg_id", msgID)
				}
			}
		}
		return false
	}
	frame := func() (pyjson.Obj, error) {
		if o.ctl != nil {
			return o.ctl, nil
		}
		return ccproto.NativeFrame(mirrorSock, fromLabel, mode, text, o.nativeID)
	}
	var m *Mirror
	if mirrorSock != "" {
		m = p.mirrorOfSock(mirrorSock)
	}
	if m != nil {
		fr, err := frame()
		if err != nil {
			p.Event("drop", "reason", "harness_unreachable:ValueError", "msg_id", msgID)
			return false
		}
		ok, handed := p.deliverViaMirror(m, inbox, pyjson.Dumps(fr), msgID, o.info, o.notice || o.ctl != nil)
		if handed {
			if ok {
				p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", "mirror")
			}
			return ok
		}
	}
	fr, err := frame()
	if err != nil {
		p.Event("drop", "reason", "harness_unreachable:ValueError", "msg_id", msgID)
		return false
	}
	if err := directSend(inbox, []byte(pyjson.Dumps(fr)+"\n"), o.info); err != nil {
		p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(err), "msg_id", msgID)
		return false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode)
	return true
}

func directSend(path string, line []byte, info *deliverInfo) error {
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	uc := c.(*net.UnixConn)
	fail := func(err error) error {
		if info != nil {
			info.Uncertain = true // #2177: the line had started going out: it may be there
		}
		return err
	}
	_ = uc.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := uc.Write(line); err != nil {
		return fail(err)
	}
	if err := uc.CloseWrite(); err != nil {
		return fail(err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 65536)
	if _, err := uc.Read(buf); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fail(err)
	}
	return nil
}

// mirrorOfSock is the live mirror serving sock that can deliver for us, or nil (then the proxy delivers). Never
// on that mirror's own reader (only it reads the mirror's answer, so it can't wait for it).
func (p *Proxy) mirrorOfSock(sock string) *Mirror {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.mirrors {
		if m.Sock == sock && m.Deliver && m.alive() {
			if m.readerID == goid() {
				return nil
			}
			return m
		}
	}
	return nil
}

// deliverViaMirror hands one delivery to mirror m and waits for its answer: (ok, handed); handed false when it
// couldn't be handed over at all (the caller then delivers itself; nothing was written).
//
// #3123 (#3036 C10): a mirror that goes down or is removed meanwhile wakes the wait at once (mirrorGone), never
// MirrorDeliverWaitS later. Once handed over, the mirror may already have written the line (it lives until its
// control channel closes), so a message then ends as the timeout does, only at once: false and Uncertain, never
// written twice (#2177). notice (a control frame): handed false instead, so the caller delivers it itself; a
// second copy of a notice is harmless, a lost one is not.
func (p *Proxy) deliverViaMirror(m *Mirror, path, line, msgID string, info *deliverInfo, notice bool) (bool, bool) {
	p.mu.Lock()
	if m.gone { // down before we could hand it over: not written
		p.mu.Unlock()
		p.Event("mirror_deliver_unavailable", "msg_id", msgID, "error", "mirror_down")
		return false, false
	}
	p.mdelivRid++
	rid := p.mdelivRid
	slot := &mdeliv{done: make(chan struct{}), m: m}
	p.mdeliv[rid] = slot
	p.mu.Unlock()
	req := []byte(pyjson.Dumps(pyjson.Obj{{"op", "deliver"}, {"rid", rid}, {"path", path}, {"line", line}}) + "\n")
	err := func() error {
		m.wlock.Lock()
		defer m.wlock.Unlock()
		return m.chanWrite(req, time.Duration(MirrorDeliverWaitS*float64(time.Second)))
	}()
	if err != nil {
		p.mu.Lock()
		delete(p.mdeliv, rid)
		p.mu.Unlock()
		p.Event("mirror_deliver_unavailable", "msg_id", msgID, "error", pf.PyErrName(err))
		return false, false
	}
	got := true
	waitTimer := time.NewTimer(time.Duration(MirrorDeliverWaitS * float64(time.Second)))
	select {
	case <-slot.done:
		if !waitTimer.Stop() {
			select {
			case <-waitTimer.C:
			default:
			}
		}
	case <-waitTimer.C:
		got = false
	}
	p.mu.Lock()
	delete(p.mdeliv, rid)
	ans := slot.ans
	p.mu.Unlock()
	if got && ans == nil { // woken by mirrorGone: no answer will come
		if notice {
			p.Event("mirror_deliver_unavailable", "msg_id", msgID, "error", "mirror_down")
			return false, false
		}
		p.Event("drop", "reason", "harness_unreachable:mirror_down", "msg_id", msgID)
		if info != nil {
			info.Uncertain = true // handed over: the mirror may have written it
		}
		return false, true
	}
	if !got {
		p.Event("drop", "reason", "harness_unreachable:mirror_timeout", "msg_id", msgID)
		if info != nil {
			info.Uncertain = true
		}
		return false, true
	}
	if !pyjson.IsTrue(ans["ok"]) && !truthy(ans["ok"]) {
		if pyjson.IsTrue(ans["sent"]) && info != nil {
			info.Uncertain = true
		}
		e, _ := ans["err"].(string)
		if !errLetters.MatchString(e) {
			e = "error"
		}
		p.Event("drop", "reason", "harness_unreachable:"+e, "msg_id", msgID)
		return false, true
	}
	return true, true
}

func (p *Proxy) mirrorDelivered(ev map[string]any) {
	rid, ok := pyjson.Int(ev["rid"])
	if !ok {
		return
	}
	p.mu.Lock()
	if slot := p.mdeliv[rid]; slot != nil {
		if slot.ans == nil { // recorded under the lock: it counts if it came before the waiter took its slot back
			slot.ans = ev
		}
		slot.fire()
	}
	p.mu.Unlock()
}

// fire wakes the slot's waiter once (under Proxy.mu).
func (s *mdeliv) fire() {
	if !s.fired {
		s.fired = true
		close(s.done)
	}
}

// mirrorGone is _mirror_gone: mirror m went down or was removed. Every delivery still waiting on its answer is woken
// now (one whose answer came already keeps it; one without gives up at once), and none is handed to it after this.
func (p *Proxy) mirrorGone(m *Mirror) {
	p.mu.Lock()
	m.gone = true
	for _, s := range p.mdeliv {
		if s.m == m {
			s.fire()
		}
	}
	p.mu.Unlock()
}

func (p *Proxy) grokRecord() map[string]any {
	home, _ := p.conf["grok_home"].(string)
	ent, ok := harness.ReadGrokSession(home, p.harnessPid)
	if !ok {
		return nil
	}
	start, err := pf.ProcStart(ent.PID)
	if err != nil {
		return nil
	}
	return map[string]any{
		"pid": ent.PID, "procStart": start, "sessionId": ent.SessionID,
		"harness": "grok", "name": p.Agent, "grokHome": home, "cwd": ent.Cwd, "status": "idle",
	}
}

func (p *Proxy) codexRecord() map[string]any {
	sock, _ := p.conf["codex_sock"].(string)
	if p.harnessPid == 0 || sock == "" {
		return nil
	}
	start, err := pf.ProcStart(p.harnessPid)
	if err != nil {
		return nil
	}
	if _, ok := harness.CodexSocketPath(sock); !ok {
		return nil
	}
	tid := harness.CodexCurrentThread(sock, 3*time.Second)
	return map[string]any{
		"pid": p.harnessPid, "procStart": start, "sessionId": tid,
		"harness": "codex", "name": p.Agent, "codexAppServer": sock, "status": "idle",
	}
}

func (p *Proxy) acpRecord(kind string) map[string]any {
	sock, _ := p.conf["acp_sock"].(string)
	if p.harnessPid == 0 || sock == "" {
		return nil
	}
	start, err := pf.ProcStart(p.harnessPid)
	if err != nil {
		return nil
	}
	if !harness.AcpEndpointOK(sock) {
		return nil
	}
	keyFile, _ := p.conf["acp_key_file"].(string)
	sid := harness.AcpSession(sock, harness.AcpStatusTimeout, harness.AcpReadKey(keyFile))
	return map[string]any{
		"pid": p.harnessPid, "procStart": start, "sessionId": sid,
		"harness": kind, "name": p.Agent, "acpSock": sock, "status": "idle",
	}
}

func (p *Proxy) deliverGrok(h map[string]any, fromLabel, mode, text, msgID string, o deliverOpts) bool {
	if o.ctl != nil {
		p.Event("drop", "reason", "grok_no_ctl", "msg_id", msgID)
		return false
	}
	sid, _ := h["sessionId"].(string)
	cwd, _ := h["cwd"].(string)
	gbin, _ := p.conf["grok_bin"].(string)
	home, _ := p.conf["grok_home"].(string)
	auth, _ := p.conf["grok_auth"].(string)
	if sid == "" || gbin == "" || home == "" { // _deliver_grok: grok_no_session
		p.Event("drop", "reason", "grok_no_session", "msg_id", msgID)
		return false
	}
	if why := harness.GrokLeaderWhy(home); why != "" { // GROK_HOME is checked before anything in it is read
		p.Event("drop", "reason", "grok_refused:"+why, "msg_id", msgID)
		return false
	}
	if !harness.GrokHadTurn(home, sid) { // the TUI is still on its start screen: it would run, unseen
		p.Event("drop", "reason", "grok_no_first_turn", "msg_id", msgID)
		return false
	}
	prompt := harness.PromptText(fromLabel, text, "grok", "", "")
	how, err := harness.GrokInject(gbin, home, sid, cwd, prompt, auth, harness.GrokAcceptS)
	if err != nil {
		var re *harness.RefusedErr
		var ue *harness.UncertainErr
		switch {
		case errors.As(err, &re):
			p.Event("drop", "reason", "grok_refused:"+re.Kind, "msg_id", msgID)
		case errors.As(err, &ue):
			if o.info != nil {
				o.info.Uncertain = true
			}
			p.Event("drop", "reason", "grok_uncertain:"+ue.Kind, "msg_id", msgID)
		default:
			p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(err), "msg_id", msgID)
		}
		return false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", "grok:"+how)
	return true
}

func (p *Proxy) deliverCodex(h map[string]any, fromLabel, mode, text, msgID string, o deliverOpts) bool {
	if o.ctl != nil {
		p.Event("drop", "reason", "codex_no_ctl", "msg_id", msgID)
		return false
	}
	sock, _ := h["codexAppServer"].(string)
	tid := harness.CodexCurrentThread(sock, 3*time.Second)
	if sock == "" || tid == "" {
		p.Event("drop", "reason", "codex_no_thread", "msg_id", msgID)
		return false
	}
	prompt := harness.PromptText(fromLabel, text, "codex", "", "")
	how, _, err := harness.CodexInject(sock, tid, prompt, harness.CodexRPCTimeout)
	if err != nil {
		var re *harness.RefusedErr
		var ue *harness.UncertainErr
		var be *harness.BusyErr
		switch {
		case errors.As(err, &be):
			p.Event("drop", "reason", "codex_busy", "msg_id", msgID)
		case errors.As(err, &re):
			p.Event("drop", "reason", "codex_refused:"+re.Kind, "msg_id", msgID)
		case errors.As(err, &ue): // a turn request out with no answer: Python's OSError, info uncertain
			if o.info != nil {
				o.info.Uncertain = true
			}
			p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(ue.Err), "msg_id", msgID)
		default:
			p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(err), "msg_id", msgID)
		}
		return false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", "codex:"+how)
	return true
}

func (p *Proxy) deliverACP(h map[string]any, kind, fromLabel, mode, text, msgID string, o deliverOpts) bool {
	if o.ctl != nil {
		p.Event("drop", "reason", kind+"_no_ctl", "msg_id", msgID)
		return false
	}
	sock, _ := h["acpSock"].(string)
	sid, _ := h["sessionId"].(string)
	if sock == "" || sid == "" {
		p.Event("drop", "reason", kind+"_no_session", "msg_id", msgID)
		return false
	}
	keyFile, _ := p.conf["acp_key_file"].(string)
	// the sender class: the Go proxy has no verified one yet (no `instructors`), so "other" (fail closed)
	prompt := harness.PromptText(fromLabel, text, kind, "", "")
	how, err := harness.AcpInject(sock, prompt, harness.AcpRPCTimeout, harness.AcpReadKey(keyFile))
	if err != nil {
		var re *harness.RefusedErr
		var ue *harness.UncertainErr
		switch {
		case errors.As(err, &re):
			p.Event("drop", "reason", kind+"_refused:"+re.Kind, "msg_id", msgID)
		case errors.As(err, &ue):
			if o.info != nil {
				o.info.Uncertain = true
			}
			p.Event("drop", "reason", kind+"_uncertain:"+ue.Kind, "msg_id", msgID)
		default:
			p.Event("drop", "reason", "harness_unreachable:"+pf.PyErrName(err), "msg_id", msgID)
		}
		return false
	}
	p.Event("delivered", "msg_id", msgID, "from_name", fromLabel, "mode", mode, "by", kind+":"+how)
	return true
}
