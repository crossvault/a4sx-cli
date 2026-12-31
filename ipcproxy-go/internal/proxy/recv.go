package proxy

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// pyTypeError is what a Python TypeError out of on_frame becomes: the frame is dropped as bad_frame:TypeError.
type pyTypeError struct{ msg string }

func (e *pyTypeError) Error() string { return e.msg }

// pyOSError is an OSError out of on_frame (a state file that can't be written). Out of a `msg` it is this cell's own
// fault, never the frame's (#3183): msg_local_error and, before hand-over, `nack offline not_ready`; out of any other
// op it is dropped as bad_frame:<its class name>. errno is the error's errno (-1 when it has none).
type pyOSError struct {
	name  string
	errno int
}

func (e *pyOSError) Error() string { return e.name }

// newPyOSError is the pyOSError for err: its Python class name and, on POSIX, its errno (Python's errno on Windows is
// not the Windows error code, so none there).
func newPyOSError(err error) *pyOSError {
	e := &pyOSError{name: pf.PyErrName(err), errno: -1}
	var en syscall.Errno
	if runtime.GOOS != "windows" && errors.As(err, &en) {
		e.errno = int(en)
	}
	return e
}

// msgMarks is on_msg's marks on a frame it handles (Python's "\0handed", "\0taken", "\0step"): whether it is with
// the harness, whether THIS frame took its id in the dedup, and the step it is in.
type msgMarks struct {
	handed, taken bool
	step          string
	giveBack      func() // a counted reply (§26.8, or a reply window's slot): takes the count back; nil: nothing was counted
}

// uncount: the message wasn't handed over and may come again with the same id, so it is counted then.
func (mk *msgMarks) uncount() {
	if mk.giveBack != nil {
		mk.giveBack()
		mk.giveBack = nil
	}
}

// msgStepsMaybeHanded: the steps where the message may already be with the harness when an error comes
// (MSG_STEPS_MAYBE_HANDED): never refused then, and its id stays taken.
var msgStepsMaybeHanded = []string{"hold", "tool"}

func echoID(mid any) any {
	if s, ok := mid.(string); ok && MsgIDRe.MatchString(s) {
		return s
	}
	return nil
}

func echoStr(mid any) string {
	s, _ := echoID(mid).(string)
	return s
}

func (p *Proxy) oneFrame(l *Link, raw []byte) {
	if len(raw) > MaxLine {
		p.Event("drop", "reason", "too_big", "peer", l.Peer)
		return
	}
	v, err := pyjson.Loads(raw)
	if err != nil {
		p.Event("drop", "reason", "bad_frame:JSONDecodeError", "peer", l.Peer)
		return
	}
	fr, ok := v.(map[string]any)
	if !ok {
		p.Event("drop", "reason", "bad_frame:TypeError", "peer", l.Peer)
		return
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				name := "Exception"
				switch e := r.(type) {
				case *pyTypeError:
					name = "TypeError"
				case *pyOSError:
					name = e.name
				case error:
					if strings.Contains(e.Error(), "JSON") {
						name = "JSONDecodeError"
					}
				}
				p.Event("drop", "reason", "bad_frame:"+name, "peer", l.Peer)
			}
		}()
		p.onFrame(l, fr)
	}()
}

func (p *Proxy) onFrame(l *Link, fr map[string]any) {
	l.touchRx()
	op := fr["op"]
	p.Event("link_rx", "peer", l.Peer, "op", op, "msg_id", fr["msg_id"])
	if !pyjson.EqInt(fr["v"], V) {
		return
	}
	ops, _ := op.(string)
	switch ops {
	case "announce", "withdraw":
		p.onAnnounce(l, fr, ops)
		return
	case "msg":
		func() {
			mk := &msgMarks{}
			defer func() {
				if r := recover(); r != nil {
					if e, ok := r.(*pyOSError); ok { // #3183: this cell's own fault, not the frame's: never bad_frame
						p.localMsgError(l, fr, mk, e)
						return
					}
					p.releaseID(fr, mk) // #3183: not delivered: a resend is not a duplicate
					// never bad_frame once handed or held
					if !mk.handed && !inList(mk.step, msgStepsMaybeHanded) {
						p.badMsg(l, fr)
					}
					panic(r)
				}
			}()
			p.onMsg(l, fr, mk)
		}()
		return
	case "rcpt":
		p.onRcpt(l, fr)
		return
	case "nack":
		p.onNack(l, fr)
		return
	case "peer_notice":
		p.onPeerNotice(l, fr)
		return
	}
	if inList(ops, ReservedOps) {
		l.Send(pyjson.Obj{{"v", V}, {"op", "nack"}, {"reason", "unsupported"}, {"msg_id", fr["msg_id"]}, {"ref_op", ops}})
	}
}

func (p *Proxy) onNack(l *Link, fr map[string]any) {
	mid := fr["msg_id"]
	reason, _ := fr["reason"].(string)
	reason = peerReason(reason, "unknown") // #2992, #3041: a peer can't send this cell's own-send reasons
	ready := reason == "offline" && fr["detail"] == "not_ready"
	mids, midOK := mid.(string)
	kv := []any{"peer", l.Peer, "reason", reason, "msg_id", nil}
	if midOK {
		kv[5] = mids
	}
	if ready {
		kv = append(kv, "detail", "not_ready")
	}
	p.Event("nack_rx", kv...)
	p.mu.Lock()
	var hit *outboxEnt
	paced, late, drained := false, false, false
	if midOK {
		// the receiver's rate limit refuses BEFORE handover (one after it is a `rcpt`): a message from the queue is
		// queued again like a not-ready one, never dropped (spec §28.10). A live send's stays final
		if reason == "rate_limited" {
			c, ok := p.sentCopy.Get(mids)
			paced = p.drainWaits[mids] != nil || ok && c.queued
		}
		if h, ok := p.outbox.Get(mids); ok && h.peer == l.Peer {
			p.outbox.Pop(mids)
			hc := h
			hit = &hc
			if ready || paced {
				p.dstate.Pop(mids)
				_, late = p.swept.Pop(mids) // said "not confirmed" already: the requeue is a correction
				drained = p.drainAnswerLocked(mids, reason, late)
			} else {
				p.drainAnswerLocked(mids, "refused", false)
			}
		}
	}
	p.mu.Unlock()
	if hit != nil {
		ev := []any{"peer", l.Peer, "msg_id", mids}
		if paced {
			ev = append(ev, "reason", reason)
		}
		if drained { // the drain holds it and queues it again
			p.Event("drain_requeued", ev...)
			return
		}
		if (ready || paced) && p.requeueSent(mids, late, false, false, paced) {
			p.Event("sent_requeued", ev...)
			return
		}
		p.dropCopy(mids)
		p.metrics.recordEvent("drop")
		p.notifySender(hit.target, reason, mids, false, true)
		return
	}
	if !p.lateFinal(l, mid, "", "", reason, ready || paced, paced) {
		var m any
		if midOK {
			m = mids
		}
		p.Event("nack_ignored", "peer", l.Peer, "msg_id", m)
	}
}

// releaseID is _release_id: a message that failed before hand-over gives its id back, but only the one THIS frame
// took: an id an earlier delivery took is never un-seen.
func (p *Proxy) releaseID(fr map[string]any, mk *msgMarks) {
	if mk.handed || inList(mk.step, msgStepsMaybeHanded) || !mk.taken {
		return
	}
	mk.taken = false
	mk.uncount()
	if mid, ok := fr["msg_id"].(string); ok {
		p.dedup.Remove(mid)
	}
}

// localMsgError is _local_msg_error (#3183): a local error while this cell took a peer's message. Before hand-over its
// id is given back and the sender hears `offline` `not_ready` (§8.2a step 9): it sends it again, and a fault that
// lasts ends as `expired` at the sender. A copy of an id an earlier delivery took (an error before the duplicate
// check) is the duplicate it is: its latest receipt replayed, never not_ready. Once it may be with the harness,
// nothing is answered and the id stays taken. Logged last, with its class, errno and step.
func (p *Proxy) localMsgError(l *Link, fr map[string]any, mk *msgMarks, e *pyOSError) {
	step := mk.step
	if step == "" {
		step = "checks"
	}
	handed := mk.handed || inList(step, msgStepsMaybeHanded)
	dup := false
	if !handed {
		p.releaseID(fr, mk)
		mids, isStr := fr["msg_id"].(string)
		dup = step == "checks" && isStr && p.dedup.Has(mids)
		if mid := echoStr(fr["msg_id"]); mid != "" {
			func() {
				defer func() {
					if r := recover(); r != nil { // one failed answer never kills the link
						p.Event("msg_local_error_unanswered", "peer", l.Peer, "error", "Exception")
					}
				}()
				if dup {
					p.Event("drop", "reason", "duplicate", "msg_id", mid)
					if pyjson.IsTrue(fr["rcpt"]) {
						p.replayRcptFor(l, mid)
					}
				} else {
					p.msgNack(l, mid, "offline", "not_ready")
				}
			}()
		}
	}
	var errno any
	if e.errno >= 0 {
		errno = e.errno
	}
	kv := []any{"peer", l.Peer, "msg_id", echoID(fr["msg_id"]), "error", e.name, "errno", errno, "step", step}
	if handed {
		kv = append(kv, "handed", true)
	}
	if dup {
		kv = append(kv, "duplicate", true)
	}
	p.Event("msg_local_error", kv...)
}

// msgNack is _msg_nack: on_msg's refusal of message mid before hand-over, logged, answered on its link, and a result
// of the pair.
func (p *Proxy) msgNack(l *Link, mid, reason, detail string) {
	p.Event("drop", "reason", reason, "msg_id", mid, "peer", l.Peer)
	f := pyjson.Obj{{"v", V}, {"op", "nack"}, {"reason", reason}, {"msg_id", mid}}
	if detail != "" {
		f = append(f, pyjson.KV{K: "detail", V: detail})
	}
	l.Send(f)
	var known any
	if l.Entry != nil && NameRe.MatchString(l.Entry.Name) {
		known = l.Entry.Name
	}
	p.outcome("in", known, l.Peer, echoID(mid), "refused", reason)
}

func (p *Proxy) badMsg(l *Link, fr map[string]any) {
	mid := echoStr(fr["msg_id"])
	if mid == "" {
		return
	}
	name := "?"
	if src, ok := fr["from"].(map[string]any); ok {
		if s, ok := src["name"].(string); ok && NameRe.MatchString(s) {
			name = s
		}
	}
	if pyjson.IsTrue(fr["rcpt"]) {
		p.sendRcpt(&rcptEnt{mid: mid, link: l, name: name, t: mono(), said: map[string]bool{}}, "dropped", "bad_frame")
	} else {
		l.Send(pyjson.Obj{{"v", V}, {"op", "nack"}, {"reason", "bad_frame"}, {"msg_id", mid}})
	}
}

// annKey is the (aid, slot, launch, epoch, seq, op) key of an announcement already seen.
func annKey(aid, slot, launch string, epoch any, seq int64, op string) string {
	return fmt.Sprintf("%s|%s|%s|%s|%d|%s", aid, slot, launch, pyjson.Canonical(epoch), seq, op)
}

func (p *Proxy) onAnnounce(l *Link, fr map[string]any, op string) { p.takeAnnounce(l, fr, op, false) }

// takeAnnounce is on_announce. again: one that was kept (keepWaitingLocked), so it was seen before.
func (p *Proxy) takeAnnounce(l *Link, fr map[string]any, op string, again bool) {
	blob, ok := fr["ann"].(string)
	if !ok {
		panic(&pyTypeError{"announcement blob is not a string"})
	}
	v, err := pyjson.Loads([]byte(blob))
	if err != nil {
		panic(fmt.Errorf("bad JSON announcement"))
	}
	ann, ok := v.(map[string]any)
	if !ok || ann["kind"] != op {
		panic(&pyTypeError{"bad announcement"})
	}
	name, ok1 := ann["name"].(string)
	aid, ok2 := ann["aid"].(string)
	origin, ok3 := ann["origin_proxy"].(string)
	slot, ok4 := ann["slot"].(string)
	launch, ok5 := ann["launch"].(string)
	seq, ok6 := pyjson.IntOrBool(ann["seq"])
	epoch := ann["epoch"]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		panic(&pyTypeError{"bad announcement fields"})
	}
	key := annKey(aid, slot, launch, epoch, seq, op)
	p.mu.Lock()
	_, seen := p.seenAnn.Get(key)
	p.mu.Unlock()
	if seen && !again {
		return
	}
	if origin != l.Peer {
		p.Event("ann_refused", "name", name, "reason", "relayed", "origin", origin, "via", l.Peer)
		return
	}
	if !NameRe.MatchString(name) || origin == p.ID || name == p.Agent || aid == p.Aid {
		p.Event("ann_refused", "name", name, "reason", "bad_name_or_self")
		return
	}
	if !p.homeOK(l, name, aid) {
		p.Event("ann_refused", "name", name, "reason", "wrong_home", "origin", origin)
		return
	}
	type restartedEnt struct {
		mid string
		st  *dstate
	}
	var restarted []restartedEnt
	var replaced [][]any
	var beside, lost *Link // hushed after the lock: a mesh link that waits because of this local one; one that lost the name
	saidLost, withdrawn := false, false
	defer p.takeWaiting(name)
	refused, stop := func() ([]any, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if l.Mesh { // this one is newer than one that waits
			delete(p.ways.waits, waitKey{name, l.Peer})
		} else if op == "announce" {
			l.meshCell = [2]string{}
			if mc, ok := ann["mesh_cell"].(map[string]any); ok {
				id, ok1 := mc["id"].(string)
				ma, ok2 := mc["aid"].(string)
				if ok1 && ok2 {
					l.meshCell = [2]string{id, ma}
				}
			}
		}
		var local localWay
		p.seenAnn.Set(key, true)
		for p.seenAnn.Len() > 4096 {
			p.seenAnn.PopFront()
		}
		cur := p.routes[aid]
		if op == "withdraw" {
			if cur != nil && cur.Origin == origin {
				if s, ok := cur.Slots[slot]; ok && s.Launch == launch {
					delete(cur.Slots, slot)
					if len(cur.Slots) == 0 {
						delete(p.byName, cur.Name)
						delete(p.routes, aid)
					}
				}
			}
			withdrawn = true
			return nil, false
		}
		oldAid, has := p.byName[name]
		if !has {
			oldAid = aid
		}
		if oldAid != aid {
			old := p.routes[oldAid]
			if !p.routeStaleLocked(old, l) {
				if sameCell(l, old.Link) { // the same cell: what it sends here before it knows counts
					old.local = localWay{l, aid, launch}
				} else if l.Mesh && !old.Link.Mesh {
					p.keepWaitingLocked(name, l, fr)
					beside = old.Link
				}
				return []any{"name", name, "reason", "name_conflict"}, true
			}
			oldName := name
			if old != nil {
				oldName = old.Name
				if was := old.Link; was != nil && was.Alive() && was.Mesh != l.Mesh {
					if sameCell(was, l) {
						local = localWay{was, oldAid, old.Slots[old.firstSlot()].Launch}
					} else if was.Mesh { // not known to be this cell: the one on this computer counts
						lost = was
						if old.ann != nil {
							p.keepWaitingLocked(name, was, old.ann)
						}
						m := p.mirrors[name]
						saidLost = m != nil && m.Aid == oldAid // the session has seen that one under this name
					}
				}
			}
			delete(p.routes, oldAid)
			delete(p.byName, oldName)
			delete(p.byName, name)
			replaced = append(replaced, []any{"name", name, "reason", "name_reused", "origin", origin})
		}
		if cur != nil && cur.Origin != origin {
			if !p.routeStaleLocked(cur, l) {
				return []any{"name", name, "reason", "second_origin", "origin", origin}, true
			}
			delete(p.routes, aid)
			delete(p.byName, cur.Name)
			replaced = append(replaced, []any{"name", name, "reason", "new_origin", "origin", origin})
			cur = nil
		}
		if cur != nil {
			if have, ok := cur.Slots[slot]; ok && seq <= have.Seq {
				return nil, true
			}
		}
		if cur == nil {
			cur = &Route{Name: name, Origin: origin, Slots: map[string]Slot{}}
			p.routes[aid] = cur
		}
		p.dstate.Each(func(m string, st *dstate) {
			if st.state == "held" && st.peer == origin && st.launch != "" && st.aid == aid && st.slot == slot &&
				st.launch != launch {
				restarted = append(restarted, restartedEnt{m, st})
			}
		})
		for _, r := range restarted {
			p.dstate.Pop(r.mid)
		}
		cur.Slots[slot] = Slot{Launch: launch, Seq: seq, Epoch: epoch}
		cur.Link = l
		if l.Mesh {
			cur.ann = fr
		}
		if local.link != nil {
			cur.local = local
		}
		cur.Caps = map[string]bool{}
		if caps, ok := ann["caps"].([]any); ok {
			if len(caps) > 16 {
				caps = caps[:16]
			}
			for _, c := range caps {
				if s, ok := c.(string); ok && (inList(s, ProxyCaps) || s == DupRcptCap || s == PullOnlyCap) {
					cur.Caps[s] = true
				}
			}
		}
		p.byName[name] = aid
		if !l.Mesh {
			p.hereLocked(aid, l)
		}
		p.rememberCellLocked(name, aid, l)
		return nil, false
	}()
	for _, r := range replaced {
		p.Event("route_replaced", r...)
	}
	if beside != nil {
		p.hush(name, l, beside)
	}
	if lost != nil {
		p.hush(name, lost, l)
	}
	if saidLost {
		p.sayFrom(name, NoticePrefix+p.deliveryText("name_local", name, nil), "namelocal-"+ULID(), deliveryShort("name_local", name, "", 0))
	}
	if refused != nil {
		p.Event("ann_refused", refused...)
		return
	}
	if stop {
		return
	}
	for _, r := range restarted {
		p.outcome("out", r.st.to, r.st.peer, r.mid, "untracked", "held_restarted")
		p.nativeForget(r.mid)
		p.sayFrom(r.st.to, NoticePrefix+RcptText(r.st.to, "held_restarted", "")+"\n[a4sx msg "+Marker(r.mid)+"]",
			"heldrst-"+r.mid, rcptShort(r.st.to, "held_restarted", ""))
	}
	if withdrawn {
		p.Event("withdrawn", "name", name, "launch", launch)
	} else {
		p.Event("route", "name", name, "origin", origin, "launch", launch, "seq", seq, "slot", slot, "via", l.Peer)
		p.drainSoon(name)
	}
	p.RequestSync()
}

// routeStaleLocked is _route_stale (p.mu held): a route a new announcement may replace. A live local one and a live mesh one:
// the mesh one counts when both are known to be the same cell, else the local one, whichever came first (the registry's
// list says nothing about a cell of this computer).
func (p *Proxy) routeStaleLocked(rt *Route, newLink *Link) bool {
	if rt == nil {
		return true
	}
	lk := rt.Link
	if lk == nil || !lk.Alive() || p.links[rt.Origin] != lk {
		return true
	}
	if newLink != nil && newLink.Mesh != lk.Mesh {
		if newLink.Mesh {
			return sameCell(lk, newLink)
		}
		return !sameCell(newLink, lk)
	}
	if newLink != nil && newLink.Mesh && p.mesh != nil && p.mesh.PeerCount() > 0 {
		return !p.mesh.HasPeer(rt.Origin) && p.mesh.HasPeer(newLink.Peer)
	}
	return false
}

// onMsg is on_msg: a peer message, checked, then delivered from its sender's mirror (or held for the agent host).
func (p *Proxy) onMsg(l *Link, fr map[string]any, mk *msgMarks) {
	midAny, src, dst, hop := fr["msg_id"], fr["from"], fr["to"], fr["hop"]
	mid, ok1 := midAny.(string)
	srcM, ok2 := src.(map[string]any)
	dstM, ok3 := dst.(map[string]any)
	if !ok1 || !ok2 || !ok3 {
		panic(&pyTypeError{"bad msg fields"})
	}
	nack := func(reason, detail string) {
		p.msgNack(l, mid, reason, detail)
	}
	unsee := func() { // #3183: given back here: an error after this never gives it back a second time
		mk.taken = false
		mk.uncount()
		p.dedup.Remove(mid)
	}
	hm, isMap := hop.(map[string]any)
	path, _ := hm["path"].([]any)
	pathOK := len(path) == 1 && path[0] == l.Peer
	if !isMap || !pyjson.EqInt(hm["count"], 1) || !pathOK || fr["origin_proxy"] != l.Peer {
		nack("multi_hop", "")
		return
	}
	nameV, present := srcM["name"]
	if !present {
		nameV = ""
	}
	name, isStr := nameV.(string)
	if !isStr || !p.homeOK(l, name, srcM["aid"]) {
		nack("wrong_link", "")
		return
	}
	srcAid, _ := srcM["aid"].(string)
	p.mu.Lock()
	rt := p.routes[srcAid]
	rtOK := rt != nil && rt.Name == name && rt.Origin == l.Peer
	sender := Who{Aid: p.byName[name], Name: name}
	if rt == nil && p.localBeforeLocked(l, name, srcM) {
		rtOK, sender.Aid = true, srcAid // judged by its local address, never by what the mesh allows it
	}
	p.mu.Unlock()
	if !rtOK {
		nack("unknown_sender", "")
		return
	}
	myAid, _ := p.meFor(l)
	if d, ok := dstM["aid"].(string); !ok || d != myAid {
		nack("gone", "")
		return
	}
	bodyV, present := fr["body"]
	if !present {
		bodyV = ""
	}
	body, isStr := bodyV.(string)
	if !isStr || strings.Contains(body, EnvTag) || utf8.RuneCountInString(body) > MaxBody {
		nack("bad_body", "")
		return
	}
	if !l.Take() {
		nack("rate_limited", "")
		return
	}
	mk.step = "dedup"
	if !p.dedup.Add(mid) {
		p.Event("drop", "reason", "duplicate", "msg_id", mid)
		if pyjson.IsTrue(fr["rcpt"]) && echoStr(mid) != "" {
			p.replayRcptFor(l, mid)
		}
		return
	}
	mk.taken, mk.step = true, "gate" // #3183: this frame took the id: a local error before hand-over gives it back
	if expMs, hasExp := p.msgExpiry(l, fr); hasExp && float64(nowMs()) > float64(expMs)+DeliverySkewS*1000 {
		p.Event("drop", "reason", "expired", "msg_id", mid, "peer", l.Peer)
		if pyjson.IsTrue(fr["rcpt"]) && echoStr(mid) != "" {
			p.sendRcpt(&rcptEnt{mid: mid, link: l, name: name, t: mono(), said: map[string]bool{}}, "expired", "ttl")
			return
		}
		nack("expired", "")
		return
	}
	p.flows.Poll(false)
	gm := p.grantsMesh(srcAid)
	refuse := func(why string) {
		p.Event("drop", "reason", why, "msg_id", mid, "peer", l.Peer)
		if l.Mesh && l.MeshLink != nil {
			l.MeshLink.SendT(map[string]any{"t": "notice", "code": "gate_refused", "msg_id": mid, "reason": why})
		} else {
			nack("denied", "")
		}
		var known any
		if l.Entry != nil && NameRe.MatchString(l.Entry.Name) {
			known = l.Entry.Name
		}
		p.outcome("in", known, l.Peer, echoID(mid), "refused", why)
	}
	if gm != nil {
		me := Who{Aid: myAid, Name: p.Agent}
		srcWho := Who{Aid: srcAid, Name: name}
		var refuseWhy string
		if p.flows.Denied(srcWho, me) {
			refuseWhy = "local_deny"
		} else {
			refuseWhy = p.grantsMayReceive(gm, l, fr, nil)
		}
		if refuseWhy != "" {
			refuse(refuseWhy)
			return
		}
	} else if !p.maySendWho(sender, p.Agent, false) {
		nack("denied", "")
		return
	}
	hh := p.hostHold
	if hh != nil {
		if why := hh.Refusal(); why != "" { // full, or no host to release it: refused before any budget is used
			unsee()
			ev := "host_hold_closed"
			if why == "rate_limited" {
				ev = "host_hold_full"
			}
			p.Event(ev, "peer", l.Peer, "msg_id", mid)
			nack(why, "")
			return
		}
	}
	if p.Harness() == nil { // it waits at its sender and comes again: that costs no budget and no reply slot. Looked at
		unsee() // once more below, right before the hand-over
		nack("offline", "not_ready")
		return
	}
	if !p.inbound.Take() {
		unsee()
		p.Event("rate_limited_total", "peer", l.Peer, "msg_id", mid)
		nack("rate_limited", "")
		return
	}
	if gm != nil { // counts a reply, or notes the conversation of a message
		if why := p.grantsMayReceive(gm, l, fr, mk); why != "" {
			unsee()
			refuse(why)
			return
		}
	} else if giveBack, ok := p.takeSendWho(sender, p.Agent); ok {
		mk.giveBack = giveBack
	} else {
		unsee()
		nack("denied", "")
		return
	}
	if p.Harness() == nil {
		unsee()
		nack("offline", "not_ready")
		return
	}
	mode := "prompting" // #2872 piece 2 (H9): no sender's bypass claim (`perm`) is trusted any more
	where := senderWhere(l)
	sep := ""
	if where != "" {
		sep = ", a " + where
	}
	// RelayedText's second field is sender_where (Python on_msg: ", a mesh peer on ... host" or empty for an island peer).
	text := fmt.Sprintf(RelayedText, name, sep, body, Marker(mid))
	if hh != nil { // held here; its mirror is made only when the host delivers exactly this one
		// #3183: the step is `hold` only once the message is stored (an error before it is refused not_ready)
		if why := hh.Hold(l, fr, name, mid, mode, text, where, func() { mk.step = "hold" }); why != "" {
			unsee()
			nack(why, "")
			return
		}
		mk.handed = true
		return
	}
	mirrorSock := ""
	if p.usesMirrors() {
		mk.step = "mirror"
		m := p.EnsureMirror(name)
		if m == nil {
			unsee()
			nack("offline", "not_ready")
			return
		}
		mirrorSock = m.Sock
	}
	var ent *rcptEnt
	nid := ccproto.UUID4()
	if pyjson.IsTrue(fr["rcpt"]) && echoStr(mid) != "" {
		ent = &rcptEnt{mid: mid, link: l, name: name, t: mono(), said: map[string]bool{}}
		_, ent.cause = p.predictHold(mode) // #2438: the hint's cause, whichever `held` comes first
		p.trackNativeIn(nid, ent)
	}
	mk.handed, mk.step = true, "deliver"
	info := &deliverInfo{}
	if p.Deliver(senderLabel(name, l), mirrorSock, mode, text, mid, deliverOpts{nativeID: nid, info: info}) {
		p.openWindow(name, p.Agent)
		if ent != nil {
			status, cause := p.predictHold(mode)
			if status == "inbox" && cause == "" && (info.PullOnly || p.isPullOnly()) {
				cause = PullOnlyCap
			}
			p.sendRcpt(ent, status, cause)
		} else {
			p.outcome("in", name, l.Peer, mid, "inbox", "")
		}
	} else if info.Uncertain {
		p.Event("deliver_uncertain", "msg_id", mid, "peer", l.Peer)
		p.openWindow(name, p.Agent)
		if ent != nil && !info.NoRcpt {
			p.sendRcpt(ent, "inbox", "uncertain")
		} else {
			if info.NoRcpt {
				p.mu.Lock()
				p.nativeIn.Pop(nid)
				p.mu.Unlock()
			}
			p.outcome("in", name, l.Peer, mid, "unconfirmed", "uncertain")
		}
	} else if info.Nack != "" { // claude-attach D-B (§41.I.2.5): the session's own setting refuses or holds it
		p.mu.Lock()
		p.nativeIn.Pop(nid)
		p.mu.Unlock()
		unsee()
		nack(info.Nack, "")
	} else if info.Drop != "" { // agy-attach: durable store full / per-sender quota -> final dropped receipt
		p.mu.Lock()
		p.nativeIn.Pop(nid)
		p.mu.Unlock()
		if ent != nil {
			p.sendRcpt(ent, "dropped", info.Drop)
		} else {
			unsee()
			nack("rate_limited", "")
		}
	} else if info.BadFrame { // agy-attach (§41.J.3): an unstorable msg_id
		p.mu.Lock()
		p.nativeIn.Pop(nid)
		p.mu.Unlock()
		unsee()
		p.badMsg(l, fr)
	} else {
		p.mu.Lock()
		p.nativeIn.Pop(nid)
		p.mu.Unlock()
		unsee()
		nack("offline", "not_ready")
	}
	if p.usesMirrors() && !p.WantMirror(name) {
		p.DropMirror(name)
	}
}

// trackNativeIn keeps a receipt entry for Claude Code's later news (native_in, at most RcptTrackMax); an evicted one
// is logged with the peer it came from, read under p.mu (a receipt replay, replayOneRcpt, moves ent.link).
func (p *Proxy) trackNativeIn(nid string, ent *rcptEnt) {
	var evicted [][2]string
	p.mu.Lock()
	p.nativeIn.Set(nid, ent)
	for p.nativeIn.Len() > RcptTrackMax {
		_, old, _ := p.nativeIn.PopFront()
		evicted = append(evicted, [2]string{old.mid, old.link.Peer})
	}
	p.mu.Unlock()
	for _, old := range evicted {
		p.Event("rcpt_untracked", "msg_id", old[0], "peer", old[1])
	}
}

// sendRcpt is send_rcpt: one receipt to the link a message came in on; each status at most once, nothing after a
// final one, an `inbox` never after a `held`.
func (p *Proxy) sendRcpt(ent *rcptEnt, status, detail string) bool {
	p.mu.Lock()
	said := ent.said
	if said[status] || len(said) >= RcptPerMsg || anyFinal(said) || (status == "inbox" && said["held"]) {
		p.mu.Unlock()
		return false
	}
	said[status] = true
	came := ent.link // under p.mu: a receipt replay (replayOneRcpt) moves it, also from the host hold's goroutine
	p.mu.Unlock()
	fr := pyjson.Obj{{"v", V}, {"op", "rcpt"}, {"msg_id", ent.mid}, {"status", status}}
	det := ""
	if inList(detail, RcptDetails) {
		fr = append(fr, pyjson.KV{K: "detail", V: detail})
		det = detail
	}
	link := came
	if !link.Alive() {
		p.mu.Lock()
		cur := p.links[link.Peer]
		p.mu.Unlock()
		if cur != nil && cur.Alive() {
			link = cur
		}
	}
	ok := link.Send(fr)
	p.mu.Lock()
	ent.last = &[2]string{status, det}
	if ok {
		ent.sentOn = link
	} else {
		ent.sentOn = nil
	}
	p.mu.Unlock()
	reason := detail
	if !ok {
		reason = "rcpt_unsent"
	}
	p.outcome("in", ent.name, came.Peer, ent.mid, status, reason)
	return ok
}

func anyFinal(said map[string]bool) bool {
	for s := range said {
		if RcptFinal(s) {
			return true
		}
	}
	return false
}

// onRcpt is on_rcpt: a receipt from the link a message of ours went out on.
func (p *Proxy) onRcpt(l *Link, fr map[string]any) {
	midAny, statusAny, detailAny := fr["msg_id"], fr["status"], fr["detail"]
	mid, ok := midAny.(string)
	status, _ := statusAny.(string)
	if !ok || !inList(status, RcptStatuses) {
		p.Event("rcpt_ignored", "peer", l.Peer, "why", "bad")
		return
	}
	detail, _ := detailAny.(string)
	plain := detailAny == nil // a newer a4sx may send a detail this one doesn't know: then it isn't plainly delivered
	if !inList(detail, RcptDetails) {
		detail = ""
	}
	var st *dstate
	repeat := false
	p.mu.Lock()
	if s, ok := p.dstate.Get(mid); ok && s.peer == l.Peer {
		if s.said[status] || len(s.said) >= RcptPerMsg || (status == "inbox" && s.state != "sent") {
			repeat = true
		} else {
			s.said[status] = true
			s.state = status
			s.t = mono()
			if RcptFinal(status) {
				p.dstate.Pop(mid)
				if c, ok := p.sentCopy.Pop(mid); ok {
					p.sentCopyBytes -= c.size
				}
			}
			p.outbox.Pop(mid)
			p.drainAnswerLocked(mid, "", false) // a drained message's next one may go
			st = s
		}
	}
	p.mu.Unlock()
	if st == nil && !repeat {
		if p.lateFinal(l, mid, status, detail, "", false, false) {
			return
		}
		p.Event("rcpt_ignored", "peer", l.Peer, "msg_id", echoID(mid), "why", "unknown")
		return
	}
	if repeat {
		p.Event("rcpt_ignored", "peer", l.Peer, "msg_id", mid, "why", "repeat")
		return
	}
	p.outcome("out", st.to, l.Peer, mid, status, detail)
	var text string
	short := rcptShort(st.to, status, detail)
	answeredSync := false
	switch {
	case status == "expired" && detail == "ttl":
		text, short = p.deliveryLate(st.to, st.ttl), deliveryShort("late", st.to, "", 0)
		fullText := NoticePrefix + text + "\n[a4sx msg " + Marker(mid) + "]"
		if p.answerNotice(mid, fullText, true) {
			answeredSync = true
			text = ""
		} else {
			p.recordSendRefusal(mid, st.to, "expired", fullText)
			p.metrics.recordEvent("drop")
		}
		p.nativeReceipt(st.to, mid, "dropped", "")
	case status == "inbox" && detail == "uncertain":
		text = pyFormat(RcptTexts["inbox_uncertain"], map[string]string{"p": st.to})
		if p.answerNotice(mid, NoticePrefix+text+"\n[a4sx msg "+Marker(mid)+"]", false) {
			answeredSync = true
			text = ""
		}
	case status == "inbox" && detail == PullOnlyCap:
		realText := RcptText(st.to, status, detail)
		if p.answerNotice(mid, NoticePrefix+realText, false) {
			p.mu.Lock()
			if p.syncPullNoticed != nil {
				p.syncPullNoticed.Pop(mid)
			}
			p.mu.Unlock()
			answeredSync = true
		} else {
			p.mu.Lock()
			syncDone := false
			if p.syncPullNoticed != nil {
				_, syncDone = p.syncPullNoticed.Pop(mid)
			}
			if !syncDone {
				if p.pullNoticedPeers == nil {
					p.pullNoticedPeers = map[string]bool{}
				}
				if !p.pullNoticedPeers[st.to] {
					p.pullNoticedPeers[st.to] = true
					text = realText
				}
			}
			p.mu.Unlock()
		}
	default:
		text = RcptText(st.to, status, detail)
		if status == "inbox" {
			if plain {
				p.answerDelivered(mid)
			}
		} else if status == "held" {
			if text != "" && p.answerNotice(mid, NoticePrefix+text+"\n[a4sx msg "+Marker(mid)+"]", false) {
				answeredSync = true
				text = ""
			}
			p.nativeReceipt(st.to, mid, status, detail)
		} else if RcptFinal(status) && status != "released" {
			fullText := NoticePrefix + text + "\n[a4sx msg " + Marker(mid) + "]"
			if p.answerNotice(mid, fullText, true) {
				answeredSync = true
				text = ""
			} else {
				p.recordSendRefusal(mid, st.to, status, fullText)
				p.metrics.recordEvent("drop")
			}
			p.nativeReceipt(st.to, mid, status, detail)
		} else {
			p.nativeReceipt(st.to, mid, status, detail)
		}
	}
	if text != "" && !answeredSync {
		p.sayFrom(st.to, NoticePrefix+text+"\n[a4sx msg "+Marker(mid)+"]", "rcpt-"+status+"-"+mid, short)
	}
	if fn := p.testOnRcptDone; fn != nil {
		fn(mid, status, detail)
	}
}

func (p *Proxy) deliveryLate(peer string, ttl float64) string {
	t := ttl
	if t == 0 {
		t = DeliveryTTLDefaultS
	}
	return p.deliveryText("late", peer, map[string]string{"ttl": FmtDur(int(t))})
}

const (
	// PeerNoticeAnswerPending signals to a sender that the receiver cell read its message
	// and an answer is waiting for the receiver person's approval (op: "peer_notice").
	PeerNoticeAnswerPending = "answer_pending"
	// peerNoticeMaxCodeBytes caps the enum code string length on incoming peer_notice frames.
	peerNoticeMaxCodeBytes = 32
	// peerNoticePerPeerBurst / PerMin and GlobalBurst / GlobalPerMin bound incoming peer_notice frames.
	peerNoticePerPeerBurst  = 2
	peerNoticePerPeerPerMin = 10
	peerNoticeGlobalBurst   = 10
	peerNoticeGlobalPerMin  = 60
	// AnswerPendingNoticeFmt is the exact sender notice.
	AnswerPendingNoticeFmt = "«%s» has read your message. Its answer waits for its person's yes."
)

// peerNoticeAllowedLocked checks global and per-peer token buckets for incoming peer_notice frames (p.mu held).
func (p *Proxy) peerNoticeAllowedLocked(peer string) bool {
	if p.peerNoticeGlobalBucket == nil {
		p.peerNoticeGlobalBucket = NewBucket(peerNoticeGlobalBurst, peerNoticeGlobalPerMin)
	}
	if !p.peerNoticeGlobalBucket.Take() {
		return false
	}
	if p.peerNoticePeerBuckets == nil {
		p.peerNoticePeerBuckets = map[string]*Bucket{}
	}
	b := p.peerNoticePeerBuckets[peer]
	if b == nil {
		if len(p.peerNoticePeerBuckets) >= 256 {
			clear(p.peerNoticePeerBuckets)
		}
		b = NewBucket(peerNoticePerPeerBurst, peerNoticePerPeerPerMin)
		p.peerNoticePeerBuckets[peer] = b
	}
	return b.Take()
}

// onPeerNotice handles optional receiver-to-sender status notices (silently ignored by older proxies).
// Security invariants:
//   - Only fixed enum code "answer_pending" (<= 32 bytes) is accepted; unknown codes or any free text
//     are silently dropped without rendering or echoing untrusted values into logs.
//   - Enforces strict global and per-peer rate limits (per-peer burst 2, 10/min; global burst 10, 60/min).
//   - Requires mesh policy to allow the peer to write to us (never consumes a reply slot).
//   - Requires an existing matching outbound delivery on this exact link (at most once per msg_id).
//   - NEVER wakes or starts any agent or harness process.
func (p *Proxy) onPeerNotice(l *Link, fr map[string]any) {
	code, okCode := fr["code"].(string)
	if !okCode || len(code) > peerNoticeMaxCodeBytes || code != PeerNoticeAnswerPending {
		// Silently drop unknown codes without logging attacker-controlled strings.
		return
	}
	mid, okMid := fr["msg_id"].(string)
	if !okMid || !MsgIDRe.MatchString(mid) {
		return
	}
	// Never trust or render any free-text field (text/body/note/message) in peer_notice frames.
	var st *dstate
	var peerAid string
	p.mu.Lock()
	rateOK := p.peerNoticeAllowedLocked(l.Peer)
	if rateOK {
		if s, exists := p.dstate.Get(mid); exists && s.peer == l.Peer && !s.answerPendingNoticed {
			st = s
			peerAid = p.byName[s.to]
		}
	}
	p.mu.Unlock()
	if !rateOK || st == nil {
		return
	}
	// Check mesh policy: only a cell allowed by mesh policy to write to us may send peer_notice.
	p.flows.Poll(false)
	me := p.me()
	srcWho := Who{Aid: peerAid, Name: st.to}
	if p.flows.Denied(srcWho, me) {
		return
	}
	if gm := p.grantsMesh(peerAid); gm != nil {
		if l.Mesh && l.MeshLink != nil {
			// In grants mode, verify there is no local deny and peer is a known route we sent to.
			if peerAid == "" {
				return
			}
		}
	} else if !p.maySend(st.to, p.Agent, false) {
		return
	}
	// Atomically claim the one-time notice flag after policy passes.
	p.mu.Lock()
	s, exists := p.dstate.Get(mid)
	if !exists || s.peer != l.Peer || s.answerPendingNoticed {
		p.mu.Unlock()
		return
	}
	s.answerPendingNoticed = true
	p.mu.Unlock()

	p.Event("peer_notice_rx", "peer", l.Peer, "code", PeerNoticeAnswerPending, "msg_id", mid)
	text := fmt.Sprintf(AnswerPendingNoticeFmt, st.to)
	short := shortNotice("«{to}» read your message; answer waits for yes.", st.to, "", 0)
	p.sayFrom(st.to, NoticePrefix+text+"\n[a4sx msg "+Marker(mid)+"]", "answer-pending-"+mid, short)
}

// sendAnswerPendingNotice notifies the original sender of msgID over the authenticated link
// that this cell has read the message and its answer waits for its person's yes.
func (p *Proxy) sendAnswerPendingNotice(msgID, fromName, program string) bool {
	if p == nil || msgID == "" {
		return false
	}
	evName := "grok_answer_pending_notice"
	switch strings.TrimSpace(program) {
	case "codex":
		evName = "codex_answer_pending_notice"
	case "opencode":
		evName = "opencode_answer_pending_notice"
	}
	var link *Link
	p.mu.Lock()
	p.nativeIn.Each(func(_ string, e *rcptEnt) {
		if link != nil || e == nil || e.mid != msgID {
			return
		}
		if e.link != nil && e.link.Alive() {
			link = e.link
		} else if e.link != nil {
			if cur := p.links[e.link.Peer]; cur != nil && cur.Alive() {
				link = cur
			}
		}
	})
	if link == nil && fromName != "" {
		if aid, ok := p.byName[fromName]; ok {
			if rt, ok := p.routes[aid]; ok && rt != nil {
				if rt.Link != nil && rt.Link.Alive() {
					link = rt.Link
				} else if cur := p.links[rt.Origin]; cur != nil && cur.Alive() {
					link = cur
				}
			}
		}
	}
	p.mu.Unlock()
	if link == nil {
		p.Event(evName, "msg_id", msgID, "peer", fromName, "sent", false, "reason", "no_link")
		return false
	}
	ok := link.Send(pyjson.Obj{
		{"v", V},
		{"op", "peer_notice"},
		{"code", PeerNoticeAnswerPending},
		{"msg_id", msgID},
	})
	p.Event(evName, "msg_id", msgID, "peer", fromName, "sent", ok)
	return ok
}

// lateFinal is late_final: a final answer for a message this cell had already reported as "not confirmed". ready: a
// refusal before hand-over that is sent again (paced: the receiver's rate limit).
func (p *Proxy) lateFinal(l *Link, midAny any, status, detail, reason string, ready, paced bool) bool {
	mid, ok := midAny.(string)
	if !ok {
		return false
	}
	p.mu.Lock()
	sw, ok := p.swept.Get(mid)
	if !ok || sw.peer != l.Peer {
		p.mu.Unlock()
		return false
	}
	p.swept.Pop(mid)
	p.outbox.Pop(mid)
	why := reason
	if reason != "" && !ready {
		why = "refused"
	}
	drained := p.drainAnswerLocked(mid, why, true)
	p.mu.Unlock()
	if drained { // the drain holds it and queues it again
		p.Event("drain_requeued", "peer", l.Peer, "msg_id", mid)
		return true
	}
	if ready && p.requeueSent(mid, true, false, false, paced) {
		return true
	}
	p.dropCopy(mid)
	to := sw.to
	var text string
	switch {
	case reason != "":
		p.outcome("out", to, l.Peer, mid, "refused", reason)
		why, ok := NoticeReasons[reason]
		if !ok {
			why = "unknown"
		}
		text = pyFormat(RcptTexts["late_refused"], map[string]string{"p": to, "why": why})
		st := "refused"
		if inList(reason, NativeDroppedReasons) {
			st = "dropped"
		}
		det := ""
		if reason == "rate_limited" {
			det = "rate_limit"
		}
		p.nativeReceipt(to, mid, st, det)
	case status == "inbox" || status == "released":
		p.outcome("out", to, l.Peer, mid, status, "late")
		key := "late_arrived"
		if status == "inbox" && detail == "uncertain" {
			key = "inbox_uncertain"
		}
		text = pyFormat(RcptTexts[key], map[string]string{"p": to})
		if status == "inbox" {
			p.mu.Lock()
			p.dstate.Set(mid, &dstate{to: to, peer: l.Peer, link: l, t: mono(), state: "inbox", caps: true,
				said: map[string]bool{"inbox": true}, wait: RcptWaitS})
			p.mu.Unlock()
		} else {
			p.nativeReceipt(to, mid, "released", "")
		}
	case status == "held":
		p.mu.Lock()
		p.dstate.Set(mid, &dstate{to: to, peer: l.Peer, link: l, t: mono(), state: "held", caps: true,
			said: map[string]bool{"held": true}, wait: RcptWaitS})
		p.mu.Unlock()
		p.outcome("out", to, l.Peer, mid, "held", detail)
		text = pyFormat(RcptTexts["late_held"], map[string]string{"p": to, "held": RcptText(to, "held", detail)})
		p.nativeReceipt(to, mid, "held", "")
	case RcptFinal(status):
		p.outcome("out", to, l.Peer, mid, status, detail)
		var why string
		if status == "expired" && detail == "ttl" {
			why = NoticeReasons["expired"]
		} else if w, ok := LateWhy[status]; ok {
			why = pyFormat(w, map[string]string{"p": to})
		} else {
			why = "unknown"
		}
		text = pyFormat(RcptTexts["late_refused"], map[string]string{"p": to, "why": why})
		st := status
		if detail == "ttl" {
			st = "dropped"
		}
		p.nativeReceipt(to, mid, st, detail)
	default:
		return true
	}
	what := status
	if what == "" {
		what = reason
	}
	form := "arrived"
	switch {
	case reason != "" || (RcptFinal(status) && status != "released"):
		form = "not_delivered"
	case status == "held":
		form = "held"
	case detail == "uncertain":
		form = "" // it most likely arrived: no short form says that
	}
	fullLate := NoticePrefix + text + "\n[a4sx msg " + Marker(mid) + "]"
	if form == "not_delivered" {
		p.recordSendRefusal(mid, to, what, fullLate)
		p.metrics.recordEvent("drop")
	}
	p.sayFrom(to, fullLate, "late-"+what+"-"+mid, shortNotice(form, to, "", 0))
	return true
}

func (p *Proxy) sweptAddLocked(mid string, st *dstate) {
	p.swept.Pop(mid)
	p.swept.Set(mid, sweptEnt{st.to, st.peer, mono()})
	for p.swept.Len() > SweptKeepMax {
		p.swept.PopFront()
	}
}

// sweepLink is sweep_link: the link is gone; every message that went out on it unconfirmed is "lost with the
// link", and its sender is told right away, unless the pair is still linked over another live link and the peer
// lists DupRcptCap: then it goes again over that link, quietly (#2434, spec §28.8 "Reconnect races"). `dropped`
// holds the routes that went with the closed link (name -> route): the peer's announcement on the link that
// stays may still be on its way.
func (p *Proxy) sweepLink(l *Link, dropped map[string]*Route) {
	now := mono()
	type lostEnt struct {
		mid string
		st  *dstate
	}
	var lost []lostEnt
	p.mu.Lock()
	p.dstate.Each(func(mid string, st *dstate) {
		if st.link == l && st.state != "held" && st.state != "inbox" {
			lost = append(lost, lostEnt{mid, st})
		}
	})
	for _, x := range lost {
		if x.st.state == "sent" && x.st.caps {
			p.sweptAddLocked(x.mid, x.st)
		} else if x.st.state == "sent" && now-x.st.t < RcptWaitS {
			p.unconfGone.Pop(x.st.peer)
			p.unconfGone.Set(x.st.peer, now)
			for p.unconfGone.Len() > RcptTrackMax {
				p.unconfGone.PopFront()
			}
		}
		p.dstate.Pop(x.mid)
		p.outbox.Pop(x.mid)
	}
	cur := p.links[l.Peer]
	p.mu.Unlock()
	other := cur != nil && cur != l && cur.Alive()
	resendOnDrop := !other && !p.stopping.Load() && resendUnconfirmedEnabled()
	for _, x := range lost {
		if x.st.state != "sent" || !x.st.caps {
			continue // confirmed already (inbox), or an older peer the sender was told about
		}
		markResent := resendOnDrop && !x.st.resentOnce
		if (other || markResent) && p.raceResendable(x.st, dropped) &&
			(p.raceToDrainOpt(x.mid, markResent) || p.requeueSentOpt(x.mid, false, true, true, false, markResent)) {
			// #2434: the pair is still connected over another link (reconnect race), or
			// A4SX_RESEND_UNCONFIRMED isn't switched off and this message has not been resent on link-drop yet:
			// the message goes again quietly, first in sending order. The receiver drops a copy it already has
			// and answers it with its latest receipt (onMsg's duplicate branch, replayRcptFor). Its peer is
			// kept, so that an expiry keeps the "lost" notice's promise of a correction; never reported lost,
			// so a late receipt is no "correction".
			p.mu.Lock()
			if p.racePeers == nil {
				p.racePeers = NewOMap[string, [2]string]()
			}
			p.racePeers.Set(x.mid, [2]string{x.st.to, x.st.peer})
			for p.racePeers.Len() > RcptTrackMax {
				p.racePeers.PopFront()
			}
			p.swept.Pop(x.mid)
			p.mu.Unlock()
			ev := "requeued_link_race"
			if !other {
				ev = "requeued_link_drop"
			}
			p.Event(ev, "msg_id", x.mid, "peer", x.st.peer)
			continue
		}
		p.outcome("out", x.st.to, x.st.peer, x.mid, "lost", "link_down")
		p.sayFrom(x.st.to, NoticePrefix+RcptText(x.st.to, "lost", "")+"\n[a4sx msg "+Marker(x.mid)+"]", "lost-"+x.mid,
			rcptShort(x.st.to, "lost", ""))
	}
}

// resendUnconfirmedEnabled is the single resend on link drop (default ON;
// A4SX_RESEND_UNCONFIRMED=0 switches it off).
func resendUnconfirmedEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("A4SX_RESEND_UNCONFIRMED"))) {
	case "0", "false", "off":
		return false
	default:
		return true
	}
}

// raceResendable is _race_resendable (#2434): the peer answers a duplicate with its latest receipt (DupRcptCap): only
// then is a message lost in a reconnect race sent again (an older peer drops the copy silently, and the sender would
// hear "expired" later). The route of the same instance whose link survived: its caps, and the resend, go there.
func (p *Proxy) raceResendable(st *dstate, dropped map[string]*Route) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	var rt *Route
	if aid, ok := p.byName[st.to]; ok {
		rt = p.routes[aid]
	} else {
		rt = dropped[st.to]
	}
	return rt != nil && rt.Origin == st.peer && rt.Caps[DupRcptCap]
}

// resentLocked is _resent: mid went out again after its link was lost (a reconnect race, or once after a link drop):
// its first copy may have arrived, whatever became of the second. Call under p.mu.
func (p *Proxy) resentLocked(mid string, resentOnce bool) bool {
	if resentOnce || p.racePeers == nil {
		return resentOnce
	}
	_, ok := p.racePeers.Get(mid)
	return ok
}

// sweepDeliveries: a message a confirming peer never answered within RcptWaitS is "not confirmed"; ids kept for
// Claude Code's later receipt age out after RcptKeepS.
func (p *Proxy) sweepDeliveries() {
	now := mono()
	type lateEnt struct {
		mid    string
		st     *dstate
		resent bool
	}
	var late []lateEnt
	p.mu.Lock()
	p.dstate.Each(func(mid string, st *dstate) {
		lim := RcptKeepS
		if st.state == "sent" || !st.caps {
			lim = st.wait
		}
		if now-st.t > lim {
			late = append(late, lateEnt{mid, st, st.state == "sent" && p.resentLocked(mid, st.resentOnce)})
		}
	})
	for _, x := range late {
		p.dstate.Pop(x.mid)
		switch {
		case x.st.state != "sent":
			p.nativeOut.Pop(x.mid)
		case x.st.caps && x.st.ttl == 0:
			p.sweptAddLocked(x.mid, x.st)
		case x.st.caps:
			p.outbox.Pop(x.mid)
			if x.resent { // a receipt that comes later still corrects its "lost" (queueExpired)
				p.sweptAddLocked(x.mid, x.st)
			}
		}
	}
	for _, k := range p.nativeIn.Keys() {
		if e, _ := p.nativeIn.Get(k); now-e.t > RcptKeepS {
			p.nativeIn.Pop(k)
		}
	}
	for _, k := range p.swept.Keys() {
		if e, _ := p.swept.Get(k); now-e.t > RcptKeepS {
			p.swept.Pop(k)
			p.nativeOut.Pop(k)
		}
	}
	p.mu.Unlock()
	for _, x := range late {
		st := x.st
		switch {
		case st.state == "sent" && st.caps && st.ttl != 0 && x.resent:
			// the receiver may have the first copy and, restarted, no receipt of it to replay: never "not delivered"
			p.outcome("out", st.to, st.peer, x.mid, "lost", "link_down")
			p.sayFrom(st.to, NoticePrefix+RcptText(st.to, "lost", "")+"\n[a4sx msg "+Marker(x.mid)+"]", "lost-"+x.mid,
				rcptShort(st.to, "lost", ""))
		case st.state == "sent" && st.caps && st.ttl != 0:
			p.outcome("out", st.to, st.peer, x.mid, "expired", "ttl")
			p.nativeReceipt(st.to, x.mid, "dropped", "")
			p.sayFrom(st.to, NoticePrefix+p.deliveryText("expired", st.to, map[string]string{"ttl": FmtDur(int(st.ttl))})+"\n[a4sx msg "+Marker(x.mid)+"]", "exp-"+x.mid,
				deliveryShort("expired", st.to, "", int(st.ttl)))
		case st.state == "sent" && st.caps:
			p.outcome("out", st.to, st.peer, x.mid, "unconfirmed", "no_receipt")
			p.sayFrom(st.to, NoticePrefix+RcptText(st.to, "timeout", "")+"\n[a4sx msg "+Marker(x.mid)+"]", "late-"+x.mid,
				rcptShort(st.to, "timeout", ""))
		case st.state == "held":
			p.outcome("out", st.to, st.peer, x.mid, "untracked", "held_no_final")
			p.sayFrom(st.to, NoticePrefix+RcptText(st.to, "held_lost", "")+"\n[a4sx msg "+Marker(x.mid)+"]", "heldlost-"+x.mid,
				rcptShort(st.to, "held_lost", ""))
		}
	}
}

// onHarnessControl: a control frame Claude Code sent to a mirror. `peer_message_status` (its hold receipt for a
// message delivered from this mirror) goes back to that message's sender as a receipt.
func (p *Proxy) onHarnessControl(target string, fr map[string]any) {
	action, _ := fr["action"].(string)
	if !actionRe.MatchString(action) {
		action = "unknown"
	}
	if action != "peer_message_status" {
		p.Event("drop", "reason", "harness_control", "action", action, "name", target)
		return
	}
	status, _ := fr["status"].(string)
	_, statusIsStr := fr["status"].(string)
	if status == "expired" && fr["status_detail"] == "refused" {
		status = "refused"
	}
	if status == "delivered" {
		status = "released"
	}
	if !statusIsStr || !inList(status, RcptStatuses) || status == "inbox" {
		p.Event("drop", "reason", "harness_receipt_bad", "name", target)
		return
	}
	detail := ""
	if status == "dropped" {
		dr, _ := fr["drop_reason"].(string)
		detail = map[string]string{"rate-limited": "rate_limit", "rate-limit": "rate_limit", "rate_limit": "rate_limit",
			"duplicate": "duplicate", "queue-full": "queue_full", "hop-loop": "relay_loop",
			"hop-runaway": "relay_loop", "relay-loop": "relay_loop"}[dr]
	}
	ids := []any{fr["orig_msg_id"]}
	if status == "dropped" {
		if l, ok := fr["dropped_msg_ids"].([]any); ok {
			if len(l) > 64 {
				l = l[:64]
			}
			ids = append(ids, l...)
		}
	}
	hit := 0
	for _, x := range ids {
		nid, ok := x.(string)
		if !ok {
			continue
		}
		p.mu.Lock()
		ent, ok := p.nativeIn.Get(nid)
		p.mu.Unlock()
		if !ok || ent.name != target {
			continue
		}
		hit++
		// #2438: Claude Code's own `held` may beat the predicted one (sendRcpt says each status once): same cause
		d := detail
		if status == "held" && d == "" {
			d = ent.cause
		}
		p.sendRcpt(ent, status, d)
	}
	if hit == 0 {
		p.Event("drop", "reason", "harness_receipt_unmatched", "name", target, "status", status)
	}
}

// rcptPending is _rcpt_pending: a receipt for a message from name may still come.
func (p *Proxy) rcptPending(name string) bool {
	now := mono()
	p.mu.Lock()
	defer p.mu.Unlock()
	found := false
	p.nativeIn.Each(func(_ string, e *rcptEnt) {
		if found || e.name != name || anyFinal(e.said) {
			return
		}
		if now-e.t < RcptSettleS || (e.said["held"] && now-e.t < RcptKeepS) {
			p.rcptKept[name] = true
			found = true
		}
	})
	return found
}

// deliveryTick: unconfirmed messages past RcptWaitS, kept mirrors released, announcements repeated.
func (p *Proxy) deliveryTick() {
	defer func() {
		if r := recover(); r != nil {
			p.Event("delivery_tick_error", "error", "Exception")
		}
	}()
	p.sweepDeliveries()
	p.mu.Lock()
	pending := p.senderPend.Len() > 0
	kept := make([]string, 0, len(p.rcptKept))
	for n := range p.rcptKept {
		kept = append(kept, n)
	}
	p.mu.Unlock()
	if pending {
		p.sweepSenderNotices()
	}
	p.queueTick()
	p.keptTick()
	p.writeDeliveries(false)
	p.localAgain()
	var done []string
	for _, n := range kept {
		if !p.rcptPending(n) {
			done = append(done, n)
		}
	}
	if len(done) > 0 {
		p.mu.Lock()
		for _, n := range done {
			delete(p.rcptKept, n)
		}
		p.mu.Unlock()
		p.RequestSync()
	}
	now := mono()
	if p.harnessPresent() && now-p.announced >= AnnounceEveryS {
		p.announced = now
		for _, l := range p.linkList() {
			if l.Alive() {
				p.announce(l, "announce")
			}
		}
	}
}

func (p *Proxy) linkList() []*Link {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*Link, 0, len(p.links))
	for _, l := range p.links {
		out = append(out, l)
	}
	return out
}

// r1WireReason is §26.18 over §26.6 (Python _grants_in): another person never learns this cell's launch mode. A
// refusal for "unattended" to a cell of another member goes out as only "not_granted"; the real reason stays in this
// proxy's own log (localOnly). The same member's own cells are told "unattended".
func r1WireReason(why, peerMbr, ownMbr string) (wire string, localOnly bool) {
	if why == "unattended" && peerMbr != ownMbr {
		return "not_granted", true
	}
	return why, false
}
