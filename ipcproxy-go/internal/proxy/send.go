package proxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func (p *Proxy) fromHarness(target string, m *Mirror, pp int, data string) {
	nid := ""
	defer func() { p.markSenderSeen(nid) }()
	nid = p.fromHarnessInner(target, m, pp, data)
}

var selfOrDescendant = pf.IsSelfOrDescendant // a test makes it break

// fromOurSession: was it a process of this cell's own session that wrote, pp? broke: the look itself did (the name for
// the log). Nothing is proven then, so the answer is no.
func (p *Proxy) fromOurSession(pp int) (ours bool, broke string) {
	defer func() {
		if r := recover(); r != nil {
			ours, broke = false, panicName(r)
		}
	}()
	hpid := 0
	if h := p.Harness(); h != nil {
		hpid, _ = recPid(h)
	} else { // not found right now, but the process known as it runs on, and still belongs to this cell
		hpid = p.knownSession()
	}
	return hpid != 0 && selfOrDescendant(pp, hpid), ""
}

// fromHarnessInner is _from_harness: one frame Claude Code wrote to the mirror of target. Returns the native
// msg_id of a send ("" else).
func (p *Proxy) fromHarnessInner(target string, m *Mirror, pp int, data string) string {
	v, err := pyjson.Loads([]byte(data))
	var fr map[string]any
	if err == nil {
		fr, _ = v.(map[string]any)
	}
	user := fr != nil && fr["type"] == "user"
	nid := ""
	if s, ok := fr["msg_id"].(string); ok && NativeIDRe.MatchString(s) {
		nid = s
	}
	ours, broke := p.fromOurSession(pp)
	if broke != "" { // once more, at once: most of the time the next look works
		ours, broke = p.fromOurSession(pp)
	}
	if !ours {
		why, reason := "foreign_pid", "not_this_session"
		if broke != "" {
			why, reason = "mirror_error:"+broke, "session_check_failed"
		}
		p.Event("drop", "reason", why, "name", target, "pid", pp)
		if user {
			p.refuseUnsent(target, nid, reason, false)
		}
		return ""
	}
	if fr != nil && fr["type"] == "control" {
		p.onHarnessControl(target, fr)
		return ""
	}
	var parsedOK bool
	var body string
	if msg, ok := fr["message"].(map[string]any); ok {
		if content, ok := msg["content"].(string); ok {
			_, b, ok, perr := ccproto.ParseEnvelope(content)
			if perr != nil {
				panic(perr) // a ValueError in Python: the reader logs mirror_error:ValueError
			}
			parsedOK, body = ok, b
		}
	}
	if !parsedOK {
		p.Event("drop", "reason", "bad_envelope", "name", target)
		if user {
			p.refuseUnsent(target, nid, "unreadable", true)
		}
		return nid
	}
	msgID := ULID() + "." + p.launch
	p.nativeTrack(msgID, nid)
	p.sessionProven(0, "")
	p.sendOutRow(target, body, msgID, m)
	return nid
}

func (p *Proxy) nativeTrack(msgID, nid string) {
	if nid == "" {
		return
	}
	p.mu.Lock()
	p.nativeOut.Set(msgID, nid)
	for p.nativeOut.Len() > RcptTrackMax {
		p.nativeOut.PopFront()
	}
	p.mu.Unlock()
}

func (p *Proxy) refuseUnsent(target, nid, reason string, oldWay bool) {
	msgID := ULID() + "." + p.launch
	p.nativeTrack(msgID, nid)
	p.notifySender(target, reason, msgID, true, oldWay)
}

// relayCapRefusal (#2318 Point 3) surfaces an honest relay link cap refusal instead of 404 no_peer when a known
// unlinked peer is currently held back by relay_link_limit / relay_mesh_link_limit.
func (p *Proxy) relayCapRefusal(toS, msgID string) (pyjson.Obj, bool) {
	if p.mesh == nil {
		return nil, false
	}
	aid := p.cellAid(toS)
	if p.flows.Denied(p.me(), Who{Aid: aid, Name: toS}) || p.deniedHere(toS, aid) {
		return nil, false
	}
	capCode := p.mesh.RelayCapCodeForName(toS)
	if capCode == "" {
		return nil, false
	}
	why := mesh.MeshTextRelayCapWhy[capCode]
	if why == "" {
		why = capCode
	}
	text := fmt.Sprintf(NotDeliveredText, toS, why, toS, Marker(msgID))
	p.outcome("out", toS, nil, msgID, "refused", capCode)
	p.recordSendRefusal(msgID, toS, capCode, text)
	p.Event("nack_local", "reason", capCode, "name", toS, "msg_id", msgID)
	return pyjson.Obj{
		{K: "ok", V: false},
		{K: "msg_id", V: msgID},
		{K: "notice", V: pyjson.Obj{{K: "text", V: text}, {K: "failed", V: true}}},
	}, true
}

// sendOut is _send_out: one message of the harness to target.
func (p *Proxy) sendOut(target, body, msgID string) { p.sendOutRow(target, body, msgID, nil) }

// sendOutRow: row is the mirror it was written to (nil: none); by now the name can have another one.
func (p *Proxy) sendOutRow(target, body, msgID string, row *Mirror) {
	p.sendOutMeshRow(target, body, msgID, 0, false, 0, 0, "", false, row)
}

// refusedByOldRules (L13, Python _refused_by_old_rules): would a message to target be refused here by rules or peer
// records that may be out of date? Then they are fetched once, and true says so. A local deny is never a reason to ask.
// Nothing is counted: the caller judges the message afterwards.
func (p *Proxy) refusedByOldRules(target, aid string) bool {
	if p.mesh == nil {
		return false
	}
	me, peer := p.me(), Who{Aid: aid, Name: target}
	me.Aid = p.mesh.Ident.Aid
	if p.deniedHere(target, aid) {
		return false
	}
	if p.grantsMesh(aid) == nil && !p.senderChk {
		return false
	}
	f := p.Flow(p.Agent, target)
	if f == "" && aid != "" {
		f = p.flowWho(me, peer)
	}
	if f == "direct" || (f == "reply" && p.windowOpen(target, p.Agent)) {
		return false
	}
	return p.mesh.RefreshForSend()
}

// deniedHere: a local deny blocks messages from this cell to target (Python flows.denied in _grants_may_send).
func (p *Proxy) deniedHere(target, aid string) bool {
	if aid == "" || p.mesh == nil {
		return false
	}
	me, peer := p.me(), Who{Aid: aid, Name: target}
	if p.flows.Denied(me, peer) {
		return true
	}
	me.Aid = p.mesh.Ident.Aid
	return p.flows.Denied(me, peer)
}

// sendOutMesh is sendOut with what the queue knows (_send_out's from_queue). forAid (or ""): the cell a queued message is for. "other_cell" when the name belongs to another one now.
func (p *Proxy) sendOutMesh(target, body, msgID string, expMs int64, fromQueue bool, firstT int64, tries int, forAid string) string {
	return p.sendOutMeshOpt(target, body, msgID, expMs, fromQueue, firstT, tries, forAid, false)
}

func (p *Proxy) sendOutMeshOpt(target, body, msgID string, expMs int64, fromQueue bool, firstT int64, tries int, forAid string, resentOnce bool) string {
	return p.sendOutMeshRow(target, body, msgID, expMs, fromQueue, firstT, tries, forAid, resentOnce, nil)
}

func (p *Proxy) sendOutMeshRow(target, body, msgID string, expMs int64, fromQueue bool, firstT int64, tries int, forAid string, resentOnce bool, row *Mirror) string {
	p.keepWords(msgID, body)
	p.flows.Poll(false)
	aid := p.cellAid(target)
	if forAid != "" && aid != "" && aid != forAid { // asked with the address used below: it can't change after
		return "other_cell"
	}
	if p.mesh != nil && frameTooLarge(body) {
		p.notifySender(target, "too_large", msgID, !fromQueue, true)
		return ""
	}
	if p.flows.Denied(p.me(), Who{Aid: aid, Name: target}) { // before everything: the person's own block
		p.Event("drop", "reason", "denied_sender_side", "name", target, "msg_id", msgID)
		p.notifySender(target, "denied_sender_side", msgID, !fromQueue, true)
		return ""
	}
	wrote := forAid // the cell the message was written to
	if wrote == "" {
		p.mu.Lock()
		if row == nil {
			row = p.mirrors[target]
		}
		if row != nil {
			wrote = row.Aid
		}
		p.mu.Unlock()
	}
	if wrote == "" {
		wrote = aid
	}
	if wrote == "" && p.mesh != nil {
		wrote = p.mesh.ListedAid(target)
	}
	if p.anotherCell(wrote, aid) {
		// the harness wrote to the row of another cell (or a session of this computer) that had this name and is gone:
		// never to the one that has the name now. The next pass makes that one a row of its own
		p.Event("drop", "reason", "offline", "name", target, "msg_id", msgID)
		p.notifySender(target, "offline", msgID, !fromQueue, true)
		return ""
	}
	if !fromQueue && p.refusedByOldRules(target, aid) { // L13: ask the registry once, then judge
		aid = p.cellAid(target)
		if p.anotherCell(wrote, aid) { // the name went to another cell meanwhile: never to that one
			p.Event("drop", "reason", "offline", "name", target, "msg_id", msgID)
			p.notifySender(target, "offline", msgID, !fromQueue, true)
			return ""
		}
	}
	gm := p.grantsMesh(aid)
	var plan *grantsPlan
	if gm != nil {
		if p.deniedHere(target, aid) {
			p.Event("drop", "reason", "denied_sender_side", "name", target, "msg_id", msgID)
			p.notifySender(target, "denied_sender_side", msgID, !fromQueue, true)
			return ""
		}
		if fromQueue {
			plan = p.keptPlan(gm, aid, msgID)
		}
		if why := p.grantsMaySend(gm, aid, plan != nil && plan.reply); why != "" {
			p.Event("drop", "reason", why, "name", target, "msg_id", msgID)
			p.notifySender(target, why, msgID, !fromQueue, true)
			return ""
		}
	} else if p.senderChk {
		// a queued message spent its reply-window slot when it was first sent: no try from the queue spends one again
		allowed := fromQueue && p.Flow(p.Agent, target) != "" || p.maySend(p.Agent, target, !fromQueue)
		if !allowed && aid != "" {
			me := p.me()
			if p.mesh != nil {
				me.Aid = p.mesh.Ident.Aid
			}
			f := p.flowWho(me, Who{Aid: aid, Name: target})
			allowed = f == "direct" || (f == "reply" && (fromQueue || p.windowOpen(target, p.Agent))) ||
				p.ownRemembered(target) // (a local deny was checked above)
		}
		if !allowed {
			why := "denied_sender_side"
			if aid == "" && !p.namedForbidden(target) { // no address for that name: no rule judged it, so it isn't there, never "not allowed"
				why = "offline"
			}
			p.Event("drop", "reason", why, "name", target, "msg_id", msgID)
			p.notifySender(target, why, msgID, !fromQueue, true)
			return ""
		}
	}
	if p.mesh != nil && !p.harnessPresent() { // signed off: the peers have no route for this cell and would refuse it.
		if fromQueue { // A session's own send signs on first (sessionProven)
			return "requeue"
		}
		if p.queueOffline(target, aid, body, msgID, expMs, 0, "", false, false, 0, 0) {
			return ""
		}
	}
	if !fromQueue && p.mesh != nil {
		p.mu.Lock()
		behind := len(p.queues[target]) > 0 || p.draining[target]
		_, live := p.byName[target]
		p.mu.Unlock()
		tk := "" // Python: queue_offline(behind=target in self.by_name) says queued_behind for a live cell
		if live {
			tk = "queued_behind"
		}
		if behind && p.queueOffline(target, aid, body, msgID, expMs, 0, tk, false, false, 0, 0) {
			if live {
				go p.drainQueue(target)
			}
			return ""
		}
	}
	link, slot, launch, caps, hasTTL, pullOnly, ok := p.routeToFull(aid)
	if !ok {
		if fromQueue {
			return "requeue"
		}
		// #3041: this cell's own fault is named, never the other cell: a stopped mesh mode or a clock past the
		// correction refuses at once; a failing sign-in queues (it may recover in the delivery time limit) and is
		// the reason when nothing could be queued
		fault := p.localFault()
		if refusesBeforeQueue(fault) {
			p.Event("nack_local", "reason", fault, "name", target, "msg_id", msgID)
			p.notifySender(target, fault, msgID, !fromQueue, true)
			return ""
		}
		if p.mesh != nil && p.mesh.Delivery().Offline != "queue" {
			if capCode := p.mesh.RelayCapCodeFor(aid); capCode != "" {
				p.Event("nack_local", "reason", capCode, "name", target, "msg_id", msgID)
				p.notifySender(target, capCode, msgID, !fromQueue, true)
				return ""
			}
		}
		if p.queueOffline(target, aid, body, msgID, expMs, 0, "", false, false, 0, 0) {
			return ""
		}
		reason := fault
		if reason == "" && p.mesh != nil {
			if capCode := p.mesh.RelayCapCodeFor(aid); capCode != "" {
				reason = capCode
			}
		}
		if reason == "" {
			reason = "offline"
		}
		p.Event("nack_local", "reason", reason, "name", target, "msg_id", msgID)
		p.notifySender(target, reason, msgID, !fromQueue, true)
		return ""
	}
	if link.Mesh && p.mesh != nil {
		if code := p.mesh.Gate(link.MeshLink); code != "" {
			p.Event("gate_refused", "peer", link.Peer, "code", code, "msg_id", msgID, "out", true)
			p.notifySender(target, "gate_refused", msgID, !fromQueue, true)
			return ""
		}
	}
	if p.anotherCell(wrote, aid) { // once more, before anything is spent or leaves: aid stays as it is
		p.Event("drop", "reason", "offline", "name", target, "msg_id", msgID)
		p.notifySender(target, "offline", msgID, !fromQueue, true)
		return ""
	}
	var fresh *grantsPlan
	if gm != nil && plan == nil { // the conversation (and, for a reply, its budget) is taken only now
		var why string
		if plan, why = p.planGrants(gm, aid, msgID); why != "" {
			p.Event("drop", "reason", why, "name", target, "msg_id", msgID)
			p.notifySender(target, why, msgID, !fromQueue, true)
			return ""
		}
		fresh = plan
	}
	myAid, myID := p.meFor(link)
	nowMsV := nowMs()
	frame := pyjson.Obj{{"v", V}, {"op", "msg"}, {"msg_id", msgID}, {"origin_proxy", myID}, {"delivery", "any"},
		{"to", pyjson.Obj{{"aid", aid}, {"slot", slot}, {"launch", launch}, {"name", target}}},
		{"from", pyjson.Obj{{"aid", myAid}, {"slot", "s1"}, {"launch", p.launch}, {"name", p.Agent}}},
		{"seq", p.NextSeq()}, {"epoch", 1}, {"ts", nowMsV}, {"grant_ref", "static"}, {"in_reply_to", nil},
		{"perm", "prompting"}, {"body", body}, {"sig", ""},
		{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{myID}}}}}
	if plan != nil {
		frame = append(frame, pyjson.KV{K: "conv", V: plan.conv})
		if plan.reply {
			frame = append(frame, pyjson.KV{K: "reply", V: true})
		}
	}
	if caps {
		frame = append(frame, pyjson.KV{K: "rcpt", V: true})
	}
	var ttl float64
	var copyExp int64
	if link.Mesh && p.mesh != nil {
		d := p.mesh.Delivery()
		ttlS := d.TTLS
		copyExp = nowMsV + int64(ttlS)*1000
		if expMs > 0 {
			copyExp = expMs
			rem := int((expMs - nowMsV) / 1000)
			if rem < 1 {
				rem = 1
			}
			ttlS = rem
		}
		frame = append(frame, pyjson.KV{K: "exp", V: copyExp})
		if caps && hasTTL {
			ttl = float64(ttlS)
		}
	}
	p.mu.Lock()
	p.outbox.Set(msgID, outboxEnt{target, link.Peer})
	for p.outbox.Len() > 1024 {
		p.outbox.PopFront()
	}
	p.mu.Unlock()
	if link.Mesh && copyExp > 0 {
		p.saveSentCopyOpt(msgID, target, aid, body, copyExp, firstT, fromQueue, tries, resentOnce)
	}
	p.trackSent(msgID, target, link, caps, ttl)
	p.mu.Lock()
	if st, ok := p.dstate.Get(msgID); ok {
		st.launch, st.aid, st.slot, st.resentOnce = launch, aid, slot, resentOnce
	}
	p.mu.Unlock()
	syncPull := false
	p.mu.Lock()
	if !fromQueue && p.sendAnswers != nil {
		if a := p.sendAnswers[msgID]; a != nil {
			a.waitReply = caps
			a.pullOnly = pullOnly
			a.target = target
			if pullOnly {
				if p.syncPullNoticed == nil {
					p.syncPullNoticed = NewOMap[string, bool]()
				}
				p.syncPullNoticed.Set(msgID, true)
				for p.syncPullNoticed.Len() > RcptTrackMax {
					p.syncPullNoticed.PopFront()
				}
				syncPull = true
			}
		}
	}
	p.mu.Unlock()
	told := p.tellPresence(link) // signed on just now: that link hears it first
	if !told || !link.Send(frame) {
		p.mu.Lock()
		p.dstate.Pop(msgID)
		p.outbox.Pop(msgID)
		if p.sendAnswers != nil {
			if a := p.sendAnswers[msgID]; a != nil {
				a.waitReply = false
				a.pullOnly = false
			}
		}
		if syncPull && p.syncPullNoticed != nil {
			p.syncPullNoticed.Pop(msgID)
		}
		p.mu.Unlock()
		if fromQueue && !told { // it stays in the queue, with the plan it has
			p.dropCopy(msgID)
			return "requeue"
		}
		if link.Alive() {
			p.dropCopy(msgID)
			p.dropPlan(msgID, fresh)
			p.Event("nack_local", "reason", "link_busy", "name", target, "msg_id", msgID)
			p.notifySender(target, "link_busy", msgID, !fromQueue, true)
			return ""
		}
		if fromQueue {
			return "requeue"
		}
		if p.queueOffline(target, aid, body, msgID, copyExp, 0, "", false, false, 0, 0) {
			return ""
		}
		p.dropPlan(msgID, fresh)
		p.Event("nack_local", "reason", "offline", "name", target, "msg_id", msgID)
		p.notifySender(target, "offline", msgID, !fromQueue, true)
		return ""
	}
	p.openWindow(p.Agent, target)
	p.Event("sent", "msg_id", msgID, "to", target, "via", link.Peer, "rcpt", caps)
	if !caps {
		p.noticeOldPeer(target, msgID)
	}
	return ""
}

func (p *Proxy) routeToFull(aid string) (link *Link, slot, launch string, caps, hasTTL, pullOnly, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rt := p.routes[aid]
	if aid == "" || rt == nil || len(rt.Slots) == 0 {
		return nil, "", "", false, false, false, false
	}
	link = p.links[rt.Origin]
	if link == nil || !link.Alive() {
		return nil, "", "", false, false, false, false
	}
	slot = rt.firstSlot()
	return link, slot, rt.Slots[slot].Launch, rt.Caps["rcpt"], rt.Caps["ttl"], rt.Caps[PullOnlyCap], true
}

// routeTo is the next hop to aid, read in one critical section (a withdraw may empty the route's slots at any
// time): its live link, the first slot (delivery "any" sticks to it), that slot's launch and whether the peer
// confirms deliveries. ok false when there is none (offline).
func (p *Proxy) routeTo(aid string) (link *Link, slot, launch string, caps, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rt := p.routes[aid]
	if aid == "" || rt == nil || len(rt.Slots) == 0 {
		return nil, "", "", false, false
	}
	link = p.links[rt.Origin]
	if link == nil || !link.Alive() {
		return nil, "", "", false, false
	}
	slot = rt.firstSlot()
	return link, slot, rt.Slots[slot].Launch, rt.Caps["rcpt"], true
}

// notifySender: the native send already said "sent"; the harness is told, from the target's mirror, that it was
// not (and Claude Code's own receipt for that send; at send time a4sx's text for the SendMessage hook first).
func (p *Proxy) notifySender(target, reason, msgID string, atSend, oldWay bool) {
	if !p.trackDone(msgID, "refused", reason) {
		p.outcome("out", target, nil, msgID, "refused", reason)
	}
	p.mu.Lock()
	p.swept.Pop(msgID)
	nid, _ := p.nativeOut.Get(msgID)
	p.mu.Unlock()
	why, ok := NoticeReasons[reason]
	if !ok {
		if w, okCap := mesh.MeshTextRelayCapWhy[reason]; okCap {
			why = w
		} else {
			why = "unknown"
		}
	}
	text := fmt.Sprintf(NotDeliveredText, target, why, target, Marker(msgID))
	if atSend { // it never left this computer
		text = fmt.Sprintf(NotSentText, target, why, Marker(msgID))
	}
	if reason == "reply_closed" {
		text = strings.Replace(text, "\n", p.olderCellHint(target)+"\n", 1) // before the line with the message's tag
	}
	if t := p.flows.shut().NotSent(); t != "" && reason == "denied_sender_side" { // the file is the reason
		text = fmt.Sprintf(ProxyNoticeText, t, Marker(msgID))
	}
	short := shortNotice("not_delivered", target, "", 0) // every refusal has the same short form
	hooked := false
	if atSend {
		hooked = p.senderNotice(target, nid, text, "notice-"+msgID, oldWay, true, short)
	} else {
		hooked = p.answerNotice(msgID, text, true)
	}
	if !hooked {
		p.recordSendRefusal(msgID, target, reason, text)
	}
	st := "refused"
	if inList(reason, NativeDroppedReasons) {
		st = "dropped"
	}
	detail := ""
	if reason == "rate_limited" {
		detail = "rate_limit"
	}
	p.nativeReceipt(target, msgID, st, detail)
	switch {
	case hooked:
		p.Event("notice", "name", target, "reason", reason, "msg_id", msgID, "by", "hook")
	case oldWay && p.sayFrom(target, text, "notice-"+msgID, short):
		p.Event("notice", "name", target, "reason", reason, "msg_id", msgID)
	default:
		p.Event("notice_skipped", "name", target, "reason", reason, "msg_id", msgID)
	}
}

func nativeStatusFields(status, detail string) pyjson.Obj {
	st, ok := NativeStatus[status]
	if !ok {
		return nil
	}
	out := pyjson.Obj{{"status", st[0]}}
	if st[1] != "" {
		out = append(out, pyjson.KV{K: "status_detail", V: st[1]})
	}
	if st[0] == "dropped" {
		if dr, ok := NativeDropReason[detail]; ok {
			out = append(out, pyjson.KV{K: "drop_reason", V: dr})
		}
	}
	return out
}

// nativeReceipt is Claude Code's own `peer_message_status` for our message msgID, naming the native msg_id.
func (p *Proxy) nativeReceipt(target, msgID, status, detail string) bool {
	fields := nativeStatusFields(status, detail)
	p.mu.Lock()
	var nid string
	var ok bool
	if status == "held" || fields == nil {
		nid, ok = p.nativeOut.Get(msgID)
	} else {
		nid, ok = p.nativeOut.Pop(msgID)
	}
	p.mu.Unlock()
	if fields == nil || !ok {
		return false
	}
	fr := pyjson.Obj{{"msgV", 1}, {"msg_id", ccproto.UUID4()}, {"type", "control"}, {"action", "peer_message_status"}}
	fr = append(fr, fields...)
	fr = append(fr, pyjson.KV{K: "orig_msg_id", V: nid})
	p.mu.Lock()
	m := p.mirrors[target]
	p.mu.Unlock()
	sock := ""
	if m != nil {
		sock = m.Sock
	}
	label := truncRunes(target+" (receipt)", FromNameMax)
	okD := p.Deliver(label, sock, "prompting", "", "nrcpt-"+status+"-"+msgID, deliverOpts{ctl: fr})
	stv, _ := fields.Get("status")
	p.Event("native_receipt", "name", target, "msg_id", msgID, "status", stv, "ok", okD)
	return okD
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func (p *Proxy) nativeForget(msgID string) {
	p.mu.Lock()
	p.nativeOut.Pop(msgID)
	p.mu.Unlock()
}

func senderNoticeText(text string) (string, bool) {
	if len([]rune(text)) > SenderNoticeMax || len(text) < len(NoticePrefix) || text[:len(NoticePrefix)] != NoticePrefix {
		return "", false
	}
	for _, r := range text {
		if r != '\n' && !isPrintable(r) {
			return "", false
		}
	}
	return text, true
}

// senderNotice writes a send-time notice for the SendMessage hook (<native id>.json in the sender-notices dir).
// failed: the message is neither delivered nor kept, and the hook reports the send as failed.
func (p *Proxy) senderNotice(target, nid, text, noticeID string, fallback, failed bool, short string) bool {
	if p.answerNotice(noticeID[strings.IndexByte(noticeID, '-')+1:], text, failed) {
		return true
	}
	t, ok := senderNoticeText(text)
	d := p.senderDir
	if d == "" || !ok || !NativeIDRe.MatchString(nid) {
		return false
	}
	path, tmp := filepath.Join(d, nid+".json"), filepath.Join(d, "."+nid+".tmp")
	doc := pyjson.Obj{{"v", 1}, {"text", t}}
	if failed {
		doc = append(doc, pyjson.KV{K: "failed", V: true})
	}
	if err := fsx.WritePrivateReplace(tmp, path, pyjson.Dumps(doc)); err != nil {
		p.Event("sender_notice_unwritten", "error", pf.PyErrName(err))
		return false
	}
	p.mu.Lock()
	p.senderPend.Set(nid, senderPending{target, text, noticeID, mono(), fallback, short})
	var evicted []string
	for p.senderPend.Len() > RcptTrackMax {
		k, _, _ := p.senderPend.PopFront()
		evicted = append(evicted, k)
	}
	p.mu.Unlock()
	for _, old := range evicted {
		_ = os.Remove(filepath.Join(d, old+".json"))
	}
	return true
}

// markSenderSeen: the proxy has handled the send nid (its notice, if any, is written): the hook waits no longer.
func (p *Proxy) markSenderSeen(nid string) {
	d := p.senderDir
	if d == "" || !NativeIDRe.MatchString(nid) {
		return
	}
	p.mu.Lock()
	p.senderSeen = append(p.senderSeen, nid)
	if len(p.senderSeen) > SenderSeenKeep {
		p.senderSeen = p.senderSeen[len(p.senderSeen)-SenderSeenKeep:]
	}
	ids := append([]string(nil), p.senderSeen...)
	p.mu.Unlock()
	path, tmp := filepath.Join(d, "seen.json"), filepath.Join(d, ".seen."+strconv.FormatInt(goid(), 10)+".tmp")
	_ = fsx.WritePrivateReplace(tmp, path, pyjson.Dumps(ids))
}

// sweepSenderNotices: a send-time notice the hook hasn't taken in SenderHookWaitS goes the old way.
func (p *Proxy) sweepSenderNotices() { p.sweepNoticesAfter(SenderHookWaitS) }

func (p *Proxy) sweepNoticesAfter(wait float64) {
	if p.senderDir == "" || p.senderPend == nil {
		return
	}
	now := mono()
	type due struct {
		nid string
		v   senderPending
	}
	var dues []due
	p.mu.Lock()
	p.senderPend.Each(func(k string, v senderPending) {
		if now-v.t >= wait {
			dues = append(dues, due{k, v})
		}
	})
	for _, d := range dues {
		p.senderPend.Pop(d.nid)
	}
	p.mu.Unlock()
	for _, d := range dues {
		err := os.Remove(filepath.Join(p.senderDir, d.nid+".json"))
		if err != nil && errors.Is(err, os.ErrNotExist) {
			p.Event("sender_notice_taken", "name", d.v.target)
			continue
		}
		if !d.v.fallback {
			p.Event("sender_notice_untaken", "name", d.v.target)
			continue
		}
		ok := p.sayFrom(d.v.target, d.v.text, d.v.noticeID, d.v.short)
		p.Event("sender_notice_fallback", "name", d.v.target, "ok", ok)
	}
}

// sayNow is _say_now: a notice about target, from that peer's mirror, else from the proxy's notice socket.
// info (may be nil): Uncertain after a false when it may have arrived all the same; once: then it isn't written the
// second way.
func (p *Proxy) sayNow(target, text, nid, short string, info *deliverInfo, once bool) bool {
	told := func(label, sock string) bool {
		got := &deliverInfo{}
		if p.Deliver(label, sock, "prompting", text, nid, deliverOpts{notice: true, info: got, short: short, about: target,
			words: p.wordsOf(nid)}) {
			return true
		}
		if info != nil && got.Uncertain {
			info.Uncertain = true
		}
		return false
	}
	p.mu.Lock()
	m := p.mirrors[target]
	p.mu.Unlock()
	if m != nil && told(target+" (proxy notice)", m.Sock) {
		return true
	}
	if once && info.Uncertain {
		return false
	}
	return (p.noteSock != "" || !p.usesMirrors()) && told(truncRunes(fmt.Sprintf(NoticeAboutLabel, target), FromNameMax), p.noteSock)
}

func (p *Proxy) trackSent(msgID, target string, link *Link, caps bool, ttl float64) {
	wait := RcptWaitS
	if ttl != 0 {
		wait = ttl + 2*DeliverySkewS + 5
	}
	type ev struct {
		mid string
		st  *dstate
	}
	var evicted []ev
	p.mu.Lock()
	p.dstate.Set(msgID, &dstate{to: target, peer: link.Peer, link: link, t: mono(), state: "sent", caps: caps,
		said: map[string]bool{}, wait: wait, ttl: ttl})
	for p.dstate.Len() > RcptTrackMax {
		k, v, _ := p.dstate.PopFront()
		evicted = append(evicted, ev{k, v})
	}
	p.mu.Unlock()
	for _, e := range evicted {
		p.outcome("out", e.st.to, e.st.peer, e.mid, "untracked", "too_many_tracked")
	}
	st := "unconfirmed"
	if caps {
		st = "sent"
	}
	p.outcome("out", target, link.Peer, msgID, st, "")
}

func (p *Proxy) trackDone(msgID, status, reason string) bool {
	p.mu.Lock()
	st, ok := p.dstate.Pop(msgID)
	p.mu.Unlock()
	if ok {
		p.outcome("out", st.to, st.peer, msgID, status, reason)
	}
	return ok
}

// outcome is the proxy.log row of a delivery outcome: direction, peer, msg id, a status / reason (a mesh cell also
// keeps them for `a4sx mesh deliveries`; no mesh in this build). peerName, peerID and msgID are a string or nil.
func (p *Proxy) outcome(way string, peerName, peerID, msgID any, status, reason string) {
	row := pyjson.Obj{{"at", nowMs() / 1000}, {"dir", way}, {"peer", nilIfEmpty(peerName)}, {"peer_id", nilIfEmpty(peerID)},
		{"msg_id", nilIfEmpty(msgID)}, {"status", status}}
	if reason != "" {
		row = append(row, pyjson.KV{K: "reason", V: reason})
	}
	kv := []any{}
	for _, x := range row[1:] {
		kv = append(kv, x.K, x.V)
	}
	p.mu.Lock()
	p.deliveries = append(p.deliveries, deliveryRow{
		At: nowMs() / 1000, Dir: way, Peer: nilIfEmpty(peerName), PeerID: nilIfEmpty(peerID),
		MsgID: nilIfEmpty(msgID), Status: status, Reason: reason,
	})
	if len(p.deliveries) > 500 {
		p.deliveries = p.deliveries[len(p.deliveries)-500:]
	}
	p.deliveriesDirty = true
	if mid, _ := msgID.(string); p.unsent != nil && way == "out" && (status == "inbox" || status == "released") {
		p.unsent.untold.Pop(mid) // it arrived after all
	}
	p.mu.Unlock()
	if way == "out" && (status == "refused" || status == "denied" || status == "dropped" || status == "expired") {
		p.metrics.recordEvent("refused")
	}
	p.Event("outcome", kv...)
}

func nilIfEmpty(v any) any {
	if s, ok := v.(string); ok && s == "" {
		return nil
	}
	return v
}

// predictHold is predict_hold: what the harness will do with a message stamped mode (--mesh-inbound-hint).
func (p *Proxy) predictHold(mode string) (string, string) {
	switch hint := p.inbHint; {
	case hint == "hold":
		return "held", "setting"
	case (hint == "bypass" && mode != "bypass") || (hint == "prompting" && mode == "bypass"):
		return "held", "mode_mismatch"
	}
	return "inbox", ""
}

func (p *Proxy) noticeOldPeer(target, msgID string) {
	key := "oldpeer:" + target
	now := mono()
	p.mu.Lock()
	if a := p.sendAnswers[msgID]; a != nil { // the mesh tool that waits for this send says so every time
		a.cantConfirm = true
	}
	last, ok := p.meshNotice[key]
	if ok && now-last < OldPeerNoticeS {
		p.mu.Unlock()
		return
	}
	p.meshNotice[key] = now
	p.mu.Unlock()
	p.sayFrom(target, NoticePrefix+RcptText(target, "old_peer", "")+"\n[a4sx msg "+Marker(msgID)+"]", "old-"+msgID,
		rcptShort(target, "old_peer", ""))
}

// RcptText is rcpt_text: the notice for an outcome, or "" (`inbox`: silence means delivered unless pull_only).
func RcptText(peer, status, detail string) string {
	if status == "inbox" {
		if detail == PullOnlyCap {
			return pyFormat(RcptTexts["inbox_pull_only"], map[string]string{"p": peer})
		}
		return ""
	}
	key := status
	if detail != "" {
		if _, ok := RcptTexts[status+"_"+detail]; ok {
			key = status + "_" + detail
		}
	}
	t, ok := RcptTexts[key]
	if !ok {
		return ""
	}
	why, ok := RcptDropWhy[detail]
	if !ok {
		why = RcptDropWhyDefault
	}
	return pyFormat(t, map[string]string{"p": peer, "why": why})
}

// pyFormat is str.format with named fields only ({p}, {why}, {held}).
func pyFormat(t string, vals map[string]string) string {
	out := make([]byte, 0, len(t)+64)
	for i := 0; i < len(t); i++ {
		c := t[i]
		if c == '{' && i+1 < len(t) && t[i+1] == '{' {
			out = append(out, '{')
			i++
			continue
		}
		if c == '}' && i+1 < len(t) && t[i+1] == '}' {
			out = append(out, '}')
			i++
			continue
		}
		if c == '{' {
			j := i + 1
			for j < len(t) && t[j] != '}' {
				j++
			}
			if j < len(t) {
				if v, ok := vals[t[i+1:j]]; ok {
					out = append(out, v...)
					i = j
					continue
				}
			}
		}
		out = append(out, c)
	}
	return string(out)
}

// localFault is mesh.local_fault() as Proxy.send_out and queue_offline read it: this cell's own mesh failure
// ("mesh_stopped", "clock_skew", "mesh_auth_failed"), or "" (no mesh mode, or none).
func (p *Proxy) localFault() string {
	if p.testLocalFault != nil {
		return p.testLocalFault()
	}
	if p.mesh == nil {
		return ""
	}
	return p.mesh.LocalFault()
}

// refusesBeforeQueue is send_out's #3041 check: a stopped mesh mode or a clock past the correction can't recover
// within the delivery time limit on its own, so the send is refused at once with that reason (never queued).
func refusesBeforeQueue(fault string) bool {
	return fault == "mesh_stopped" || fault == "clock_skew"
}

// queuedTextKey is queue_offline's text for a fresh queued message, by this cell's own state now.
func queuedTextKey(fault string, signedOn bool) string {
	if fault == "mesh_auth_failed" {
		return "queued_auth_failed"
	}
	if !signedOn {
		return "queued_signed_off"
	}
	return "queued"
}

// queueExpiredTextKey is _queue_expired's text, by this cell's own state when the message is dropped; away: its session
// was missing for most of the wait (awayMost) (this build
// has no wake: never wake_expired).
func queueExpiredTextKey(fault string, away bool) string {
	if fault == "mesh_auth_failed" {
		return "queue_expired_auth_failed"
	}
	if away { // this cell's own session was missing, not the other cell
		return "queue_expired_signed_off"
	}
	return "queue_expired"
}

// peerReason is peer_reason: a refusal reason a PEER sent (nack, notice). One of this cell's own send path
// (OwnSendReasons: its harness, its clock, its sign-in) is UnacceptedReason; one not in NoticeReasons is def.
func peerReason(reason, def string) string {
	if inSlice(OwnSendReasons, reason) {
		return UnacceptedReason
	}
	if _, ok := NoticeReasons[reason]; ok {
		return reason
	}
	return def
}
