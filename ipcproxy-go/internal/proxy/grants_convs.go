package proxy

import "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"

// Messages and replies under access rules (spec mesh-registry §26.6, §26.8), as in cli/ipc_proxy.py.

// grantsPlan is what a message to a cell went out as: its conversation, and whether it is a reply. giveBack takes a
// reply's count back (nil for a message).
type grantsPlan struct {
	conv     string
	reply    bool
	giveBack func()
}

// routeMeshLink is the mesh link the route to aid uses, or nil.
func (p *Proxy) routeMeshLink(aid string) *mesh.MeshLink {
	p.mu.Lock()
	defer p.mu.Unlock()
	if rt := p.routes[aid]; rt != nil && rt.Link != nil && rt.Link.Mesh {
		return rt.Link.MeshLink
	}
	return nil
}

// grantsMaySend is _grants_may_send without the local deny (its callers check that first): "" when this cell may message
// aid, or answer it in an open conversation; else the reason. Nothing is counted. planned: a retry of a reply that was
// counted already, so only the rule is checked again.
func (p *Proxy) grantsMaySend(gm *mesh.Mode, aid string, planned bool) string {
	ml := p.routeMeshLink(aid)
	why := gm.GrantsCheck(aid, ml, "message", "out")
	if why == "" || gm.GrantsCheck(aid, ml, "reply", "out") != "" {
		return why
	}
	if planned {
		return ""
	}
	if m, iid, _, ok := gm.GrantsIdentity(aid, ml); ok && gm.Convs.CanReply(mesh.ConvPeer{MeshID: m, IID: iid}) {
		return ""
	}
	return "reply_closed"
}

// keptPlan is the plan of a message that goes out again. One planned as a message while `out` is gone since is planned
// afresh (nil): a counted reply, or refused.
func (p *Proxy) keptPlan(gm *mesh.Mode, aid, msgID string) *grantsPlan {
	p.mu.Lock()
	plan, _ := p.grantsPlans.Get(msgID)
	p.mu.Unlock()
	if plan != nil && !plan.reply && gm.GrantsCheck(aid, p.routeMeshLink(aid), "message", "out") != "" {
		return nil
	}
	return plan
}

// planGrants is _grants_plan: a message goes in the conversation this cell has open with aid (or a new one); without `out`
// it is a reply, counted, in the most recent open conversation that cell started.
func (p *Proxy) planGrants(gm *mesh.Mode, aid, msgID string) (*grantsPlan, string) {
	ml := p.routeMeshLink(aid)
	m, iid, _, ok := gm.GrantsIdentity(aid, ml)
	if !ok {
		return nil, "not_granted"
	}
	peer := mesh.ConvPeer{MeshID: m, IID: iid}
	plan := &grantsPlan{}
	if why := gm.GrantsCheck(aid, ml, "message", "out"); why == "" {
		plan.conv = gm.Convs.Start(peer, ULID)
	} else if gm.GrantsCheck(aid, ml, "reply", "out") != "" {
		return nil, why
	} else if plan.conv, plan.giveBack, plan.reply = gm.Convs.Reply(peer); !plan.reply {
		return nil, "reply_closed"
	}
	p.mu.Lock()
	p.grantsPlans.Set(msgID, plan)
	for p.grantsPlans.Len() > RcptTrackMax {
		p.grantsPlans.PopFront()
	}
	p.mu.Unlock()
	return plan, ""
}

// dropPlan: a message planned just now never left and won't be tried again: a reply isn't counted.
func (p *Proxy) dropPlan(msgID string, plan *grantsPlan) {
	if plan == nil {
		return
	}
	p.mu.Lock()
	p.grantsPlans.Pop(msgID)
	p.mu.Unlock()
	if plan.giveBack != nil {
		plan.giveBack()
	}
}

// grantsInbound is the rule part of _grants_may_receive for a frame from the mesh session on l: the sender's verified ids,
// whether it is a reply that needs an open conversation, and "" or the reason. A frame is a reply only when it says so;
// any other is a new message. Where the rules allow a message both ways, a reply is an ordinary message (§26.8).
func (p *Proxy) grantsInbound(gm *mesh.Mode, l *Link, fr map[string]any) (peer mesh.ConvPeer, reply bool, why string) {
	if !l.Mesh || l.MeshLink == nil || l.Entry == nil {
		return peer, false, "not_granted"
	}
	c := l.MeshLink.Claims()
	if c == nil || c.Sub == "" || c.Aud != gm.MeshID {
		return peer, false, "not_granted"
	}
	peer = mesh.ConvPeer{MeshID: c.Aud, IID: c.Sub}
	aid := l.Entry.Aid
	why = gm.GrantsCheck(aid, l.MeshLink, "message", "in")
	if v, _ := fr["reply"].(bool); v && (why != "" || gm.GrantsCheck(aid, l.MeshLink, "message", "out") != "") {
		reply, why = true, gm.GrantsCheck(aid, l.MeshLink, "reply", "in")
	}
	return peer, reply, why
}

// grantsMayReceive is _grants_may_receive without the local deny (its caller checks that first): "" when the frame may
// reach this cell, else the reason. With mk (the frame is taken now) a reply is counted and a message's conversation noted.
func (p *Proxy) grantsMayReceive(gm *mesh.Mode, l *Link, fr map[string]any, mk *msgMarks) string {
	peer, reply, why := p.grantsInbound(gm, l, fr)
	if why == "unattended" {
		wire, localOnly := r1WireReason(why, l.MeshLink.Claims().Mbr, gm.OwnMbr())
		if localOnly {
			p.Event("gate_refused", "peer", l.Peer, "code", "unattended", "local_only", true)
		}
		return wire
	}
	if why != "" {
		return why
	}
	id, _ := fr["conv"].(string)
	marked, _ := fr["reply"].(bool)
	switch {
	case reply && mk == nil:
		if !gm.Convs.CanAccept(peer, id) {
			return "reply_closed"
		}
	case reply:
		giveBack, ok := gm.Convs.Accept(peer, id)
		if !ok {
			return "reply_closed"
		}
		mk.giveBack = giveBack
		gm.Convs.Heard(peer, fr["conv"] != nil)
	case mk != nil:
		gm.Convs.Heard(peer, fr["conv"] != nil)
		if !marked {
			gm.Convs.Seen(peer, id)
		}
	}
	return ""
}

// olderCellHint is _older_cell_hint: what a `reply_closed` refusal adds when the last message from target came without a
// conversation id (every cell that keeps conversations sends one, so an answer can't be matched there); else "".
func (p *Proxy) olderCellHint(target string) string {
	aid := p.cellAid(target)
	gm := p.grantsMesh(aid)
	if gm == nil {
		return ""
	}
	m, iid, _, ok := gm.GrantsIdentity(aid, p.routeMeshLink(aid))
	if !ok || !gm.Convs.IsBare(mesh.ConvPeer{MeshID: m, IID: iid}) {
		return ""
	}
	return " " + OtherCellOlderText
}
