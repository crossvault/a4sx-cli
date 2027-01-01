package proxy

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	CellKeepS             = 86400.0
	CellKeepMax           = 256
	RaceRequeueMaxS       = 3000.0
	SentCopyMax           = 64
	SentCopyBytesMax      = 4194304
	DeliveryQueueBytesMax = 33554432
	DeliveryRetryMaxS     = 30.0
	MeshNoticeDedupS      = 600.0
)

var meshNameShowRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$`)

type cellMem struct {
	aid    string
	meshID string
	iid    string
	mbr    string
	iat    int64 // of the token that named mbr
	t      float64
}

type sentCopyEnt struct {
	to         string
	aid        string
	body       string
	expMs      int64
	size       int
	firstT     int64
	sentMs     int64
	queued     bool
	tries      int
	resentOnce bool
}

type queueItem struct {
	mid        string
	body       string
	expMs      int64
	firstT     int64
	ttlS       int
	aid        string
	size       int
	race       bool
	resentOnce bool
	tries      int
	nextTry    float64
	awayS      float64 // awayS() and the clock when it was queued (awayMost)
	since      float64
	holdUntil  float64 // its sender hears then that it still waits (QueuedNoticeHoldS); 0: nothing is held
	holdKey    string  // ... in the words for the receiver's answer
	jit        bool    // its first wait after the cell came back is set (drainSoon)
}

type deliveryRow struct {
	At     int64  `json:"at"`
	Dir    string `json:"dir"`
	Peer   any    `json:"peer"`
	PeerID any    `json:"peer_id"`
	MsgID  any    `json:"msg_id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	stored bool   // the refusal store has it, for a chat that reads it there (recordSendRefusal)
}

// ---- mesh.Host implementation on *Proxy ----

func (p *Proxy) AgentName() string { return p.Agent }

func (p *Proxy) AddMeshAid(peerAid string) {
	if peerAid == "" {
		return
	}
	p.mu.Lock()
	p.meshAids[peerAid] = true
	p.mu.Unlock()
}

// RememberAid: the registry's record names `aid` for the instance `iid` (cellAddresses.Remember).
func (p *Proxy) RememberAid(iid, aid string) { p.flows.book.Remember(iid, aid) }

func (p *Proxy) MeshWants(peerAid string) bool {
	if peerAid == "" {
		return false
	}
	p.AddMeshAid(peerAid)
	if p.mesh == nil {
		return false
	}
	if p.mesh.GrantsOn() {
		pMesh, pIID, _, ok := p.mesh.GrantsIdentity(peerAid, nil)
		if !ok {
			return false
		}
		if !p.mesh.LinkAllowed(pMesh, pIID) {
			return false
		}
		me, peer := p.me(), Who{Aid: peerAid, NoName: true} // unless local denies shut both ways
		return !(p.flows.Denied(me, peer) && p.flows.Denied(peer, me))
	}
	me := Who{Aid: p.Aid, Name: p.Agent}
	peer := Who{Aid: peerAid, NoName: true}
	if p.policyGrantsWho(me, peer) || p.policyGrantsWho(peer, me) {
		return true
	}
	return p.flowWho(me, peer) != "" || p.flowWho(peer, me) != ""
}

func (p *Proxy) OnMeshLinkUp(ml *mesh.MeshLink) {
	p.mu.Lock()
	l := p.meshLinks[ml]
	p.mu.Unlock()
	if l == nil || !l.alive.Load() {
		l = p.newMeshProxyLink(ml)
	} // else: a relayed link that retired restored (_unretire): the same link, so what went out on it stays its own
	p.mu.Lock()
	superseded := false
	if seq := ml.Seq(); seq > 0 {
		if p.meshPeerSeq == nil {
			p.meshPeerSeq = map[string]uint64{}
		}
		if !ml.Alive() {
			p.mu.Unlock()
			return
		}
		if seq < p.meshPeerSeq[ml.Peer] {
			superseded = true
		} else {
			p.meshPeerSeq[ml.Peer] = seq
		}
	}
	p.meshAids[ml.Aid] = true
	p.meshLinks[ml] = l
	if !superseded {
		p.links[ml.Peer] = l
	}
	p.mu.Unlock()
	if c := ml.Claims(); c != nil {
		p.flows.book.Remember(c.Sub, ml.Aid)
	}
	if superseded {
		return
	}
	if p.harnessPresent() {
		p.announce(l, "announce")
	}
	p.replayRcpts(l)
}

// MeshInFlight is host_in_flight: a message of ours that went out on `ml` still waits for its receipt.
func (p *Proxy) MeshInFlight(ml *mesh.MeshLink) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.meshLinks[ml]
	if l == nil {
		return false
	}
	found := false
	p.dstate.Each(func(_ string, st *dstate) {
		if st.link == l && st.state == "sent" {
			found = true
		}
	})
	return found
}

func (p *Proxy) OnMeshLinkDown(ml *mesh.MeshLink) {
	p.mu.Lock()
	if seq := ml.Seq(); seq > 0 {
		if p.meshPeerSeq == nil {
			p.meshPeerSeq = map[string]uint64{}
		}
		if seq > p.meshPeerSeq[ml.Peer] {
			p.meshPeerSeq[ml.Peer] = seq
		}
	}
	l := p.meshLinks[ml]
	delete(p.meshLinks, ml)
	var dropped map[string]*Route
	if l != nil {
		l.alive.Store(false)
		if p.links[ml.Peer] == l {
			delete(p.links, ml.Peer)
		}
		// its routes go; remembered cells (p.cells) stay
		dropped = p.dropLinkLocked(l)
	}
	p.mu.Unlock()
	if l != nil {
		p.afterLink(l, dropped)
	}
	p.RequestSync()
}

// Stopping: the proxy is shutting down.
func (p *Proxy) Stopping() bool { return p.stopping.Load() }

// CellHere is the host's side of MeshMode._here_still: a chat is still bound to an attached cell, and no other proxy took its
// run lock file (taken).
func (p *Proxy) CellHere() (why string, taken bool) {
	ep := p.attachEP
	if ep == nil {
		return "", false
	}
	if attachRunLock != nil {
		path := attachRunLockPath(ep.dir, ep.iid)
		if fi, err := os.Stat(path); err == nil {
			now, ours := pf.InoAt(path, fi), pf.InoOf(attachRunLock)
			if now != 0 && ours != 0 && now != ours { // (0: can't be told)
				return "", true
			}
		}
	}
	if !ep.boundElsewhere() {
		return "not_bound", false
	}
	return "", false
}

// LocksFree: nobody holds the proxy's lock for good (mesh.Mode.locksOrEnd asks after an unexpected error).
func (p *Proxy) LocksFree(d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if p.mu.TryLock() {
			p.mu.Unlock()
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

func (p *Proxy) OnMeshFrame(ml *mesh.MeshLink, m map[string]any) {
	p.mu.Lock()
	l := p.meshLinks[ml]
	p.mu.Unlock()
	if l == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			p.Event("drop", "reason", "bad_frame", "peer", l.Peer)
		}
	}()
	p.onFrame(l, m)
}

func (p *Proxy) OnMeshNotice(ml *mesh.MeshLink, code, reason, mid string) {
	p.mu.Lock()
	l := p.meshLinks[ml]
	p.mu.Unlock()
	if l == nil {
		return
	}
	if !inSlice(MeshCloseCodes, code) {
		code = UnacceptedReason
	} else if code == "gate_refused" && inSlice(MeshGrantReasons, reason) {
		code = reason
	} else if code == "gate_refused" && inSlice(OwnSendReasons, reason) {
		code = UnacceptedReason
	}
	p.handleMeshNotice(l, code, mid)
}

func (p *Proxy) OnMeshLinkNotice(ml *mesh.MeshLink, code string, presence bool) {
	p.mu.Lock()
	l := p.meshLinks[ml]
	p.mu.Unlock()
	if l == nil {
		l = &Link{Peer: ml.Peer, Mesh: true, MeshLink: ml, Kind: ml.Kind, Entry: &RegEntry{Aid: ml.Aid, Name: ml.Name}}
	}
	p.meshLinkNotice(l, code, presence)
}

func (p *Proxy) OnMeshLocalNotice(key, text string, quiet bool) {
	p.meshLocalNotice(key, text, "", ProxyNoticeLabel, quiet)
}

func (p *Proxy) OnMeshPolicyChanged() {
	p.RequestSync()
}

func (p *Proxy) CellIdent(aid string) (meshID, iid, mbr string, ok bool) {
	now := mono()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.cells {
		if c.aid == aid && now-c.t <= CellKeepS {
			return c.meshID, c.iid, "", true
		}
	}
	return "", "", "", false
}

func (p *Proxy) HasWaitingFor(peerAid string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, q := range p.queues {
		for _, it := range q {
			if it.aid == peerAid {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) FormatPolicyNotice(meshName string, rev *big.Int,
	beforeIn, beforeOut, afterIn, afterOut map[string]bool, nameOf func(string) string, cells bool) string {

	changed := map[string]bool{}
	for k := range beforeIn {
		if !afterIn[k] {
			changed[k] = true
		}
	}
	for k := range afterIn {
		if !beforeIn[k] {
			changed[k] = true
		}
	}
	for k := range beforeOut {
		if !afterOut[k] {
			changed[k] = true
		}
	}
	for k := range afterOut {
		if !beforeOut[k] {
			changed[k] = true
		}
	}
	peers := mesh.SortedPeerIDs(changed)
	if len(peers) == 0 {
		return ""
	}
	var lines []string
	for _, iid := range peers {
		short := iid
		if len(iid) >= 12 {
			short = iid[4:12]
		}
		nm := nameOf(iid)
		if nm != "" && meshNameShowRe.MatchString(nm) {
			nm = fmt.Sprintf("«%s» (%s)", nm, short)
		} else {
			nm = fmt.Sprintf("«%s»", short)
		}
		cutIn := beforeIn[iid] && !afterIn[iid]
		cutOut := beforeOut[iid] && !afterOut[iid]
		openIn := afterIn[iid] && !beforeIn[iid]
		openOut := afterOut[iid] && !beforeOut[iid]
		if cutIn && cutOut {
			lines = append(lines, pyFormat(MeshTexts["policy_cut_both"], map[string]string{"peer": nm}))
		} else if cutIn {
			lines = append(lines, pyFormat(MeshTexts["policy_cut_in"], map[string]string{"peer": nm}))
		} else if cutOut {
			lines = append(lines, pyFormat(MeshTexts["policy_cut_out"], map[string]string{"peer": nm}))
		}
		if openIn && openOut {
			lines = append(lines, pyFormat(MeshTexts["policy_open_both"], map[string]string{"peer": nm}))
		} else if openIn {
			lines = append(lines, pyFormat(MeshTexts["policy_open_in"], map[string]string{"peer": nm}))
		} else if openOut {
			lines = append(lines, pyFormat(MeshTexts["policy_open_out"], map[string]string{"peer": nm}))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	shown := lines
	if len(lines) > mesh.PolicyNoticeLinesMax {
		more := len(lines) - mesh.PolicyNoticeLinesMax
		shown = append(append([]string{}, lines[:mesh.PolicyNoticeLinesMax]...),
			pyFormat(MeshTexts["policy_more"], map[string]string{"n": fmt.Sprintf("%d", more)}))
	}
	mn := "this mesh"
	if meshName != "" && meshNameShowRe.MatchString(meshName) {
		mn = meshName
	}
	var head string
	if cells {
		head = pyFormat(MeshTexts["policy_head_cells"], map[string]string{"mesh": mn})
	} else {
		revStr := ""
		if rev != nil {
			revStr = " (rev " + rev.String() + ")"
		}
		head = pyFormat(MeshTexts["policy_head"], map[string]string{"mesh": mn, "rev": revStr})
	}
	return head + strings.Join(shown, " ")
}

// PeerViewInactiveFlows is write_peer_view_rows_note: under access rules, the ids of this host's live allows with one
// side this cell's agent and the other a mesh session (`a4sx mesh flows` marks them inactive, §26.6).
func (p *Proxy) PeerViewInactiveFlows() []string {
	out := []string{}
	if p.flows == nil || p.Aid == "" {
		return out
	}
	p.mu.Lock()
	aids := make(map[string]bool, len(p.meshAids))
	for a := range p.meshAids {
		aids[a] = true
	}
	p.mu.Unlock()
	seen := map[string]bool{}
	for _, f := range p.flows.Live() {
		a, _ := f.Raw["from_aid"].(string)
		b, _ := f.Raw["to_aid"].(string)
		id, ok := f.Raw["id"].(string)
		if ok && ((a == p.Aid && aids[b]) || (b == p.Aid && aids[a])) {
			if r := []rune(id); len(r) > 64 {
				id = string(r[:64])
			}
			seen[id] = true
		}
	}
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out
}

func (p *Proxy) RulesUnavailableText() string {
	return MeshTexts["rules_unavailable"]
}

func (p *Proxy) NoOutRulesText(cell, meshName string) string {
	c := "this cell"
	if cell != "" && meshNameShowRe.MatchString(cell) {
		c = cell
	}
	mn := "this mesh"
	if meshName != "" && meshNameShowRe.MatchString(meshName) {
		mn = meshName
	}
	text := pyFormat(MeshTexts["no_out_rules"], map[string]string{"cell": c, "mesh": mn})
	if c == "this cell" {
		text = strings.Replace(text, "«this cell»", "This cell", 1)
	}
	if mn == "this mesh" {
		text = strings.ReplaceAll(text, "«this mesh»", "this mesh")
	}
	return text
}

// ---- Proxy mesh policy / addressing / notice helpers ----

func (p *Proxy) newMeshProxyLink(ml *mesh.MeshLink) *Link {
	l := &Link{
		p:        p,
		Peer:     ml.Peer,
		Mesh:     true,
		MeshLink: ml,
		Kind:     ml.Kind,
		Entry:    &RegEntry{Aid: ml.Aid, Name: ml.Name},
		bucket:   NewBucket(p.rate["burst"], p.rate["per_min"]),
	}
	l.alive.Store(true)
	l.touchRx()
	return l
}

func (p *Proxy) meFor(l *Link) (aid, id string) {
	if l != nil && l.Mesh && p.mesh != nil {
		return p.mesh.Ident.Aid, p.mesh.IID
	}
	return p.Aid, p.ID
}

func (p *Proxy) grantsMesh(peerAid string) *mesh.Mode {
	if p.mesh == nil || peerAid == "" || peerAid == p.Aid || peerAid == p.mesh.Ident.Aid {
		return nil
	}
	p.mu.Lock()
	isMesh := p.meshAids[peerAid]
	p.mu.Unlock()
	if !isMesh {
		return nil
	}
	if !p.mesh.GrantsOn() {
		return nil
	}
	return p.mesh
}

func (p *Proxy) grantsFlowWho(s, d Who) (string, bool) {
	meLocal := Who{Aid: p.Aid, Name: p.Agent}
	meMesh := Who{Aid: "", Name: p.Agent}
	if p.mesh != nil {
		meMesh.Aid = p.mesh.Ident.Aid
	}
	isMe := func(w Who) bool {
		return (w.Aid != "" && (w.Aid == meLocal.Aid || (meMesh.Aid != "" && w.Aid == meMesh.Aid))) ||
			(!w.NoName && w.Name == p.Agent)
	}
	var peerAid, dir string
	if isMe(s) {
		peerAid, dir = d.Aid, "out"
	} else if isMe(d) {
		peerAid, dir = s.Aid, "in"
	} else {
		if p.grantsMesh(s.Aid) != nil || p.grantsMesh(d.Aid) != nil {
			return "", true
		}
		return "", false
	}
	gm := p.grantsMesh(peerAid)
	if gm == nil {
		return "", false
	}
	var ml *mesh.MeshLink
	p.mu.Lock()
	if rt := p.routes[peerAid]; rt != nil && rt.Link != nil && rt.Link.Mesh {
		ml = rt.Link.MeshLink
	}
	p.mu.Unlock()
	if gm.GrantsCheck(peerAid, ml, "message", dir) == "" {
		return "direct", true
	}
	if gm.GrantsCheck(peerAid, ml, "reply", dir) == "" {
		return "reply", true
	}
	return "", true
}

func (p *Proxy) policyGrantsWho(s, d Who) bool {
	if p.mesh == nil {
		return false
	}
	isMe := func(w Who) bool {
		return (w.Aid != "" && (w.Aid == p.Aid || w.Aid == p.mesh.Ident.Aid)) || (!w.NoName && w.Name == p.Agent)
	}
	var peerAid string
	if isMe(s) {
		peerAid = d.Aid
	} else if isMe(d) {
		peerAid = s.Aid
	} else {
		return false
	}
	if peerAid == "" || peerAid == p.Aid || peerAid == p.mesh.Ident.Aid {
		return false
	}
	var ml *mesh.MeshLink
	p.mu.Lock()
	if rt := p.routes[peerAid]; rt != nil && rt.Link != nil && rt.Link.Mesh {
		ml = rt.Link.MeshLink
	}
	p.mu.Unlock()
	return p.mesh.PolicyCovers(peerAid, ml)
}

func (p *Proxy) rememberCellLocked(name, aid string, l *Link) {
	if l == nil || !l.Mesh || l.MeshLink == nil {
		return
	}
	c := l.MeshLink.Claims()
	if c == nil || c.Sub == "" {
		return
	}
	p.cells[name] = &cellMem{aid: aid, meshID: c.Aud, iid: c.Sub, mbr: c.Mbr, iat: c.Iat, t: mono()}
	if len(p.cells) > CellKeepMax {
		// Evict oldest
		var oldName string
		oldT := mono() + 1
		for k, v := range p.cells {
			if v.t < oldT {
				oldT = v.t
				oldName = k
			}
		}
		if oldName != "" {
			delete(p.cells, oldName)
		}
	}
}

func (p *Proxy) cellRecLocked(name string) *cellMem {
	if _, live := p.byName[name]; live {
		return nil
	}
	c := p.cells[name]
	if c == nil || mono()-c.t > CellKeepS {
		return nil
	}
	if _, liveAid := p.routes[c.aid]; liveAid {
		return nil
	}
	return c
}

func (p *Proxy) offlineFlow(name string) bool {
	p.mu.Lock()
	c := p.cellRecLocked(name)
	_, live := p.byName[name]
	p.mu.Unlock()
	aid := ""
	if c != nil {
		aid = c.aid
	} else if !live && p.mesh != nil {
		// Parity with Python offline_flow (#2318 / N1): an unlinked peer listed by the registry
		// stays addressable even when its relay candidate temporarily clears during an outage.
		if aid = p.mesh.OnDemandAid(name); aid == "" {
			aid = p.mesh.RecordAid(name)
		}
	}
	if aid == "" {
		return false
	}
	me := Who{Aid: p.Aid, Name: p.Agent}
	if p.mesh != nil {
		me.Aid = p.mesh.Ident.Aid
	}
	peer := Who{Aid: aid, Name: name}
	if p.flows.Denied(p.me(), peer) || p.flows.Denied(me, peer) {
		return false
	}
	if p.flowWho(me, peer) != "" {
		return true
	}
	return c != nil && (p.flowWho(peer, me) != "" || p.ownRemembered(name))
}

// ownRemembered (Python policy_covers_ident): in a mesh whose rule is "your own cells", is the remembered cell name,
// offline or restarting, one of this person's? The registry's record says so while there is one; it is gone while the
// cell restarts, then the member its last verified token named does. Never for a removed cell or member. Local denies
// are the caller's.
func (p *Proxy) ownRemembered(name string) bool {
	if p.mesh == nil || p.mesh.GrantsOn() || p.mesh.TrafficPolicy() != "own" {
		return false
	}
	p.mu.Lock()
	c := p.cellRecLocked(name)
	p.mu.Unlock()
	if c == nil || c.meshID != p.mesh.MeshID || c.mbr == "" || c.mbr != p.mesh.OwnMbr() ||
		p.mesh.RememberedRevoked(c.iid, c.mbr, c.iat) {
		return false
	}
	own, listed := p.mesh.ListedOwn(c.iid)
	return own || !listed
}

// namedForbidden (Python _named_forbidden): name leads to no address; does the registry list cells of that name, and do
// the person's own blocks or the mesh's rules forbid every one of them? Then the refusal says so, never "offline".
func (p *Proxy) namedForbidden(name string) bool {
	if p.mesh == nil {
		return false
	}
	me := p.me()
	aids := p.mesh.NamedAids(name)
	for _, a := range aids {
		if p.flows.Denied(me, Who{Aid: a, Name: name}) {
			continue
		}
		if p.mesh.GrantsOn() {
			if p.mesh.GrantsCheck(a, nil, "message", "out") == "" {
				return false
			}
		} else if p.mesh.PolicyCovers(a, nil) || p.flowWho(Who{Aid: p.mesh.Ident.Aid, Name: p.Agent}, Who{Aid: a, Name: name}) == "direct" {
			return false
		}
	}
	return len(aids) > 0
}

func senderWhere(l *Link) string {
	if l == nil || !l.Mesh {
		return ""
	}
	if l.Kind == "island" {
		return fmt.Sprintf(MeshPeerWhereText, "this")
	}
	return fmt.Sprintf(MeshPeerWhereText, "another")
}

func senderLabel(name string, l *Link) string {
	where := senderWhere(l)
	if where == "" {
		return name + " (unverified)"
	}
	label := fmt.Sprintf("%s (%s)", name, where)
	if len([]rune(label)) <= FromNameMax {
		return label
	}
	return name + " (mesh)"
}

func frameTooLarge(body string) bool {
	// Conservative check matching Python's 256 KiB encoded mesh frame cap
	return len(body)+4096 > mesh.FrameMax
}

func (p *Proxy) handleMeshNotice(l *Link, code, mid string) {
	if mid == "" {
		return
	}
	p.mu.Lock()
	var hit *outboxEnt
	if h, ok := p.outbox.Get(mid); ok && h.peer == l.Peer {
		p.outbox.Pop(mid)
		hc := h
		hit = &hc
		p.drainAnswerLocked(mid, "refused", false) // the sender is told: the drain goes on
	}
	p.mu.Unlock()
	if hit != nil {
		p.dropCopy(mid)
		p.notifySender(hit.target, code, mid, false, true)
	}
}

func (p *Proxy) meshLocalNotice(key, text, sock, label string, quiet bool, short ...string) {
	now := mono()
	p.mu.Lock()
	last, ok := p.meshNotice[key]
	if ok && now-last < MeshNoticeDedupS {
		p.mu.Unlock()
		return
	}
	if !p.harnessPresent() {
		p.mu.Unlock()
		return
	}
	p.meshNotice[key] = now
	if sock == "" {
		sock = p.noteSock
	}
	p.mu.Unlock()
	info := &deliverInfo{}
	if sock != "" || !p.usesMirrors() {
		nid := ccproto.UUID4()
		full := fmt.Sprintf(MeshNoticeWrapText, text, Marker(nid))
		o := deliverOpts{notice: true, info: info}
		if len(short) > 0 {
			o.short = short[0]
		}
		if p.Deliver(label, sock, "prompting", full, nid, o) {
			p.Event("mesh_notice", "key", key, "nid", nid)
			return
		}
	}
	// #3123 review D1: not delivered, so not "said" for MeshNoticeDedupS (unless a later call marked it since).
	// N1: one that may be in the session (uncertain) stays said, so a flapping link never repeats it per flap.
	if info.Uncertain {
		return
	}
	p.mu.Lock()
	if p.meshNotice[key] == now {
		delete(p.meshNotice, key)
	}
	p.mu.Unlock()
}

func (p *Proxy) unconfirmedTo(peer string) bool {
	if peer == "" {
		return false
	}
	now := mono()
	p.mu.Lock()
	defer p.mu.Unlock()
	found := false
	p.dstate.Each(func(_ string, st *dstate) {
		if !found && st.peer == peer && !st.caps && now-st.t < RcptWaitS {
			found = true
		}
	})
	if found {
		return true
	}
	p.swept.Each(func(_ string, sw sweptEnt) {
		if !found && sw.peer == peer && now-sw.t < 120.0 {
			found = true
		}
	})
	return found
}

func (p *Proxy) meshLinkName(l *Link) string {
	if l == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, rt := range p.routes {
		if rt.Origin == l.Peer && rt.Name != "" {
			return rt.Name
		}
	}
	if l.Entry != nil && l.Entry.Name != "" {
		return l.Entry.Name
	}
	if l.MeshLink != nil && l.MeshLink.Name != "" {
		return l.MeshLink.Name
	}
	for name, c := range p.cells {
		if c.iid == l.Peer {
			return name
		}
	}
	return ""
}

func (p *Proxy) meshLinkNotice(l *Link, code string, presence bool) {
	text, ok := MeshNotices[code]
	if !ok || text == "" {
		return
	}
	unconfirmed := false
	if (inSlice(MeshPresenceCodes, code) || presence) && !p.presenceNotices {
		unconfirmed = p.unconfirmedTo(l.Peer)
		if !unconfirmed {
			p.Event("mesh_notice_presence_muted", "peer", l.Peer, "code", code)
			return
		}
		p.Event("mesh_notice_presence_kept", "peer", l.Peer, "code", code, "why", "unconfirmed")
	}
	if p.mesh != nil && (code == "token_expired" || code == "keepalive_timeout" || code == "gate_refused" || code == "leaving") &&
		p.mesh.PolicyCutRecent(l.Peer) {
		p.Event("mesh_notice_policy_cut", "peer", l.Peer, "code", code)
		return
	}
	p.mu.Lock()
	cur := p.links[l.Peer]
	p.mu.Unlock()
	if code == "leaving" && cur != nil && cur != l && cur.Alive() {
		p.Event("mesh_notice_duplicate_link", "peer", l.Peer)
		return
	}
	name := p.meshLinkName(l)
	gone := ""
	if code == "revoked" && l.MeshLink != nil && l.MeshLink.GoneWhy != "" {
		gone = MeshPeerGoneTexts[l.MeshLink.GoneWhy]
	}
	if gone != "" {
		cellName := name
		if cellName == "" {
			cellName = l.Peer
		}
		text = pyFormat(gone, map[string]string{"cell": cellName})
	}
	if unconfirmed {
		text = text + " " + MeshTexts["presence_unconfirmed"]
	}
	if gone == "" {
		if name != "" {
			sid := l.Peer
			if strings.HasPrefix(sid, "ins_") && len(sid) >= 12 {
				sid = sid[4:12]
			} else if len(sid) > 8 {
				sid = sid[:8]
			}
			if sid != "" {
				text = "«" + name + "» (" + sid + "): " + text
			} else {
				text = name + ": " + text
			}
		} else {
			text = fmt.Sprintf(CellInstanceIDText, l.Peer, text)
		}
	}
	short, about := "", name
	if about == "" {
		about = l.Peer
	}
	if unconfirmed { // the two that tell of a message that may not have arrived, or didn't
		short = shortNotice("not_confirmed", about, "", 0)
	} else if code == "gate_refused" {
		short = shortNotice("not_delivered", about, "", 0)
	}
	p.mu.Lock()
	m := p.mirrors[name]
	p.mu.Unlock()
	if m != nil && m.Sock != "" {
		p.meshLocalNotice(l.Peer+":"+code, text, m.Sock, name+" (proxy notice)", false, short)
	} else {
		p.meshLocalNotice(l.Peer+":"+code, text, "", ProxyNoticeLabel, false, short)
	}
}

// ---- Offline sender queue & sent-copy requeue (#2130 Phase 3 / #2165 / #2434) ----

func (p *Proxy) saveSentCopy(msgID, target, aid, body string, expMs int64, firstT int64, queued bool, tries int) {
	p.saveSentCopyOpt(msgID, target, aid, body, expMs, firstT, queued, tries, false)
}

func (p *Proxy) saveSentCopyOpt(msgID, target, aid, body string, expMs int64, firstT int64, queued bool, tries int, resentOnce bool) {
	if p.mesh == nil {
		return
	}
	size := len(body)
	nowMsV := nowMs()
	p.mu.Lock()
	defer p.mu.Unlock()
	if firstT == 0 {
		firstT = p.sentStampLocked()
	}
	if old, ok := p.sentCopy.Pop(msgID); ok {
		p.sentCopyBytes -= old.size
	}
	p.sentCopy.Set(msgID, &sentCopyEnt{
		to: target, aid: aid, body: body, expMs: expMs, size: size,
		firstT: firstT, sentMs: nowMsV, queued: queued, tries: tries, resentOnce: resentOnce,
	})
	p.sentCopyBytes += size
	for p.sentCopy.Len() > SentCopyMax || p.sentCopyBytes > SentCopyBytesMax {
		if _, evicted, ok := p.sentCopy.PopFront(); ok {
			p.sentCopyBytes -= evicted.size
		} else {
			break
		}
	}
}

func (p *Proxy) dropCopy(msgID string) *sentCopyEnt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropCopyLocked(msgID)
}

func (p *Proxy) dropCopyLocked(msgID string) *sentCopyEnt {
	if c, ok := p.sentCopy.Pop(msgID); ok {
		p.sentCopyBytes -= c.size
		return c
	}
	return nil
}

func (p *Proxy) queueOffline(target, aid, body, msgID string, expMs int64, frontT int64, textKey string, quiet, race bool, raceFrom int64, tries int) bool {
	return p.queueOfflineOpt(target, aid, body, msgID, expMs, frontT, textKey, quiet, race, raceFrom, tries, false)
}

func (p *Proxy) queueOfflineOpt(target, aid, body, msgID string, expMs int64, frontT int64, textKey string, quiet, race bool, raceFrom int64, tries int, resentOnce bool) bool {
	if p.stopping.Load() || p.mesh == nil || aid == "" {
		return false
	}
	d := p.mesh.Delivery()
	if d.Offline != "queue" {
		d.QueueMax = mesh.DeliveryQueueDefault
		d.Overflow = "drop_newest"
	}
	nowMsV := nowMs()
	if expMs == 0 {
		expMs = nowMsV + int64(d.TTLS)*1000
	}
	if race {
		rf := raceFrom
		if rf == 0 {
			rf = nowMsV
		}
		capMs := rf + int64(RaceRequeueMaxS*1000)
		if capMs < expMs {
			expMs = capMs
		}
	}
	if frameTooLarge(body) {
		p.notifySender(target, "too_large", msgID, true, true)
		return true
	}
	size := len(body)
	item := &queueItem{
		mid: msgID, body: body, expMs: expMs, firstT: frontT, ttlS: d.TTLS, aid: aid, size: size, race: race,
		resentOnce: resentOnce, awayS: p.awayS(), since: p.queueMono(),
	}
	if !quiet && textKey == "" { // #3041: chosen by this cell's own state now (queue_offline's local_fault)
		textKey = p.queuedTextKeyFor(aid)
		if textKey == "queued" && frontT == 0 && p.mesh.OnDemandReach(aid) {
			item.holdUntil = item.since + QueuedNoticeHoldS
		}
	}
	held := item.holdUntil > 0 // the item is the queue's from now on

	var fullCount int
	isFull := false
	totalFull := false
	var bumped *queueItem

	p.mu.Lock()
	q := p.queues[target]
	for _, x := range q {
		if x.mid == msgID {
			p.mu.Unlock()
			return true
		}
	}
	if frontT == 0 {
		item.firstT = p.sentStampLocked()
	}
	if frontT > 0 {
		p.queueInOrderLocked(target, item)
		if _, live := p.byName[target]; live {
			item.tries = tries + 1
			item.nextTry = p.queueMono() + retryWait(item.tries)
		}
	} else if p.queueBytes+size > DeliveryQueueBytesMax {
		isFull, totalFull, fullCount = true, true, len(q)
	} else if len(q) >= d.QueueMax {
		if d.Overflow == "drop_oldest" {
			bumped = q[0]
			q = q[1:]
			p.queueBytes -= bumped.size
			q = append(q, item)
			p.queues[target] = q
			p.queueBytes += size
		} else {
			isFull, fullCount = true, len(q)
		}
	} else {
		q = append(q, item)
		p.queues[target] = q
		p.queueBytes += size
	}
	p.mu.Unlock()

	if isFull {
		p.outcome("out", target, nil, msgID, "refused", "queue_full")
		msg, key := "", "queue_full"
		if totalFull {
			key = "queue_full_total"
			msg = p.deliveryText(key, target, nil)
		} else {
			msg = p.deliveryText(key, target, map[string]string{"n": fmt.Sprintf("%d", fullCount)})
		}
		p.tellSender(target, msgID, msg, true, true, deliveryShort(key, target, "", 0))
		return true
	}
	if bumped != nil {
		p.outcome("out", target, nil, bumped.mid, "refused", "queue_full")
		p.tellSender(target, bumped.mid, p.deliveryText("queue_bumped", target,
			map[string]string{"n": strconv.Itoa(d.QueueMax)}), false, true, deliveryShort("queue_bumped", target, "", 0))
	}
	p.Event("queued", "name", target, "msg_id", msgID, "race", race)
	p.wakeWatch() // noted at once (unsent)
	if !quiet {
		p.outcome("out", target, nil, msgID, "queued", "")
	}
	if !quiet && !held {
		until := formatExpUTC(expMs)
		p.tellSender(target, msgID, p.deliveryText(textKey, target, map[string]string{"until": until}), frontT == 0, false,
			deliveryShort(textKey, target, until, 0))
	}
	p.mesh.RelayDemand(aid)
	return true
}

func (p *Proxy) requeueSent(msgID string, late, quiet, race, paced bool) bool {
	return p.requeueSentOpt(msgID, late, quiet, race, paced, false)
}

func (p *Proxy) requeueSentOpt(msgID string, late, quiet, race, paced, resentOnce bool) bool {
	c := p.dropCopy(msgID)
	if c == nil || c.expMs <= nowMs() || p.mesh == nil {
		return false
	}
	if race && float64(nowMs()-c.sentMs) >= RaceRequeueMaxS*1000 {
		return false
	}
	if curAid := p.cellAid(c.to); curAid != "" && curAid != c.aid {
		return false
	}
	ro := resentOnce || c.resentOnce
	if paced {
		return p.queueOfflineOpt(c.to, c.aid, c.body, msgID, c.expMs, c.firstT, "", true, false, 0, c.tries, ro)
	}
	tk := "requeued"
	if late {
		tk = "requeued_late"
	}
	return p.queueOfflineOpt(c.to, c.aid, c.body, msgID, c.expMs, c.firstT, tk, quiet, race, c.sentMs, c.tries, ro)
}

// drainQueue delivers what waits for target, oldest first, at its pace, each message after the answer to the one
// before it. It returns, keeping the rest, when a message isn't due yet, the pace is used up (queueTick goes on once
// it is due: nothing sleeps for it) or target can't take it now. One drain per target at a time.
func (p *Proxy) drainQueue(target string) {
	p.mu.Lock()
	if p.draining[target] {
		p.mu.Unlock()
		return
	}
	p.draining[target] = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.draining, target)
		delete(p.inHand, target)
		p.mu.Unlock()
	}()
	p.unsent.goes(target)

	for {
		nowMsV := nowMs()
		nowM := p.queueMono()
		p.mu.Lock()
		q := p.queues[target]
		if len(q) == 0 {
			delete(p.queues, target)
			delete(p.drainPace, target) // a later backlog paces anew
			p.mu.Unlock()
			return
		}
		it := q[0]
		if it.expMs <= nowMsV {
			q = q[1:]
			p.queueBytes -= it.size
			if len(q) == 0 {
				delete(p.queues, target)
			} else {
				p.queues[target] = q
			}
			p.mu.Unlock()
			p.queueExpired(target, it)
			continue
		}
		if it.nextTry > nowM {
			p.mu.Unlock()
			return
		}
		pace := p.drainPace[target]
		if pace == nil {
			pace = p.drainPacing()
			p.drainPace[target] = pace
		}
		if !pace.Take() {
			it.nextTry = nowM + pace.Wait()
			p.mu.Unlock()
			return
		}
		q = q[1:]
		p.queueBytes -= it.size
		if len(q) == 0 {
			delete(p.queues, target)
		} else {
			p.queues[target] = q
		}
		holdUntil := it.holdUntil
		it.holdUntil = 0
		if p.inHand == nil {
			p.inHand = map[string]*queueItem{}
		}
		p.inHand[target] = it
		p.mu.Unlock()

		slot := p.drainSlotFor(it.mid) // before the send: an answer that comes back at once is never missed
		res := p.sendOutMeshOpt(target, it.body, it.mid, it.expMs, true, it.firstT, it.tries, it.aid, it.resentOnce)
		if answer := p.drainWait(it.mid, slot, res == ""); res == "" {
			res = answer
		}
		if res == "other_cell" { // another cell took the name meanwhile
			p.notifySender(target, "gone", it.mid, false, true)
			continue
		}
		if res == "requeue_race" { // #2434: lost in a reconnect race or gated link drop: again, quietly
			it.race = true
			if slot.resentOnce {
				it.resentOnce = true
			}
			it.expMs = min(it.expMs, slot.raceMs+int64(RaceRequeueMaxS*1000))
			p.Event("queued", "name", target, "msg_id", it.mid, "race", true)
		}
		if res != "" { // offline again, or it can't take it now: back in its place, tried again later
			it.tries++
			it.nextTry = p.queueMono() + retryWait(it.tries)
			if holdUntil > 0 && (res == "requeue" || res == "requeue_race") { // the others have their own words
				it.holdAgain(holdUntil, slot.why, p.queueMono())
			}
			p.mu.Lock()
			p.queueInOrderLocked(target, it)
			p.mu.Unlock()
			p.outcome("out", target, nil, it.mid, "queued", "requeued")
			if res == "requeue_late" { // reported "not confirmed" before: said now that it is back in the queue
				until := formatExpUTC(it.expMs)
				p.tellSender(target, it.mid, p.deliveryText("requeued_late", target,
					map[string]string{"until": until}), false, false, deliveryShort("requeued_late", target, until, 0))
			}
			return
		}
		p.Event("dequeued", "name", target, "msg_id", it.mid)
	}
}

func (p *Proxy) queueTick() {
	for _, t := range p.queueDue() {
		go p.drainQueue(t)
	}
}

// queueDue drops the queued messages whose time is up (their senders are told) and returns the cells whose backlog
// goes on now.
func (p *Proxy) queueDue() []string {
	nowMsV := nowMs()
	nowM := p.queueMono()
	var expired []*queueItem
	var expTargets []string
	var readyTargets []string
	var late []heldNotice

	p.mu.Lock()
	for target, q := range p.queues {
		var keep []*queueItem
		for _, it := range q {
			if it.expMs <= nowMsV {
				p.queueBytes -= it.size
				expired = append(expired, it)
				expTargets = append(expTargets, target)
			} else {
				keep = append(keep, it)
			}
		}
		if len(keep) == 0 {
			delete(p.queues, target)
			if !p.draining[target] {
				delete(p.drainPace, target)
			}
			continue
		}
		p.queues[target] = keep
		late = append(late, p.holdDueLocked(target, keep, nowM)...)
		if _, live := p.byName[target]; live && !p.draining[target] && p.harnessPresent() {
			if keep[0].nextTry <= nowM {
				readyTargets = append(readyTargets, target)
			}
		}
	}
	p.mu.Unlock()

	for i, it := range expired {
		p.queueExpired(expTargets[i], it)
	}
	for _, h := range late {
		p.sayHeld(h)
	}
	return readyTargets
}

// queueExpired is _queue_expired: a queued message ran out of time. One sent again after a reconnect race (#2434)
// may have arrived with its first copy: its sender hears the honest "may not have arrived" ("lost"), not "expired",
// and a receipt that comes later still corrects it, as that notice says (lateFinal, via swept).
func (p *Proxy) queueExpired(target string, it *queueItem) {
	p.mu.Lock()
	resent := it.race || p.resentLocked(it.mid, it.resentOnce)
	p.mu.Unlock()
	if resent {
		p.mu.Lock()
		var toPeer [2]string
		found := false
		if p.racePeers != nil {
			toPeer, found = p.racePeers.Pop(it.mid)
		}
		if found {
			p.sweptAddLocked(it.mid, &dstate{to: toPeer[0], peer: toPeer[1]})
		}
		p.mu.Unlock()
		p.outcome("out", target, nil, it.mid, "lost", "link_down")
		p.sayFrom(target, NoticePrefix+RcptText(target, "lost", "")+"\n[a4sx msg "+Marker(it.mid)+"]", "lost-"+it.mid,
			rcptShort(target, "lost", ""))
		return
	}
	key, reason := queueExpiredTextKey(p.localFault(), p.awayMost(it)), "queue_ttl"
	if key == "queue_expired" && p.mesh != nil && p.mesh.RelayDeclines(it.aid) {
		key, reason = "queue_expired_declined", "queue_declined" // its own: sending it again helps nothing there (unsentTogether)
	}
	p.outcome("out", target, nil, it.mid, "expired", reason)
	p.tellSender(target, it.mid, p.deliveryText(key, target, map[string]string{"ttl": FmtDur(it.ttlS)}), false, true,
		deliveryShort(key, target, "", it.ttlS))
}

func formatExpUTC(expMs int64) string {
	t := time.UnixMilli(expMs).UTC()
	now := time.Now().UTC()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04")
	}
	return t.Format("2006-01-02 15:04")
}

func (p *Proxy) deliveryText(key, peer string, extra map[string]string) string {
	tmpl, ok := DeliveryTexts[key]
	if !ok {
		return peer + ": " + key
	}
	vals := map[string]string{"p": peer, "m": "this mesh"}
	if p.mesh != nil {
		lbl := p.mesh.MeshLabel()
		if lbl != "" && lbl != p.mesh.MeshID {
			vals["m"] = "mesh «" + lbl + "»"
			vals["mc"] = lbl
		} else {
			vals["mc"] = p.mesh.MeshID
		}
	} else {
		vals["mc"] = "MESH"
	}
	for k, v := range extra {
		vals[k] = v
	}
	return pyFormat(tmpl, vals)
}

// tellSender: a4sx's fixed text about our message msgID. short: its short form (deliveryShort), or "".
// failed: at a send, neither sent nor kept.
func (p *Proxy) tellSender(target, msgID, text string, atSend, failed bool, short string) {
	full := fmt.Sprintf(MeshNoticeWrapText, text, Marker(msgID))
	if atSend && p.answerNotice(msgID, full, failed) {
		return
	}
	p.mu.Lock()
	nid, _ := p.nativeOut.Get(msgID)
	p.mu.Unlock()
	if atSend && nid != "" && p.senderNotice(target, nid, full, "deliv-"+msgID, true, failed, short) {
		return
	}
	p.sayFrom(target, full, "deliv-"+msgID, short)
}

func (p *Proxy) writeDeliveries(force bool) {
	if p.mesh == nil || p.mesh.Ident == nil || p.mesh.Ident.Dir == "" {
		return
	}
	now := mono()
	p.mu.Lock()
	if !p.deliveriesDirty || (!force && now-p.deliveriesAt < 2.0) {
		p.mu.Unlock()
		return
	}
	rows := make([]deliveryRow, len(p.deliveries))
	copy(rows, p.deliveries)
	p.deliveriesDirty = false
	p.deliveriesAt = now
	p.mu.Unlock()

	harness, _ := p.conf["harness"].(string)
	if harness == "" {
		harness = "claude"
	}
	doc := map[string]any{
		"v":           1,
		"mesh_id":     p.mesh.MeshID,
		"instance_id": p.mesh.IID,
		"agent":       p.Agent,
		"at":          time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"rows":        rows,
		"harness":     harness,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return
	}
	path := filepath.Join(p.mesh.Ident.Dir, "deliveries.json")
	writePrivateAtomic(path, b)
}

// writePrivateAtomic replaces path with b as Python's `_open_private(tmp, "w")` + os.replace do, with a temp name
// of its own per write (concurrent writers never share one), created new (O_EXCL), opened without following a
// link, mode 0600; the temp file is removed when anything fails.
func writePrivateAtomic(path string, b []byte) bool {
	tmp := fmt.Sprintf("%s.%d.%s.tmp", path, os.Getpid(), TokenHex(8))
	f, err := pf.OpenNoFollow(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil || cerr != nil || pf.ReplacePrivateState(tmp, path) != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}

func (p *Proxy) msgExpiry(l *Link, fr map[string]any) (int64, bool) {
	if p.mesh == nil || l == nil || !l.Mesh {
		return 0, false
	}
	expF, ok := pyjson.Number(fr["exp"])
	if !ok {
		return 0, false
	}
	return int64(expF), true
}

func (p *Proxy) replayOneRcpt(l *Link, ent *rcptEnt) bool {
	p.mu.Lock()
	last := ent.last
	p.mu.Unlock()
	if last == nil || l == nil || !l.Alive() {
		return false
	}
	fr := pyjson.Obj{{"v", V}, {"op", "rcpt"}, {"msg_id", ent.mid}, {"status", last[0]}}
	if last[1] != "" && inList(last[1], RcptDetails) {
		fr = append(fr, pyjson.KV{K: "detail", V: last[1]})
	}
	if !l.Send(fr) {
		return false
	}
	p.mu.Lock()
	ent.link = l
	ent.sentOn = l
	p.mu.Unlock()
	p.Event("rcpt_replayed", "peer", l.Peer, "msg_id", ent.mid, "status", last[0])
	return true
}

func (p *Proxy) replayRcpts(l *Link) {
	if l == nil || !l.Mesh {
		return
	}
	now := mono()
	p.mu.Lock()
	var list []*rcptEnt
	p.nativeIn.Each(func(_ string, ent *rcptEnt) {
		if ent.link != nil && ent.link.Peer == l.Peer && now-ent.t < RcptKeepS && ent.last != nil && ent.sentOn != l {
			list = append(list, ent)
		}
	})
	p.mu.Unlock()
	for _, ent := range list {
		p.replayOneRcpt(l, ent)
	}
}

// replayRcptFor is replay_rcpt_for (#2434, spec §28.8 "Reconnect races"): the sender sent `mid` again (its link was
// closed as a duplicate, or retired, before our receipt reached it): the message's latest receipt goes again over
// `l`, so the sender's resend is confirmed instead of waiting out RcptWaitS. Only to the same peer instance the
// message first came from, also for one the agent host holds; nothing when no receipt was said yet (the coming one
// goes to the live link, sendRcpt).
func (p *Proxy) replayRcptFor(l *Link, mid string) {
	if l == nil {
		return
	}
	var holds []*rcptEnt
	if hh := p.hostHold; hh != nil {
		hh.mu.Lock()
		hh.held.Each(func(_ string, h *held) {
			if h.ent != nil {
				holds = append(holds, h.ent)
			}
		})
		hh.mu.Unlock()
	}
	p.mu.Lock()
	var hit *rcptEnt
	match := func(ent *rcptEnt) {
		if hit == nil && ent.mid == mid && ent.link != nil && ent.link.Peer == l.Peer && ent.last != nil {
			hit = ent
		}
	}
	p.nativeIn.Each(func(_ string, ent *rcptEnt) { match(ent) })
	for _, ent := range holds {
		match(ent)
	}
	p.mu.Unlock()
	if hit != nil {
		p.replayOneRcpt(l, hit)
	}
}

// buildMeshConfig builds mesh.Config from p.conf["mesh"] (from --config or CLI --mesh-* flags).
func buildMeshConfig(p *Proxy, raw map[string]any) (mesh.Config, error) {
	str := func(k string) string {
		s, _ := raw[k].(string)
		return s
	}
	key := str("key") // MainRun read it: the launcher's fd (--mesh) or the 0600 --config key_file
	cfg := mesh.Config{
		MeshID:          str("mesh_id"),
		Tier:            str("tier"),
		Registry:        str("registry"),
		Issuer:          str("issuer"),
		KeyRoot:         str("key_root"),
		Key:             key,
		Agent:           str("agent"),
		Cell:            str("cell"),
		ClientVersion:   str("client_version"),
		AllowLoopback:   raw["allow_loopback"] == true,  // set by MainRun: --config and the env, both (never --mesh)
		NoRelayUpgrade:  raw[noRelayUpgradeKey] == true, // set by MainRun only: --config and the env
		PresenceNotices: truthy(raw["presence_notices"]),
		Relay:           truthy(raw["relay"]),
		KeepSignins:     truthy(raw["keep_signins"]),
		DeliveryTTLMin:  func() float64 { return DeliveryTTLMinS },
	}
	// --config `launch` (MeshMode.__init__); --mesh-launch-mode is parsed in cli.go
	cfg.LaunchMode = mesh.LaunchModeFromConfig(raw["launch"])
	if cfg.Agent == "" {
		cfg.Agent = p.Agent
	}
	switch lv := raw["listen"].(type) {
	case []any:
		if len(lv) >= 2 {
			cfg.ListenHost, _ = lv[0].(string)
			if port, ok := pyjson.Int(lv[1]); ok {
				cfg.ListenPort = int(port)
				cfg.ListenEnd = int(port)
			}
		}
		if len(lv) >= 3 {
			if endP, ok := pyjson.Int(lv[2]); ok {
				cfg.ListenEnd = int(endP)
			}
		}
	case string:
		if lv != "" {
			h, pStr, ok := strings.Cut(lv, ":")
			if ok {
				cfg.ListenHost = h
				if lo, hi, hasRange := strings.Cut(pStr, "-"); hasRange {
					if a, err := strconv.Atoi(lo); err == nil {
						cfg.ListenPort = a
					}
					if b, err := strconv.Atoi(hi); err == nil {
						cfg.ListenEnd = b
					}
				} else if a, err := strconv.Atoi(pStr); err == nil {
					cfg.ListenPort = a
					cfg.ListenEnd = a
				}
			}
		}
	}
	if tm, ok := raw["timing"].(map[string]any); ok {
		cfg.Timing = map[string]float64{}
		for k, v := range tm {
			if f, ok := pyjson.Number(v); ok {
				cfg.Timing[k] = f
			}
		}
	}
	if lifs, ok := raw["lan_interfaces"].([]any); ok {
		for _, x := range lifs {
			if n, ok := x.(string); ok && len(cfg.LanInterfaces) < mesh.LanIfMax {
				cfg.LanInterfaces = append(cfg.LanInterfaces, n)
			}
		}
	}
	return cfg, nil
}

func inSlice(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}
