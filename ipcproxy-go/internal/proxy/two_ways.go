package proxy

// Two cells of one computer that share a mesh have two connections, a local one and one through the mesh. Which of the
// two counts for a name: the mesh one when both are known to be the same cell, else the live local one, whichever came
// first. Functions as in ipc_proxy.py (_same_cell and the ones below it there).

const (
	RouteWaitNameMax = 8 // mesh announcements kept for one name while a local cell has it, and in all (keepWaitingLocked)
	RouteWaitMax     = 256
)

// routeLocalAgainS: after a withdrawal in the mesh the local announcement comes again: two links, no order.
var routeLocalAgainS = []float64{1, 5}

// localWay is the local address of a cell whose name goes over the mesh: the link and launch it had or announced there.
type localWay struct {
	link        *Link
	aid, launch string
}

type waitKey struct{ name, peer string }

type waitingAnn struct {
	link *Link
	fr   map[string]any
}

// twoWays is what the proxy keeps for this (under p.mu).
type twoWays struct {
	self  [2]string // this cell's own id and address in its mesh, as its local announcements say them; "" before it has one
	waits map[waitKey]waitingAnn
	quiet map[*Link]string      // mesh links that this cell isn't announced on: a local cell has that name (hush)
	again map[*Link][]float64   // when to announce on a local link again
	here  *OMap[string, string] // the addresses of cells of this computer -> the one each has in a mesh ("": it didn't say)
}

// hereLocked notes a cell of this computer and the address it has in a mesh once it said so. p.mu held.
func (p *Proxy) hereLocked(aid string, l *Link) {
	if p.ways.here == nil {
		p.ways.here = NewOMap[string, string]()
	}
	was, _ := p.ways.here.Pop(aid)
	if l.meshCell[1] != "" {
		was = l.meshCell[1]
	}
	p.ways.here.Set(aid, was)
	for p.ways.here.Len() > RcptTrackMax {
		p.ways.here.PopFront()
	}
}

// anotherCell (_another_cell): is the cell that has the name now (aid) another one than the one a message was written to
// (wrote)? Then the message never goes there. A cell of this computer that starts again, or goes on over its mesh or
// back, is still the same. "": not known, or nobody there.
func (p *Proxy) anotherCell(wrote, aid string) bool {
	if wrote == "" || aid == "" || wrote == aid {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ways.here == nil {
		return true
	}
	wroteMesh, was := p.ways.here.Get(wrote)
	aidMesh, is := p.ways.here.Get(aid)
	return !(was && (is || wroteMesh == aid) || is && aidMesh == wrote)
}

// meshCellKnown: the links of this computer hear which session of the mesh this cell is (sameCell). Called before the
// mesh starts and whenever a registration gives this cell another id, never under a lock.
func (p *Proxy) meshCellKnown(iid, aid string) {
	if iid == "" {
		return
	}
	p.mu.Lock()
	p.ways.self = [2]string{iid, aid}
	p.mu.Unlock()
	if !p.harnessPresent() {
		return
	}
	for _, l := range p.linkList() {
		if l.Alive() && !l.Mesh {
			p.announce(l, "announce")
		}
	}
}

// sameCell: is the cell on a link of this computer the very one on ml? The handshake proves the mesh one's id and
// address; the local one says its own (`mesh_cell`). An older a4sx doesn't: not known, so no. It counts for nothing
// else than whose name this is. p.mu held.
func sameCell(local, ml *Link) bool {
	return local != nil && ml != nil && !local.Mesh && ml.Mesh && ml.Entry != nil && local.meshCell[0] != "" &&
		local.meshCell == [2]string{ml.Peer, ml.Entry.Aid}
}

// keepWaitingLocked keeps a mesh announcement for a name that a live local cell has: it is taken as soon as that one says
// it is the same cell, or is gone. By name and peer, so no other cell can push it out.
func (p *Proxy) keepWaitingLocked(name string, l *Link, fr map[string]any) {
	if p.ways.waits == nil {
		p.ways.waits = map[waitKey]waitingAnn{}
	}
	key, n := waitKey{name, l.Peer}, 0
	for k := range p.ways.waits {
		if k.name == name {
			n++
		}
	}
	if _, has := p.ways.waits[key]; has || (len(p.ways.waits) < RouteWaitMax && n < RouteWaitNameMax) {
		p.ways.waits[key] = waitingAnn{l, fr}
	}
}

// hush: while a local cell has name, this cell isn't announced on ml, whose cell has that name too: an older a4sx there
// may be that same cell, and would answer here over a connection that doesn't count.
func (p *Proxy) hush(name string, ml, local *Link) {
	ml.annMu.Lock()
	p.mu.Lock()
	_, had := p.ways.quiet[ml]
	if p.ways.quiet == nil {
		p.ways.quiet = map[*Link]string{}
	}
	p.ways.quiet[ml] = name
	p.mu.Unlock()
	told := ml.told == "announce"
	if told {
		p.announceLocked(ml, "announce") // = withdraw
	}
	ml.annMu.Unlock()
	if !had {
		p.Event("mesh_quiet", "name", name, "peer", ml.Peer)
	}
	if told && p.harnessPresent() { // it lost its route to us: the local one again, now and twice more
		now, at := mono(), []float64{}
		for _, s := range routeLocalAgainS {
			at = append(at, now+s)
		}
		p.mu.Lock()
		if p.ways.again == nil {
			p.ways.again = map[*Link][]float64{}
		}
		p.ways.again[local] = at
		p.mu.Unlock()
		p.wakeWatch()
		p.announce(local, "announce")
	}
}

// takeWaiting: once no live local cell stands in the way of name, its mesh links hear of this cell again, and the mesh
// announcement that waited is taken.
func (p *Proxy) takeWaiting(name string) {
	var free []*Link
	var take *waitingAnn
	p.mu.Lock()
	rt := p.routes[p.byName[name]]
	for l, n := range p.ways.quiet {
		if n == name && (p.routeStaleLocked(rt, l) || rt.Link.Mesh) {
			delete(p.ways.quiet, l)
			free = append(free, l)
		}
	}
	for k, w := range p.ways.waits {
		if k.name == name && w.link.Alive() && p.links[k.peer] == w.link && p.routeStaleLocked(rt, w.link) {
			delete(p.ways.waits, k)
			take = &w
			break
		}
	}
	p.mu.Unlock()
	for _, l := range free {
		if l.Alive() && p.harnessPresent() {
			p.announce(l, "announce")
		}
	}
	if take != nil {
		p.takeAnnounce(take.link, take.fr, "announce", true)
	}
}

// localAgain sends the announcements that hush still owes on local links.
func (p *Proxy) localAgain() {
	var due []*Link
	now := mono()
	p.mu.Lock()
	for l, at := range p.ways.again {
		if len(at) > 0 && at[0] <= now {
			at = at[1:]
			p.ways.again[l] = at
			due = append(due, l)
		}
		if len(at) == 0 || !l.Alive() {
			delete(p.ways.again, l)
		}
	}
	p.mu.Unlock()
	for _, l := range due {
		if l.Alive() && p.harnessPresent() {
			p.announce(l, "announce")
		}
	}
}

// localBeforeLocked: src names the local address of a cell whose name now goes over the mesh, on the very link and from
// the very launch it had or announced there: what it sent before it heard of the change still counts, as local.
func (p *Proxy) localBeforeLocked(l *Link, name string, src map[string]any) bool {
	rt := p.routes[p.byName[name]]
	if rt == nil || rt.local.link != l || !l.Alive() || !sameCell(l, rt.Link) {
		return false
	}
	aid, _ := src["aid"].(string)
	launch, _ := src["launch"].(string)
	return rt.local.aid == aid && rt.local.launch == launch
}
