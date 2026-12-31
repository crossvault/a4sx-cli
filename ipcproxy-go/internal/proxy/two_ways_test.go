package proxy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// As tests/test_ipc_proxy_two_ways.py: two proxies that aren't started, joined by links that hand over a frame only when
// the test says so. A mesh link without a MeshLink queues what it sends, as a local one does.

func wayAid(name string) string  { return "M" + strings.Repeat(name[:1], 43) }
func homeAid(name string) string { return "I" + strings.Repeat(name[:1], 43) }

type way struct {
	*Link
	p     *Proxy
	other *way
}

func wayCell(t *testing.T, name string) *Proxy {
	t.Helper()
	p := bareProxy(t)
	p.Agent, p.Aid, p.ID, p.launch = name, homeAid(name), "p-"+name, "L-"+name
	p.harnessOn.Store(true)
	p.byName, p.routes, p.homes = map[string]string{}, map[string]*Route{}, map[string]string{}
	var flows []any
	for _, n := range []string{"alice", "bob", "carol"} {
		p.homes[n] = "p-" + n
		if n != name {
			flows = append(flows, map[string]any{"from_aid": p.Aid, "to_aid": homeAid(n), "direction": "both"},
				map[string]any{"from_aid": p.Aid, "to_aid": wayAid(n), "direction": "both"})
		}
	}
	p.flows = NewFlowSource(p, "", flows)
	p.mesh = &mesh.Mode{Host: p, MeshID: "msh_1", IID: "ins_" + name, Ident: &mesh.Identity{Aid: wayAid(name)}}
	p.meshCellKnown(p.mesh.IID, p.mesh.Ident.Aid)
	return p
}

// joinWays: both ends are up and have announced themselves; nothing is read yet. called: the name b has for a in a mesh.
func joinWays(a, b *Proxy, isMesh bool, called string) (*way, *way) {
	end := func(p, peer *Proxy, name string) *way {
		l := newLink(p, peer.ID, nil, nil)
		l.q = make(chan []byte, 200)
		if isMesh {
			l.Peer, l.Mesh, l.Entry = peer.mesh.IID, true, &RegEntry{Aid: peer.mesh.Ident.Aid, Name: name}
			p.meshAids[l.Entry.Aid] = true
		}
		l.alive.Store(true)
		p.links[l.Peer] = l
		return &way{Link: l, p: p}
	}
	x, y := end(a, b, called), end(b, a, a.Agent)
	x.other, y.other = y, x
	a.announce(x.Link, "announce")
	b.announce(y.Link, "announce")
	return x, y
}

func (w *way) read(t *testing.T) (n int) {
	t.Helper()
	for w.Alive() {
		select {
		case raw := <-w.other.q:
			w.p.oneFrame(w.Link, raw[:len(raw)-1])
			n++
		default:
			return n
		}
	}
	return n
}

func settle(t *testing.T, ways ...*way) {
	t.Helper()
	for i := 0; i < 50; i++ {
		n := 0
		for _, w := range ways {
			n += w.read(t)
		}
		if n == 0 {
			return
		}
	}
	t.Fatal("the two never come to rest")
}

func over(p *Proxy, name string) string {
	rt := p.routes[p.byName[name]]
	if rt == nil {
		return "none"
	}
	return map[bool]string{true: "mesh", false: "local"}[rt.Link.Mesh]
}

func endWay(ways ...*way) {
	for _, w := range ways {
		w.alive.Store(false)
		w.p.linkGone(w.Link)
	}
}

func wantOver(t *testing.T, want string, a, b *Proxy) {
	t.Helper()
	if x, y := over(a, b.Agent), over(b, a.Agent); x != want || y != want {
		t.Fatalf("%s goes over %s, %s over %s; want both %s", a.Agent, x, b.Agent, y, want)
	}
}

// answer sends one message to `to` over w and returns the refusal ("" = it passed every check of who and what).
func answer(t *testing.T, w *way, src map[string]any) string {
	t.Helper()
	for len(w.q) > 0 {
		<-w.q
	}
	aid, _ := w.p.meFor(w.Link)
	w.p.onMsg(w.Link, map[string]any{"v": int64(1), "op": "msg", "msg_id": ULID(), "origin_proxy": w.Peer, "body": "x", "from": src,
		"to": map[string]any{"aid": aid}, "hop": map[string]any{"count": int64(1), "path": []any{w.Peer}}}, &msgMarks{})
	for len(w.q) > 0 {
		m, _ := pyjson.LoadsObject(<-w.q)
		if m["op"] == "nack" {
			why, _ := m["reason"].(string)
			return why
		}
	}
	return ""
}

func TestBothCellsEndOnTheSameConnection(t *testing.T) {
	for _, order := range [][4]int{{0, 1, 2, 3}, {2, 3, 0, 1}, {0, 2, 3, 1}, {2, 0, 1, 3}, {0, 3, 1, 2}, {3, 0, 2, 1}, {1, 2, 0, 3}, {3, 2, 1, 0}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			a, b := wayCell(t, "alice"), wayCell(t, "bob")
			la, lb := joinWays(a, b, false, "bob")
			ma, mb := joinWays(a, b, true, "bob")
			ways := []*way{la, lb, ma, mb}
			for _, i := range order {
				ways[i].read(t)
			}
			settle(t, ways...)
			wantOver(t, "mesh", a, b)
			for _, w := range ways { // what comes every two minutes changes nothing
				w.p.announce(w.Link, "announce")
			}
			settle(t, ways...)
			wantOver(t, "mesh", a, b)
			if len(a.ways.quiet)+len(b.ways.quiet)+len(a.ways.waits)+len(b.ways.waits) != 0 {
				t.Errorf("something is left: %+v %+v", a.ways, b.ways)
			}
			endWay(ways...) // a real restart
			b = wayCell(t, "bob")
			b.launch = "L2-bob"
			ma, mb = joinWays(a, b, true, "bob")
			la, lb = joinWays(a, b, false, "bob")
			settle(t, la, lb, ma, mb)
			wantOver(t, "mesh", a, b)
		})
	}
}

// strip makes an announcement on a local link one in the earlier format, without mesh_cell.
func strip(t *testing.T, w *way) {
	t.Helper()
	n := len(w.q)
	for i := 0; i < n; i++ {
		fr, _ := pyjson.LoadsObject(<-w.q)
		ann, _ := pyjson.LoadsObject([]byte(fr["ann"].(string)))
		if ann["kind"] == "announce" && ann["mesh_cell"] == nil {
			t.Fatal("no mesh_cell in a local announcement")
		}
		delete(ann, "mesh_cell")
		fr["ann"] = pyjson.Dumps(ann)
		w.q <- []byte(pyjson.Dumps(fr) + "\n")
	}
}

// A cell's very first start: its local links are up before the registration gives it an id. They hear it at once, not
// only with the next repeat.
func TestTheLocalLinksHearTheIdOfAFirstRegistrationAtOnce(t *testing.T) {
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	b.ways.self = [2]string{}
	b.meshCellKnown("", b.mesh.Ident.Aid) // before the mesh starts: there is no id yet
	la, lb := joinWays(a, b, false, "bob")
	la.read(t)
	lb.read(t)
	if la.meshCell != ([2]string{}) {
		t.Fatalf("said without an id: %v", la.meshCell)
	}
	ma, mb := joinWays(a, b, true, "bob")
	ma.read(t)
	if a.byName["bob"] != b.Aid {
		t.Fatal("the mesh one counts without proof")
	}
	b.meshCellKnown(b.mesh.IID, b.mesh.Ident.Aid)
	la.read(t)
	ma.read(t)
	mb.read(t)
	if a.byName["bob"] != b.mesh.Ident.Aid {
		t.Fatalf("still %q", a.byName["bob"])
	}
}

func TestACellThatDoesntSayWhoItIsStaysLocal(t *testing.T) {
	defer func(o []float64) { routeLocalAgainS = o }(routeLocalAgainS)
	for _, meshFirst := range []bool{false, true} {
		routeLocalAgainS = []float64{1000, 1000}
		a, b := wayCell(t, "alice"), wayCell(t, "bob")
		var la, lb, ma, mb *way
		if meshFirst {
			ma, mb = joinWays(a, b, true, "bob")
			ma.read(t)
			if over(a, "bob") != "mesh" {
				t.Fatal("no mesh route")
			}
		}
		la, lb = joinWays(a, b, false, "bob")
		strip(t, lb)
		la.read(t)
		if !meshFirst {
			ma, mb = joinWays(a, b, true, "bob")
			ma.read(t)
		}
		if over(a, "bob") != "local" || a.ways.quiet[ma.Link] != "bob" || ma.told != "withdraw" || len(a.ways.waits) != 1 {
			t.Fatalf("mesh first %v: over %s, told %s, %+v", meshFirst, over(a, "bob"), ma.told, a.ways)
		}
		for len(ma.q) > 0 { // the other side: announced, then withdrawn; the every-two-minutes one says nothing new
			<-ma.q
		}
		a.announce(ma.Link, "announce")
		if len(ma.q) != 0 {
			t.Error("announced again on the quiet link")
		}
		for len(la.q) > 0 {
			<-la.q
		}
		if n := len(a.ways.again[la.Link]); n != 2 {
			t.Fatalf("%d repeats are due", n)
		}
		a.ways.again[la.Link] = []float64{0, 0}
		for i := 0; i < 3; i++ {
			a.localAgain()
		}
		if len(la.q) != 2 || len(a.ways.again) != 0 {
			t.Errorf("%d repeats sent, still due %v", len(la.q), a.ways.again)
		}
		endWay(la) // the local connection ends: the mesh one at once
		if over(a, "bob") != "mesh" || len(a.ways.quiet) != 0 || ma.told != "announce" || len(ma.q) == 0 {
			t.Errorf("after the local one: %s, told %s, %+v", over(a, "bob"), ma.told, a.ways)
		}
		endWay(ma)
		_ = mb
	}
}

func TestWhatASameCellStillSendsLocallyCounts(t *testing.T) {
	for _, meshFirst := range []bool{false, true} {
		a, b := wayCell(t, "alice"), wayCell(t, "bob")
		la, lb := joinWays(a, b, false, "bob")
		ma, mb := joinWays(a, b, true, "bob")
		if meshFirst {
			ma.read(t)
		}
		la.read(t)
		ma.read(t)
		if over(a, "bob") != "mesh" {
			t.Fatal(over(a, "bob"))
		}
		src := func(launch string) map[string]any {
			return map[string]any{"aid": b.Aid, "name": "bob", "launch": launch}
		}
		pass := answer(t, la, src(b.launch))
		if pass == "unknown_sender" || pass == "denied" {
			t.Errorf("mesh first %v: refused: %s", meshFirst, pass)
		}
		if why := answer(t, la, src("another")); why != "unknown_sender" {
			t.Errorf("another launch: %q", why)
		}
		// judged by the local address: what is allowed to the mesh one gives it nothing
		a.flows = NewFlowSource(a, "", []any{map[string]any{"from_aid": a.Aid, "to_aid": wayAid("bob"), "direction": "both"}})
		if why := answer(t, la, src(b.launch)); why != "denied" {
			t.Errorf("only the mesh address is allowed: %q", why)
		}
		_, _ = lb, mb
	}
}

func TestAStrangerNeverHasTheNameOfALiveLocalCell(t *testing.T) {
	for _, strangerFirst := range []bool{false, true} {
		a, b, c := wayCell(t, "alice"), wayCell(t, "bob"), wayCell(t, "carol")
		c.Agent = "bob" // another computer's cell with that name in the mesh
		var la, lb, x, y *way
		if strangerFirst {
			x, y = joinWays(a, c, true, "bob")
			settle(t, x, y)
			a.mirrors["bob"] = &Mirror{Aid: wayAid("carol")}
			la, lb = joinWays(a, b, false, "bob")
		} else {
			la, lb = joinWays(a, b, false, "bob")
			settle(t, la, lb)
			x, y = joinWays(a, c, true, "bob")
		}
		settle(t, la, lb, x, y)
		if over(a, "bob") != "local" || over(c, "alice") != "none" {
			t.Fatalf("stranger first %v: %s, %s", strangerFirst, over(a, "bob"), over(c, "alice"))
		}
		if strangerFirst { // a reply written in her row never goes to the local cell
			a.sendOut("bob", "for carol", ULID()+".L-alice")
			if len(la.q) != 0 || len(x.q) != 0 {
				t.Error("sent to somebody")
			}
		}
		if got := a.sendOutMesh("bob", "for carol", ULID()+".L-alice", 0, true, 0, 0, wayAid("carol")); got != "other_cell" || len(la.q) != 0 {
			t.Errorf("a waiting message: %q", got)
		}
		endWay(la)
		settle(t, x, y)
		if over(a, "bob") != "mesh" || over(c, "alice") != "mesh" {
			t.Errorf("the name is free: %s, %s", over(a, "bob"), over(c, "alice"))
		}
	}
}

func TestOnlyBothTheIDAndTheAddressAreProof(t *testing.T) {
	ml := &Link{Peer: "ins_b", Mesh: true, Entry: &RegEntry{Aid: "M1"}}
	for said, want := range map[[2]string]bool{{"ins_b", "M1"}: true, {"ins_b", "M2"}: false, {"ins_x", "M1"}: false, {}: false} {
		if got := sameCell(&Link{Peer: "p-b", meshCell: said}, ml); got != want {
			t.Errorf("%v: %v", said, got)
		}
	}
	if sameCell(&Link{Mesh: true, meshCell: [2]string{"ins_b", "M1"}}, ml) || sameCell(nil, ml) || sameCell(&Link{}, nil) {
		t.Error("only a local link against a mesh link")
	}
}

func TestStrangersCantPushOutTheAnnouncementThatWaits(t *testing.T) {
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	la, lb := joinWays(a, b, false, "bob")
	strip(t, lb)
	la.read(t)
	ma, _ := joinWays(a, b, true, "bob")
	ma.read(t)
	for i := 0; i < 40; i++ {
		c := wayCell(t, "carol")
		c.Agent, c.mesh.IID = "bob", fmt.Sprintf("ins_x%d", i)
		x, _ := joinWays(a, c, true, "bob")
		x.read(t)
	}
	if _, has := a.ways.waits[waitKey{"bob", "ins_bob"}]; !has || len(a.ways.waits) != RouteWaitNameMax {
		t.Fatalf("%d wait, bob's: %v", len(a.ways.waits), has)
	}
	b.announce(lb.Link, "announce") // now he says who he is
	la.read(t)
	if over(a, "bob") != "mesh" || a.byName["bob"] != wayAid("bob") {
		t.Errorf("%s %s", over(a, "bob"), a.byName["bob"])
	}
}

func TestWhatWaitsGoesWithItsLinkOrAWithdrawal(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		a, b := wayCell(t, "alice"), wayCell(t, "bob")
		la, lb := joinWays(a, b, false, "bob")
		strip(t, lb)
		la.read(t)
		ma, mb := joinWays(a, b, true, "bob")
		ma.read(t)
		if withdraw {
			b.announce(mb.Link, "withdraw")
			ma.read(t)
		} else {
			endWay(ma)
		}
		if len(a.ways.waits) != 0 || (!withdraw && len(a.ways.quiet) != 0) {
			t.Errorf("withdraw %v: %+v", withdraw, a.ways)
		}
		endWay(la)
		if over(a, "bob") != "none" {
			t.Error(over(a, "bob"))
		}
	}
}

// endMesh ends a mesh link as the mesh does (OnMeshLinkDown), not as a local one.
func endMesh(w *way) {
	ml := &mesh.MeshLink{Peer: w.Peer}
	if w.p.meshLinks == nil {
		w.p.meshLinks = map[*mesh.MeshLink]*Link{}
	}
	w.p.meshLinks[ml] = w.Link
	w.p.OnMeshLinkDown(ml)
}

func TestAMeshLinkThatEndsLeavesNothingWaiting(t *testing.T) {
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	la, lb := joinWays(a, b, false, "bob")
	strip(t, lb)
	la.read(t)
	ma, _ := joinWays(a, b, true, "bob")
	ma.read(t)
	if len(a.ways.waits) != 1 || len(a.ways.quiet) != 1 {
		t.Fatalf("before: %+v", a.ways)
	}
	endMesh(ma)
	if len(a.ways.waits) != 0 || len(a.ways.quiet) != 0 || over(a, "bob") != "local" {
		t.Errorf("%+v, %s", a.ways, over(a, "bob"))
	}
}

// Two mesh cells of one name wait behind a local one. It goes, the first gets the name; when that one's link ends, the
// second has it at once, not only at its next announcement.
func TestTheNextOneThatWaitsIsTakenWhenAMeshLinkEnds(t *testing.T) {
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	la, lb := joinWays(a, b, false, "bob")
	strip(t, lb)
	la.read(t)
	at := map[string]*way{}
	for _, n := range []string{"bob", "carol"} {
		c := wayCell(t, n)
		c.Agent = "bob"
		x, _ := joinWays(a, c, true, "bob")
		x.read(t)
		at[wayAid(n)] = x
	}
	if len(a.ways.waits) != 2 {
		t.Fatalf("%d wait", len(a.ways.waits))
	}
	endWay(la)
	first := a.byName["bob"]
	if at[first] == nil || len(a.ways.waits) != 1 {
		t.Fatalf("first %q, %d wait", first, len(a.ways.waits))
	}
	endMesh(at[first])
	if second := a.byName["bob"]; at[second] == nil || second == first || over(a, "bob") != "mesh" || len(a.ways.waits) != 0 {
		t.Errorf("then %q over %s, %d wait", second, over(a, "bob"), len(a.ways.waits))
	}
}
