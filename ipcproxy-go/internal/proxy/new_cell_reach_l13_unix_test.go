//go:build unix

package proxy

import (
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// L13 (tests/test_ipc_proxy_new_cell_reach_l13.py): a cell that has just joined can be written to at once. Between
// the link to it and its announcement, which makes the route, its name still led nowhere and the message was refused
// as not allowed, though nobody's rules had changed.

const (
	l13Mesh = "msh_l13"
	l13Hex  = "22222222222222222222222222222222"
	l13Peer = "ins_" + l13Hex
)

var l13Aid = "I" + strings.Repeat("N", 43)

// setMode sets an unexported field of a Mode: what the registry's signed answers set in a running proxy.
func setModeL13(m *mesh.Mode, field string, v any) {
	f := reflect.ValueOf(m).Elem().FieldByName(field)
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(v))
}

type l13 struct {
	*Proxy
	asked int
	fresh func() // what the registry's answer changes
	t     *testing.T
	pol   *mesh.PolicyEngine
	peers map[string]*mesh.PeerRecord
}

func (c *l13) rules(rev int64, bits int64) {
	r := &mesh.AccessRules{Rev: big.NewInt(rev), Attended: true, Peers: map[string]int64{}}
	if bits != 0 {
		r.Peers[l13Hex] = bits
	}
	if ok, _ := c.pol.ApplyRules(r); !ok {
		c.t.Fatal("the rules weren't taken")
	}
}

// l13Cell is a proxy whose mesh lets it message «new», which the registry lists; no link, no route yet.
func l13Cell(t *testing.T) *l13 {
	t.Helper()
	p := bareProxy(t)
	p.senderChk = true
	p.flows = NewFlowSource(p, "", nil)
	iid := "ins_" + strings.Repeat("1", 32)
	c := &l13{Proxy: p, t: t, pol: mesh.NewPolicyEngine(l13Mesh, iid, "mbr_me", &mesh.LaunchMode{}),
		peers: map[string]*mesh.PeerRecord{l13Peer: {MeshID: l13Mesh, InstanceID: l13Peer, Aid: l13Aid, Name: "new",
			Candidates: []map[string]any{{"kind": "relay"}}}}}
	m := &mesh.Mode{Host: p, MeshID: l13Mesh, IID: iid, Ident: &mesh.Identity{Aid: "I" + strings.Repeat("M", 43)}}
	setModeL13(m, "policy", c.pol)
	setModeL13(m, "peers", c.peers)
	setModeL13(m, "token", "t")
	setModeL13(m, "lists", map[string]*mesh.RevocationList{l13Mesh: {Aud: l13Mesh, Exp: time.Now().Unix() + 600,
		MeshStatus: "active", Claims: map[string]any{"policy_mode": "grants"}}})
	setModeL13(m, "testRegDo", func(o mesh.RequestOpts) mesh.RequestResult {
		if strings.Contains(o.Path, "/revocations") {
			c.asked++
			if c.fresh != nil {
				c.fresh()
				return mesh.RequestResult{Status: 200, JSON: map[string]any{}}
			}
		}
		return mesh.RequestResult{Status: 500}
	})
	p.mesh = m
	p.harnessOn.Store(true)
	c.rules(1, mesh.GrantOut|mesh.GrantIn|mesh.GrantInNamed)
	return c
}

func (c *l13) refused() []string {
	out := []string{}
	for _, r := range c.deliveries {
		if r.Status == "refused" {
			out = append(out, r.Reason)
		}
	}
	return out
}

func (c *l13) queued() []string {
	out := []string{}
	for _, q := range c.queues["new"] {
		out = append(out, q.mid)
	}
	return out
}

func (c *l13) want(what string, refused, queued []string, asked int) {
	c.t.Helper()
	if r, q := c.refused(), c.queued(); !slices.Equal(r, refused) || !slices.Equal(q, queued) || c.asked != asked {
		c.t.Fatalf("%s: refused %q (want %q), queued %q (want %q), asked the registry %d times (want %d)",
			what, r, refused, q, queued, c.asked, asked)
	}
}

// The order of the report, exactly: link up, the message, then the route.
func TestL13LinkUpThenTheMessageThenTheRoute(t *testing.T) {
	c := l13Cell(t)
	ml := &mesh.MeshLink{Peer: l13Peer, MeshID: l13Mesh, Aid: l13Aid, Name: "new", Path: "relay"}
	link := &Link{p: c.Proxy, Peer: l13Peer, Mesh: true, MeshLink: ml, q: make(chan []byte, 8), done: make(chan struct{})}
	link.alive.Store(true)
	setModeL13(c.mesh, "direct", map[string]*mesh.MeshLink{l13Peer: ml})
	c.links[l13Peer], c.meshLinks[ml] = link, link // link up, no announcement yet
	c.sendOut("new", "hello", "M1")                // the agent's message
	c.want("between link and route", nil, []string{"M1"}, 0)

	c.drainQueue("new") // still no route: it keeps its place
	c.want("a drain without a route", nil, []string{"M1"}, 0)

	c.routes[l13Aid] = &Route{Name: "new", Origin: l13Peer, Link: link, Slots: map[string]Slot{"s1": {Launch: "L"}}}
	c.byName["new"] = l13Aid // the route
	c.queues["new"][0].nextTry = 0
	c.drainQueue("new")
	if r, q := c.refused(), c.queued(); len(q) != 0 || slices.Contains(r, "denied_sender_side") ||
		slices.Contains(r, "offline") || slices.Contains(r, "not_granted") {
		t.Fatalf("after the route: refused %q, queued %q", r, q)
	}
}

func TestL13AListedCellWithoutAWayYetGetsItsMessagesLater(t *testing.T) {
	c := l13Cell(t)
	c.peers[l13Peer].Candidates = nil
	c.sendOut("new", "hello", "M1")
	c.want("its record names no way yet", nil, []string{"M1"}, 0)
}

func TestL13TheMeshRulesAndALocalDenyStillRefuse(t *testing.T) {
	c := l13Cell(t)
	c.rules(2, mesh.GrantIn|mesh.GrantInNamed) // no `out`
	c.sendOut("new", "hello", "M1")
	c.want("no out", []string{"not_granted"}, nil, 1)
	c.rules(3, mesh.GrantOut|mesh.GrantIn|mesh.GrantInNamed)
	c.flows.denies = []Deny{{From: "*", To: l13Aid}}
	setModeL13(c.mesh, "sendRefreshAt", time.Time{})
	c.sendOut("new", "hello", "M2")
	c.want("a local deny never asks the registry", []string{"not_granted", "denied_sender_side"}, nil, 1)
}

func TestL13ANameNobodyHasIsOfflineNeverAMatterOfRules(t *testing.T) {
	c := l13Cell(t)
	c.sendOut("nobody", "hello", "M1")
	c.want("nobody", []string{"offline"}, nil, 1)
	two := *c.peers[l13Peer]
	two.InstanceID, two.Aid = "ins_"+strings.Repeat("3", 32), "I"+strings.Repeat("Q", 43)
	c.peers[two.InstanceID] = &two // two cells of one name: never a guess
	c.sendOut("new", "hello", "M2")
	c.want("two of one name", []string{"offline", "offline"}, nil, 1)
}

func TestL13OldRulesAreFetchedOnceBeforeTheRefusal(t *testing.T) {
	c := l13Cell(t)
	c.rules(2, 0)
	c.fresh = func() { c.rules(3, mesh.GrantOut|mesh.GrantIn|mesh.GrantInNamed) }
	c.sendOut("new", "hello", "M1")
	c.want("fresh rules allow it", nil, []string{"M1"}, 1)
	setModeL13(c.mesh, "sendRefreshAt", time.Time{})
	c.sendOut("new", "again", "M2")
	c.want("allowed: nothing to ask", nil, []string{"M1", "M2"}, 1)
}

// While newer rules are fetched, a cell of this computer takes the name: the message was meant for the other one.
func TestL13NameThatMovesDuringTheFetchGetsNothing(t *testing.T) {
	c := l13Cell(t)
	c.rules(2, 0)
	other := "I" + strings.Repeat("Z", 43)
	c.fresh = func() {
		c.rules(3, mesh.GrantOut|mesh.GrantIn|mesh.GrantInNamed)
		c.mu.Lock()
		c.routes[other], c.byName["new"] = &Route{Name: "new", Origin: "p-new"}, other
		c.mu.Unlock()
	}
	c.sendOut("new", "hello", "M1")
	c.want("the name moved", []string{"offline"}, nil, 1)
}

// A peer that only the relay reaches has no link before the first message: its row comes from the peer list, else nobody
// could write that message (the pass itself is asked for by mesh.pollPeers: TestAPeerListAsksForTheRows).
func TestARelayOnlyPeerHasItsRowWithoutALink(t *testing.T) {
	c := l13Cell(t)
	c.peers[l13Peer].HasRelay, c.peers[l13Peer].Until = true, time.Now().Add(time.Minute)
	c.sup = newSupervisor()
	t.Cleanup(func() { close(c.sup.jobs) })
	c.testSpawnMirror = func(name, aid string) *Mirror {
		m := &Mirror{Aid: aid, dead: make(chan struct{})}
		c.mirrors[name] = m
		return m
	}
	c.SyncMirrors()
	if m := c.mirrors["new"]; m == nil || m.Aid != l13Aid {
		t.Fatalf("no row for «new»: %v", c.mirrors)
	}
}
