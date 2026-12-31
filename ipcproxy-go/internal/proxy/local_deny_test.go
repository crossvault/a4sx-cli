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

// A local deny (spec mesh-registry v0.4 §23.2, v0.7 §26.6) beats the mesh's rules in both directions. `a4sx mesh deny`
// writes the cell's own local aid (bareProxy: IBBB…); on a mesh link the cell has another one (IMMM…).
const denyMesh, denyHex = "msh_deny", "22222222222222222222222222222222"

var denyAid, denyMeAid = "I" + strings.Repeat("N", 43), "I" + strings.Repeat("M", 43)

func setMode(m *mesh.Mode, field string, v any) {
	f := reflect.ValueOf(m).Elem().FieldByName(field)
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(v))
}

type denyCell struct {
	*Proxy
	link *Link
}

// newDenyCell is a proxy with a link and a route to the cell «peer» of a mesh whose rules give it `bits` for the pair.
func newDenyCell(t *testing.T, bits int64) *denyCell {
	t.Helper()
	p := bareProxy(t)
	p.senderChk = true
	p.flows = NewFlowSource(p, "", nil)
	iid, peer := "ins_"+strings.Repeat("1", 32), "ins_"+denyHex
	pol := mesh.NewPolicyEngine(denyMesh, iid, "mbr_me", &mesh.LaunchMode{})
	if ok, _ := pol.ApplyRules(&mesh.AccessRules{Rev: big.NewInt(1), Attended: true, Peers: map[string]int64{denyHex: bits}}); !ok {
		t.Fatal("the rules weren't taken")
	}
	m := &mesh.Mode{Host: p, MeshID: denyMesh, IID: iid, Ident: &mesh.Identity{Aid: denyMeAid}}
	setMode(m, "policy", pol)
	setMode(m, "peers", map[string]*mesh.PeerRecord{peer: {MeshID: denyMesh, InstanceID: peer, Aid: denyAid, Name: "peer"}})
	setMode(m, "lists", map[string]*mesh.RevocationList{denyMesh: {Aud: denyMesh, Exp: time.Now().Unix() + 600,
		MeshStatus: "active", Claims: map[string]any{"policy_mode": "grants"}}})
	p.mesh = m
	ml := &mesh.MeshLink{Peer: peer, MeshID: denyMesh, Aid: denyAid, Name: "peer", Path: "relay"}
	l := &Link{p: p, Peer: peer, Mesh: true, MeshLink: ml, q: make(chan []byte, 8), done: make(chan struct{}), Entry: &RegEntry{Aid: denyAid, Name: "peer"},
		bucket: NewBucket(100, 100)}
	l.alive.Store(true)
	p.links[peer], p.meshLinks[ml], p.meshAids[denyAid], p.byName["peer"] = l, l, true, denyAid
	p.routes[denyAid] = &Route{Name: "peer", Origin: peer, Link: l, Slots: map[string]Slot{"s1": {Launch: "L"}}}
	return &denyCell{p, l}
}

// preset makes it a mesh without access rules: its traffic policy lets every cell message every other.
func (c *denyCell) preset(pol string) {
	setMode(c.mesh, "lists", map[string]*mesh.RevocationList{denyMesh: {Aud: denyMesh, Exp: time.Now().Unix() + 600,
		MeshStatus: "active", Claims: map[string]any{"traffic": pol}}})
}

func (c *denyCell) reasons(dir string) []string {
	out := []string{}
	for _, r := range c.deliveries {
		if r.Dir == dir && r.Status == "refused" {
			out = append(out, r.Reason)
		}
	}
	return out
}

func (c *denyCell) receive(mid string) {
	c.onMsg(c.link, map[string]any{"msg_id": mid, "origin_proxy": c.link.Peer, "body": "hello",
		"from": map[string]any{"aid": denyAid, "name": "peer", "slot": "s1", "launch": "L"}, "to": map[string]any{"aid": denyMeAid, "name": "bob"},
		"hop": map[string]any{"count": float64(1), "path": []any{c.link.Peer}}}, &msgMarks{})
}

const denyAll = mesh.GrantOut | mesh.GrantIn | mesh.GrantInNamed

func TestALocalDenyStopsWhatTheCellSends(t *testing.T) {
	for _, me := range []string{"*", "I" + strings.Repeat("B", 43), denyMeAid} {
		for what, bits := range map[string]int64{"allowed by a rule": denyAll, "reply only": mesh.GrantReplyTo | mesh.GrantIn} {
			c := newDenyCell(t, bits)
			c.mesh.Convs.Seen(mesh.ConvPeer{MeshID: denyMesh, IID: "ins_" + denyHex}, strings.Repeat("A", 26))
			c.sendOut("peer", "hello", "M1")
			if slices.Contains(c.reasons("out"), "denied_sender_side") {
				t.Fatalf("%s: refused without a deny", what)
			}
			c.flows.denies = []Deny{{From: me, To: denyAid}}
			c.sendOut("peer", "hello", "M2")
			if r := c.reasons("out"); len(r) == 0 || r[len(r)-1] != "denied_sender_side" {
				t.Errorf("%s, deny from %.4s: %q, want denied_sender_side last", what, me, r)
			}
			if c.WantMirror("peer") {
				t.Errorf("%s, deny from %.4s: the harness still gets a row for it", what, me)
			}
		}
	}
}

func TestALocalDenyStopsBothWaysInAMeshWithoutAccessRules(t *testing.T) {
	for _, me := range []string{"I" + strings.Repeat("B", 43), denyMeAid} {
		c := newDenyCell(t, denyAll)
		c.preset("open")
		if c.grantsMesh(denyAid) != nil || c.mesh.TrafficPolicy() != "open" {
			t.Fatal("not an open mesh without access rules")
		}
		c.sendOut("peer", "hello", "M1")
		if slices.Contains(c.reasons("out"), "denied_sender_side") {
			t.Fatal("refused without a deny")
		}
		c.flows.denies = []Deny{{From: me, To: denyAid}, {From: denyAid, To: me}}
		c.sendOut("peer", "hello", "M2")
		if r := c.reasons("out"); len(r) == 0 || r[len(r)-1] != "denied_sender_side" {
			t.Errorf("deny from %.4s: %q, want denied_sender_side last", me, r)
		}
		if c.maySend("peer", "bob", false) {
			t.Errorf("deny to %.4s: what it sends is still taken", me)
		}
	}
}

func TestADenyThatCameLaterStopsAQueuedMessage(t *testing.T) {
	c := newDenyCell(t, denyAll)
	route := c.routes[denyAid]
	delete(c.routes, denyAid)
	delete(c.byName, "peer")
	c.cells["peer"] = &cellMem{aid: denyAid}
	c.queues["peer"] = []*queueItem{{body: "hello", mid: "M1", expMs: nowMs() + 60000}}
	c.flows.denies = []Deny{{From: c.Aid, To: denyAid}}
	c.routes[denyAid], c.byName["peer"] = route, denyAid
	c.drainQueue("peer")
	if r := c.reasons("out"); !slices.Equal(r, []string{"denied_sender_side"}) || len(c.queues["peer"]) != 0 {
		t.Fatalf("refused %q, still queued %d", r, len(c.queues["peer"]))
	}
}

func TestALocalDenyStopsWhatTheCellGets(t *testing.T) {
	for _, me := range []string{"*", "I" + strings.Repeat("B", 43), denyMeAid} {
		c := newDenyCell(t, denyAll)
		c.flows.denies = []Deny{{From: denyAid, To: me}}
		c.receive("M1")
		if r := c.reasons("in"); !slices.Equal(r, []string{"local_deny"}) {
			t.Errorf("deny to %.4s: refused %q, want local_deny", me, r)
		}
	}
}

func TestTheOtherDirectionStaysOpen(t *testing.T) {
	c := newDenyCell(t, denyAll)
	c.flows.denies = []Deny{{From: denyAid, To: c.Aid}}
	c.sendOut("peer", "hello", "M1")
	if slices.Contains(c.reasons("out"), "denied_sender_side") {
		t.Error("a deny of the other direction stopped it")
	}
	c = newDenyCell(t, denyAll)
	c.flows.denies = []Deny{{From: c.Aid, To: denyAid}}
	if c.flows.Denied(Who{Aid: denyAid, Name: "peer"}, Who{Aid: denyMeAid, Name: "bob"}) {
		t.Error("a deny of the other direction stops what comes in")
	}
}
