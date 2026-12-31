package proxy

import (
	"encoding/json"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// A message sent right after a cell started (tests/test_ipc_proxy_first_message.py has the same cases for the Python
// proxy). This proxy gives the harness a row for a cell only once its route is there, so nothing can be sent before.
// After that, a cell whose link or route goes is a remembered one: its messages wait, judged again when they go.

// started is a cell whose link to «peer» is up and whose announcement (the route) isn't here yet.
func started(t *testing.T, mode string) *denyCell {
	c := newDenyCell(t, denyAll)
	if mode != "grants" {
		c.preset(mode)
	}
	setMode(c.mesh, "tokenMbr", "mbr_me")
	c.presenceMu.Lock()
	c.setPresent(true)
	c.presenceMu.Unlock()
	c.link.annDue.Store(false) // its own announcement went out: not counted among the messages
	c.link.Mesh = false        // what goes out lands in link.q instead of a TLS connection
	c.cells = map[string]*cellMem{}
	delete(c.routes, denyAid)
	delete(c.byName, "peer")
	return c
}

func (c *denyCell) announced() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.routes[denyAid] = &Route{Name: "peer", Origin: c.link.Peer, Link: c.link, Slots: map[string]Slot{"s1": {Launch: "L"}}}
	c.byName["peer"] = denyAid
	c.cells["peer"] = &cellMem{aid: denyAid, meshID: denyMesh, iid: c.link.Peer, mbr: "mbr_me", t: mono()}
}

func (c *denyCell) routeGone() {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.routes, denyAid)
	delete(c.byName, "peer")
}

func (c *denyCell) forbid(t *testing.T) {
	c.preset("closed")
	pol := mesh.NewPolicyEngine(denyMesh, c.mesh.IID, "mbr_me", &mesh.LaunchMode{})
	if ok, _ := pol.ApplyRules(&mesh.AccessRules{Rev: big.NewInt(2), Attended: true, Peers: map[string]int64{denyHex: mesh.GrantIn}}); !ok {
		t.Fatal("the rules weren't taken")
	}
	setMode(c.mesh, "policy", pol)
}

func (c *denyCell) waiting() []string {
	out := []string{}
	for _, it := range c.queues["peer"] {
		out = append(out, it.mid)
	}
	return out
}

func frameBody(b []byte) string {
	var fr struct{ Body string }
	_ = json.Unmarshal(b, &fr)
	return fr.Body
}

func forModes(t *testing.T, f func(t *testing.T, mode string)) {
	for _, mode := range []string{"grants", "open"} {
		t.Run(mode, func(t *testing.T) { f(t, mode) })
	}
}

func TestFirstMessageNoRowBeforeTheRoute(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		c := started(t, mode)
		c.mirrors = map[string]*Mirror{}
		ep := &attachEndpoint{p: c.Proxy}
		// An unlisted name never gets a row and attach send returns 404.
		if c.WantMirror("nobody") {
			t.Fatal("a row for an unlisted name")
		}
		if code, _ := ep.send("nobody", "hello", 0, "", false); code != 404 {
			t.Fatalf("attach send nobody: %d, want 404", code)
		}
		// L13 / §26.6 / N1 parity with Python cli/ipc_proxy.py want_mirror (test_ipc_proxy_first_message.py):
		// a listed cell allowed by grants or open policy has a row before its route arrives.
		if !c.WantMirror("peer") {
			t.Fatalf("%s mode: expected a row for a listed allowed peer before its route", mode)
		}
		if len(c.reasons("out")) != 0 || len(c.link.q) != 0 {
			t.Fatal("something was refused or sent")
		}
		c.announced()
		if !c.WantMirror("peer") {
			t.Fatal("no row with the route")
		}
		c.sendOut("peer", "hello", "M1")
		if len(c.link.q) != 1 || len(c.reasons("out")) != 0 {
			t.Fatalf("with the route: %d sent, refused %q", len(c.link.q), c.reasons("out"))
		}
	})
}

func TestFirstMessageRouteGoneAndBack(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		c := started(t, mode)
		c.announced()
		c.routeGone()
		c.sendOut("peer", "one", "M1")
		c.sendOut("peer", "two", "M2")
		if w := c.waiting(); !slices.Equal(w, []string{"M1", "M2"}) || len(c.link.q) != 0 || len(c.reasons("out")) != 0 {
			t.Fatalf("waiting %q, refused %q", w, c.reasons("out"))
		}
		c.announced()
		c.drainQueue("peer")
		c.drainQueue("peer")
		if len(c.waiting()) != 0 || len(c.link.q) != 2 {
			t.Fatalf("waiting %q, sent %d, want 2 once each", c.waiting(), len(c.link.q))
		}
		for _, want := range []string{"one", "two"} {
			if b := <-c.link.q; frameBody(b) != want {
				t.Fatalf("out of order: %s, want %s", b, want)
			}
		}
	})
}

// In a mesh whose rule is "your own cells", a cell that restarts takes its record with it for a moment: it is still the
// person's own (the member its last token named), so its messages wait too. Another person's never do.
func TestFirstMessageOwnCellRestartsAndItsRecordIsGone(t *testing.T) {
	for mbr, own := range map[string]bool{"mbr_me": true, "mbr_other": false, "": false} {
		c := started(t, "own")
		c.announced()
		c.cells["peer"].mbr = mbr
		c.routeGone()
		setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
		if c.WantMirror("peer") != own {
			t.Errorf("%q: row %v, want %v", mbr, !own, own)
		}
		c.sendOut("peer", "hello", "M1")
		if (len(c.waiting()) == 1) != own || (len(c.reasons("out")) == 0) != own {
			t.Errorf("%q: waiting %q, refused %q", mbr, c.waiting(), c.reasons("out"))
		}
		if !own {
			continue
		}
		c.flows.denies = []Deny{{From: "*", To: denyAid}}
		if c.WantMirror("peer") {
			t.Error("a row for a blocked cell")
		}
		c.sendOut("peer", "hello", "M2")
		if r := c.reasons("out"); !slices.Equal(r, []string{"denied_sender_side"}) || len(c.waiting()) != 1 {
			t.Errorf("blocked: waiting %q, refused %q", c.waiting(), r)
		}
		c.flows.denies = nil
		c.preset("closed")
		c.sendOut("peer", "hello", "M3")
		if len(c.waiting()) != 1 || c.WantMirror("peer") {
			t.Errorf("closed: waiting %q", c.waiting())
		}
	}
}

func TestFirstMessageOwnNeedsAKnownMemberAndNoAccessRules(t *testing.T) {
	c := started(t, "own")
	c.announced()
	c.routeGone()
	setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
	if !c.ownRemembered("peer") {
		t.Fatal("the person's own cell isn't remembered")
	}
	setMode(c.mesh, "lists", map[string]*mesh.RevocationList{denyMesh: {Aud: denyMesh, Exp: time.Now().Unix() + 600,
		MeshStatus: "active", Claims: map[string]any{"policy_mode": "grants", "traffic": "own"}}})
	if c.ownRemembered("peer") {
		t.Error("access rules decide a pair, never this")
	}
	c.preset("own")
	setMode(c.mesh, "tokenMbr", "")
	c.cells["peer"].mbr = ""
	if c.ownRemembered("peer") {
		t.Error("two unknown members taken for one person")
	}
}

func TestFirstMessageForbiddenOrBlockedWhileItWaits(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		for what, change := range map[string]func(*denyCell){"forbidden": func(c *denyCell) { c.forbid(t) },
			"blocked": func(c *denyCell) { c.flows.denies = []Deny{{From: "*", To: denyAid}} }} {
			c := started(t, mode)
			c.announced()
			c.routeGone()
			c.sendOut("peer", "hello", "M1")
			change(c)
			c.announced()
			c.drainQueue("peer")
			if len(c.link.q) != 0 || len(c.waiting()) != 0 || len(c.reasons("out")) != 1 {
				t.Errorf("%s: sent %d, waiting %q, refused %q", what, len(c.link.q), c.waiting(), c.reasons("out"))
			}
		}
	})
}

func TestFirstMessageANameNobodyHas(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		c := started(t, mode)
		c.sendOut("nobody", "hello", "M1")
		if r := c.reasons("out"); !slices.Equal(r, []string{"offline"}) || len(c.queues) != 0 {
			t.Fatalf("refused %q, want offline; queues %d", r, len(c.queues))
		}
	})
}

func TestFirstMessageStoppedWhileItWaits(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		c := started(t, mode)
		c.announced()
		c.routeGone()
		c.sendOut("peer", "hello", "M1")
		c.link.alive.Store(false) // what a stop does to every link
		c.announced()
		c.drainQueue("peer")
		if len(c.link.q) != 0 {
			t.Fatal("sent after the stop")
		}
	})
}

// The registry's record and its list count before what is remembered here.
func TestFirstMessageRememberedOwnButListedOtherwise(t *testing.T) {
	record := func(c *denyCell, own bool) {
		setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{c.link.Peer: {MeshID: denyMesh, InstanceID: c.link.Peer, Aid: denyAid, Name: "peer", Own: own}})
	}
	for what, change := range map[string]func(*denyCell){
		"another person's": func(c *denyCell) { record(c, false) },
		"removed": func(c *denyCell) {
			setMode(c.mesh, "peers", map[string]*mesh.PeerRecord{})
			setMode(c.mesh, "lists", map[string]*mesh.RevocationList{denyMesh: {Aud: denyMesh, Exp: time.Now().Unix() + 600, MeshStatus: "active",
				Claims: map[string]any{"traffic": "own"}, Entries: []mesh.RevocationEntry{{Kind: "instance", ID: c.link.Peer, At: 100}}}})
		},
	} {
		c := started(t, "own")
		c.announced()
		c.routeGone()
		record(c, true)
		if !c.ownRemembered("peer") {
			t.Fatal("the person's own cell isn't remembered")
		}
		change(c)
		c.sendOut("peer", "hello", "M1")
		if c.WantMirror("peer") || len(c.waiting()) != 0 || !slices.Equal(c.reasons("out"), []string{"denied_sender_side"}) {
			t.Errorf("%s: waiting %q, refused %q", what, c.waiting(), c.reasons("out"))
		}
		c.cells["peer"].iat = 101 // a token from after the removal
		if want := what == "removed"; c.ownRemembered("peer") != want {
			t.Errorf("%s, newer token: %v", what, !want)
		}
	}
}

// A listed cell the person blocked, or the mesh's rules forbid, is refused as that, also before anything of it is known here.
func TestFirstMessageABlockedNameIsntOffline(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		for what, change := range map[string]func(*denyCell){"forbidden": func(c *denyCell) { c.forbid(t) },
			"blocked": func(c *denyCell) { c.flows.denies = []Deny{{From: "*", To: denyAid}} }} {
			c := started(t, mode)
			// An unlisted name is offline; a listed peer allowed before change(c) queues (L13), never offline.
			c.sendOut("nobody", "hello", "M0")
			change(c)
			c.sendOut("peer", "hello", "M1")
			if r := c.reasons("out"); !slices.Equal(r, []string{"offline", "denied_sender_side"}) && !slices.Equal(r, []string{"denied_sender_side", "offline"}) {
				t.Errorf("%s: refused %q", what, r)
			}
		}
	})
}

// The harness wrote to the row of a session of this computer that has just gone; a remembered cell has the same name.
func TestFirstMessageNeverToTheNextCellOfThatName(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		c := started(t, mode)
		c.announced()
		c.routeGone()
		c.mirrors = map[string]*Mirror{"peer": {Aid: "I" + "LLLL"}}
		c.sendOut("peer", "hello", "M1")
		if len(c.waiting()) != 0 || !slices.Equal(c.reasons("out"), []string{"offline"}) {
			t.Fatalf("waiting %q, refused %q", c.waiting(), c.reasons("out"))
		}
		c.mirrors["peer"].Aid = denyAid // its own row: it waits
		c.sendOut("peer", "hello", "M2")
		if !slices.Equal(c.waiting(), []string{"M2"}) {
			t.Fatalf("waiting %q", c.waiting())
		}
	})
}

// A queued message is for the cell it was written to: when another one has the name now, allowed, linked and with its route,
// it is refused, asked with the very address the send uses.
func TestFirstMessageAnotherCellTookTheName(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		c := started(t, mode)
		c.announced()
		body := func(forAid string) string {
			return c.sendOutMesh("peer", "hello", "M1", nowMs()+60000, true, nowMs(), 0, forAid)
		}
		if got := body("I" + "OTHER"); got != "other_cell" || len(c.link.q) != 0 || len(c.reasons("out")) != 0 {
			t.Fatalf("for another cell: %q, sent %d, refused %q", got, len(c.link.q), c.reasons("out"))
		}
		if got := body(denyAid); got != "" || len(c.link.q) != 1 {
			t.Fatalf("for this cell: %q, sent %d", got, len(c.link.q))
		}
		<-c.link.q
		c.routeGone()
		c.sendOut("peer", "waits", "M2")
		c.queues["peer"][0].aid = "I" + "OTHER"
		c.announced()
		c.drainQueue("peer")
		if len(c.link.q) != 0 || len(c.waiting()) != 0 || !slices.Equal(c.reasons("out"), []string{"gone"}) {
			t.Fatalf("from the queue: sent %d, waiting %q, refused %q", len(c.link.q), c.waiting(), c.reasons("out"))
		}
	})
}

// The rules are asked before a signed-off cell keeps its message.
func TestFirstMessageASignedOffCellsForbiddenMessageIsRefusedNotKept(t *testing.T) {
	forModes(t, func(t *testing.T, mode string) {
		for what, change := range map[string]func(*denyCell){"forbidden": func(c *denyCell) { c.forbid(t) },
			"blocked": func(c *denyCell) { c.flows.denies = []Deny{{From: "*", To: denyAid}} }} {
			c := started(t, mode)
			c.announced()
			c.presenceMu.Lock()
			c.setPresent(false)
			c.presenceMu.Unlock()
			c.sendOut("peer", "hello", "M0") // allowed: it waits for the sign-on
			change(c)
			c.sendOut("peer", "hello", "M1")
			if w := c.waiting(); !slices.Equal(w, []string{"M0"}) || len(c.link.q) != 0 || len(c.reasons("out")) != 1 {
				t.Errorf("%s: waiting %q, sent %d, refused %q", what, w, len(c.link.q), c.reasons("out"))
			}
		}
	})
}
