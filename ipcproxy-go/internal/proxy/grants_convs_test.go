package proxy

import (
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	asksOnly    = mesh.GrantOut | mesh.GrantReplyFrom | mesh.GrantReplyFromNamed
	answersOnly = mesh.GrantIn | mesh.GrantInNamed | mesh.GrantReplyTo
)

var (
	convPeer = mesh.ConvPeer{MeshID: denyMesh, IID: "ins_" + denyHex}
	convID   = strings.Repeat("A", 26)
)

func convCell(t *testing.T, bits int64) *denyCell {
	c := newDenyCell(t, bits)
	f := reflect.ValueOf(c.link.MeshLink).Elem().FieldByName("claims")
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(
		reflect.ValueOf(&mesh.PeerClaims{Aud: denyMesh, Sub: convPeer.IID, Mbr: "mbr_peer"}))
	return c
}

func msgFrame(kv ...any) map[string]any {
	fr := map[string]any{"from": map[string]any{"aid": denyAid, "name": "peer"}}
	for i := 0; i < len(kv); i += 2 {
		fr[kv[i].(string)] = kv[i+1]
	}
	return fr
}

// left: how many more replies fit in the conversation id (it uses them up).
func (c *denyCell) left(id string) int {
	n := 0
	for {
		if _, ok := c.mesh.Convs.Accept(convPeer, id); !ok {
			return n
		}
		n++
	}
}

func TestAFrameWithoutTheMarkIsANewMessage(t *testing.T) {
	c := convCell(t, asksOnly)
	id := c.mesh.Convs.Start(convPeer, ULID)
	for what, tc := range map[string]struct {
		fr   map[string]any
		want string
	}{
		"no mark":            {msgFrame("conv", id), "not_granted"},
		"neither field":      {msgFrame(), "not_granted"},
		"mark not true":      {msgFrame("conv", id, "reply", "true"), "not_granted"},
		"mark is 1":          {msgFrame("conv", id, "reply", float64(1)), "not_granted"},
		"reply":              {msgFrame("conv", id, "reply", true), ""},
		"no conversation":    {msgFrame("reply", true), "reply_closed"},
		"another one":        {msgFrame("conv", convID, "reply", true), "reply_closed"},
		"conv not a string":  {msgFrame("conv", float64(7), "reply", true), "reply_closed"},
		"in_reply_to and no": {msgFrame("conv", id, "in_reply_to", "M0"), "not_granted"},
	} {
		if got := c.grantsMayReceive(c.mesh, c.link, tc.fr, nil); got != tc.want {
			t.Errorf("%s: %q, want %q", what, got, tc.want)
		}
	}
	if n := c.left(id); n != 20 {
		t.Errorf("%d left: a check or a refusal was counted", n)
	}
}

func TestAReplyWithoutTheRightIsRefused(t *testing.T) {
	c := convCell(t, mesh.GrantOut)
	id := c.mesh.Convs.Start(convPeer, ULID)
	if got := c.grantsMayReceive(c.mesh, c.link, msgFrame("conv", id, "reply", true), nil); got != "not_granted" {
		t.Fatalf("%q", got)
	}
	c = convCell(t, mesh.GrantOut|mesh.GrantReplyFrom) // this cell counts as unattended: the other person isn't told why
	id = c.mesh.Convs.Start(convPeer, ULID)
	if got := c.grantsMayReceive(c.mesh, c.link, msgFrame("conv", id, "reply", true), nil); got != "not_granted" {
		t.Fatalf("unattended: %q", got)
	}
}

func TestAMessageBothWaysIsNeverCounted(t *testing.T) {
	c := convCell(t, denyAll)
	for range 70 {
		mk := &msgMarks{}
		if got := c.grantsMayReceive(c.mesh, c.link, msgFrame("conv", convID, "reply", true), mk); got != "" || mk.giveBack != nil {
			t.Fatalf("%q, counted %v", got, mk.giveBack != nil)
		}
	}
	if c.mesh.Convs.CanReply(convPeer) {
		t.Error("a marked frame opened a conversation")
	}
	x := &held{name: "peer", link: c.link, fr: msgFrame("conv", convID, "reply", true)}
	if h := (&HostHold{p: c.Proxy}); !h.allowedNow(x) {
		t.Error("refused after the hold")
	}
}

func TestAReplyThatCouldNotBeHandedOverIsNotCounted(t *testing.T) {
	c := convCell(t, asksOnly)
	id := c.mesh.Convs.Start(convPeer, ULID)
	if err := os.RemoveAll(c.sessions); err != nil { // no harness: refused as not ready, sent again with the same id
		t.Fatal(err)
	}
	c.inbound = NewBucket(100, 100)
	for range 30 {
		c.onMsg(c.link, map[string]any{"msg_id": "M1", "origin_proxy": c.link.Peer, "body": "hello", "conv": id, "reply": true,
			"from": map[string]any{"aid": denyAid, "name": "peer"}, "to": map[string]any{"aid": denyMeAid},
			"hop": map[string]any{"count": float64(1), "path": []any{c.link.Peer}}}, &msgMarks{})
	}
	if r := c.reasons("in"); len(r) != 30 || len(slices.Compact(r)) != 1 || r[0] != "offline" {
		t.Fatalf("refused %q, want offline each time", r)
	}
	if n := c.left(id); n != 20 {
		t.Fatalf("%d left, want 20", n)
	}
}

func TestAHeldReplyIsNotCountedAgain(t *testing.T) {
	c := convCell(t, asksOnly)
	id := c.mesh.Convs.Start(convPeer, ULID)
	c.left(id)
	h := &HostHold{p: c.Proxy}
	if !h.allowedNow(&held{name: "peer", link: c.link, fr: msgFrame("conv", id, "reply", true)}) {
		t.Error("a reply counted when it came in was refused after the hold")
	}
	if h.allowedNow(&held{name: "peer", link: c.link, fr: msgFrame("conv", id)}) {
		t.Error("a new message without the right was let through after the hold")
	}
	c.flows.denies = []Deny{{From: denyAid, To: c.Aid}}
	if h.allowedNow(&held{name: "peer", link: c.link, fr: msgFrame("conv", id, "reply", true)}) {
		t.Error("a local deny didn't stop a held reply")
	}
}

func TestSendingUnderRules(t *testing.T) {
	c := convCell(t, answersOnly)
	c.sendOut("peer", "hello", "M1")
	if r := c.reasons("out"); len(r) != 1 || r[0] != "reply_closed" || c.WantMirror("peer") {
		t.Fatalf("nothing to answer: refused %q", r)
	}
	c.mesh.Convs.Seen(convPeer, convID)
	if !c.WantMirror("peer") {
		t.Fatal("no row for a cell that can be answered")
	}
	plan, why := c.planGrants(c.mesh, denyAid, "M2")
	if why != "" || plan.conv != convID || !plan.reply {
		t.Fatalf("%+v %q", plan, why)
	}
	for range 19 {
		if _, why = c.planGrants(c.mesh, denyAid, "M3"); why != "" {
			t.Fatal(why)
		}
	}
	if _, why = c.planGrants(c.mesh, denyAid, "M4"); why != "reply_closed" || c.WantMirror("peer") {
		t.Fatalf("reply 21: %q", why)
	}
	if kept := c.keptPlan(c.mesh, denyAid, "M2"); kept != plan || c.grantsMaySend(c.mesh, denyAid, true) != "" {
		t.Fatal("a retry of a counted reply must not need the budget again")
	}
	c = convCell(t, asksOnly)
	plan, why = c.planGrants(c.mesh, denyAid, "M1")
	if why != "" || plan.reply || !c.mesh.Convs.CanAccept(convPeer, plan.conv) {
		t.Fatalf("a message must open a conversation: %+v %q", plan, why)
	}
}

func (c *denyCell) setRules(t *testing.T, bits int64) {
	t.Helper()
	pol := mesh.NewPolicyEngine(denyMesh, c.mesh.IID, "mbr_me", &mesh.LaunchMode{})
	if ok, _ := pol.ApplyRules(&mesh.AccessRules{Rev: big.NewInt(2), Attended: true, Peers: map[string]int64{denyHex: bits}}); !ok {
		t.Fatal("the rules weren't taken")
	}
	setMode(c.mesh, "policy", pol)
}

// The same cases as tests/test_ipc_proxy_reply_count.py: a reply that wasn't handed over isn't counted, however often its
// sender sends it again, and also when it was the last one of its conversation.
func TestAReplyThatWasNotHandedOverIsNotCounted(t *testing.T) {
	for what, broken := range map[string]func(*denyCell){
		"no harness":    func(c *denyCell) { _ = os.RemoveAll(c.sessions) },
		"no mirror":     func(c *denyCell) { c.mirrorFail["peer"] = [2]float64{1, mono() + 600} },
		"another error": func(c *denyCell) { c.sup = nil },
		"the harness is gone": func(c *denyCell) {
			c.mirrors["peer"] = &Mirror{Sock: "/nonexistent", Aid: denyAid, dead: make(chan struct{})}
		},
	} {
		for _, before := range []int{0, 19} {
			c := convCell(t, asksOnly)
			c.sup, c.inbound = &supervisor{gid: goid()}, NewBucket(1000, 6000)
			id := c.mesh.Convs.Start(convPeer, ULID)
			for range before {
				c.mesh.Convs.Accept(convPeer, id)
			}
			broken(c)
			frame := `{"v": 1, "op": "msg", "msg_id": "M1", "origin_proxy": "` + c.link.Peer + `", "body": "hello", "conv": "` + id +
				`", "reply": true, "from": {"aid": "` + denyAid + `", "name": "peer"}, "to": {"aid": "` + denyMeAid +
				`"}, "hop": {"count": 1, "path": ["` + c.link.Peer + `"]}}`
			for range 25 {
				c.link.alive.Store(true)
				func() {
					defer func() { _ = recover() }()
					c.oneFrame(c.link, []byte(frame))
				}()
			}
			if c.dedup.Has("M1") || slices.Contains(c.reasons("in"), "reply_closed") {
				t.Errorf("%s, %d before: refused %q", what, before, c.reasons("in"))
			}
			if n := c.left(id); n != 20-before {
				t.Errorf("%s, %d before: %d left", what, before, n)
			}
		}
	}
}

func TestALocalErrorTakesTheCountBack(t *testing.T) {
	c := convCell(t, asksOnly)
	id := c.mesh.Convs.Start(convPeer, ULID)
	for range 25 {
		fr, mk := msgFrame("msg_id", "M1", "conv", id, "reply", true), &msgMarks{taken: true, step: "mirror"}
		if why := c.grantsMayReceive(c.mesh, c.link, fr, mk); why != "" {
			t.Fatal(why)
		}
		c.localMsgError(c.link, fr, mk, newPyOSError(os.ErrPermission))
	}
	if n := c.left(id); n != 20 {
		t.Errorf("%d left", n)
	}
}

func TestTheRulesAtDeliveryDecideAboutAHeldMessage(t *testing.T) {
	const both = denyAll
	same, deny, noList := int64(-1), int64(-2), int64(-3)
	for _, tc := range []struct {
		bits  int64
		reply bool
		now   int64
		want  bool
	}{
		{both, true, same, true}, {both, false, same, true}, {asksOnly, true, same, true},
		{both, true, mesh.GrantOut, false}, {both, true, mesh.GrantIn | mesh.GrantInNamed, false},
		{both, false, mesh.GrantOut, false}, {asksOnly, true, mesh.GrantOut, false}, {both, true, 0, false},
		{both, true, asksOnly, true}, {asksOnly, true, both, true},
		{both, true, deny, false}, {both, false, deny, false}, {asksOnly, true, deny, false}, {both, true, noList, false},
	} {
		c := convCell(t, tc.bits)
		fr := msgFrame("conv", c.mesh.Convs.Start(convPeer, ULID))
		if tc.reply {
			fr["reply"] = true
		}
		if why := c.grantsMayReceive(c.mesh, c.link, fr, &msgMarks{}); why != "" {
			t.Fatalf("%+v: refused when it came: %s", tc, why)
		}
		switch tc.now {
		case same:
		case deny:
			c.flows.denies = []Deny{{From: denyAid, To: c.Aid}}
		case noList:
			setMode(c.mesh, "lists", map[string]*mesh.RevocationList{denyMesh: {Aud: denyMesh, Exp: 1,
				MeshStatus: "active", Claims: map[string]any{"policy_mode": "grants"}}})
		default:
			c.setRules(t, tc.now)
		}
		if got := (&HostHold{p: c.Proxy}).allowedNow(&held{name: "peer", link: c.link, fr: fr}); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

// told is what the harness reads about a message it sends to the cell «peer».
func (c *denyCell) told(t *testing.T) string {
	t.Helper()
	const nid = "11111111-2222-4333-8444-555555555555"
	c.senderDir = t.TempDir()
	c.nativeOut.Set("OUT1", nid)
	c.sendOut("peer", "an answer", "OUT1")
	b, err := os.ReadFile(filepath.Join(c.senderDir, nid+".json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := pyjson.LoadsObject(b)
	text, _ := doc["text"].(string)
	return text
}

// The same cases as tests/test_ipc_proxy_reply_count.py (those by time: internal/mesh/convs_test.go).
func TestARefusedAnswerNamesAnOlderCell(t *testing.T) {
	const older = "after the next message from there. " + OtherCellOlderText + "\n[a4sx msg "
	for _, tc := range []struct {
		steps string
		older bool
	}{
		{"", false}, {"bare", true}, {"null", true}, {"conv,used up", false}, {"bare,conv,used up", false},
		{"conv,bare,used up", true}, {"both ways,bare,marked,answers only", false}, {"not a conv", false},
		{"another cell", false}, {"no right,bare,answers only", false}, {"bare,rule gone", false},
	} {
		c := convCell(t, answersOnly)
		// a session that could take the message (only then it is noted), but no mirror for it
		c.sup, c.mirrorFail["peer"] = &supervisor{gid: goid()}, [2]float64{1, mono() + 600}
		for i, step := range strings.Split(tc.steps, ",") {
			came := func(kv ...any) {
				c.link.alive.Store(true)
				fr := msgFrame(append(kv, "msg_id", "M"+strconv.Itoa(i), "origin_proxy", c.link.Peer, "body", "hello",
					"to", map[string]any{"aid": denyMeAid},
					"hop", map[string]any{"count": float64(1), "path": []any{c.link.Peer}})...)
				c.onMsg(c.link, fr, &msgMarks{})
				c.link.alive.Store(true)
			}
			switch step {
			case "bare":
				came()
			case "null":
				came("conv", nil)
			case "conv":
				came("conv", convID)
			case "marked":
				came("conv", convID, "reply", true)
			case "not a conv":
				came("conv", "?")
			case "both ways":
				c.setRules(t, denyAll)
			case "answers only":
				c.setRules(t, answersOnly)
			case "no right":
				c.setRules(t, mesh.GrantReplyTo)
			case "another cell":
				c.mesh.Convs.Heard(mesh.ConvPeer{MeshID: denyMesh, IID: "ins_" + strings.Repeat("3", 32)}, false)
			case "rule gone":
				c.mesh.Convs.EndWhere(func(mesh.ConvPeer) bool { return true }, func(mesh.ConvPeer) bool { return true })
			case "used up":
				for ok := true; ok; {
					_, _, ok = c.mesh.Convs.Reply(convPeer)
				}
			}
		}
		text := c.told(t)
		if !strings.Contains(text, "it can only go as a reply") || strings.Contains(text, older) != tc.older ||
			strings.Contains(text, "newer a4sx") != tc.older {
			t.Errorf("%q: %q", tc.steps, text)
		}
	}
}

func TestTheOtherRefusalsNeverNameAnOlderCell(t *testing.T) {
	c := convCell(t, mesh.GrantIn|mesh.GrantInNamed)
	c.mesh.Convs.Heard(convPeer, false)
	if text := c.told(t); !strings.Contains(text, "access rules don't let") || strings.Contains(text, "newer") {
		t.Errorf("%q", text)
	}
}
