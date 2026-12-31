package mesh

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The same cases as tests/test_ipc_proxy_grants_p2.py has for MeshConvs, and what a count taken back does.
var (
	convP     = ConvPeer{"msh_a", "ins_" + strings.Repeat("2", 32)}
	convOther = ConvPeer{"msh_a", "ins_" + strings.Repeat("3", 32)}
	convA     = strings.Repeat("A", 26)
	convB     = strings.Repeat("B", 26)
)

type convCell struct {
	*MeshConvs
	t time.Duration
	n int
}

func newConvCell() *convCell {
	c := &convCell{MeshConvs: &MeshConvs{}, t: 1000 * time.Second}
	c.clock = func() time.Duration { return c.t }
	return c
}

func (c *convCell) start(p ConvPeer) string {
	return c.Start(p, func() string { c.n++; return fmt.Sprintf("%026d", c.n) })
}

func (c *convCell) accept(p ConvPeer, id string) bool { _, ok := c.Accept(p, id); return ok }

func (c *convCell) reply(p ConvPeer) string { id, _, _ := c.Reply(p); return id }

func TestOneOpenConversationPerCell(t *testing.T) {
	c := newConvCell()
	a := c.start(convP)
	if c.start(convP) != a || c.start(convOther) == a {
		t.Fatal("not one conversation per cell")
	}
	if c.accept(convP, "0") || c.accept(convP, "") || c.accept(convOther, a) || c.accept(ConvPeer{"msh_b", convP.IID}, a) {
		t.Fatal("a reply was taken outside the conversation with that cell")
	}
	if !c.CanAccept(convP, a) || !c.accept(convP, a) {
		t.Fatal("a reply inside it was refused")
	}
}

func TestTheStartersLimits(t *testing.T) {
	c := newConvCell()
	a := c.start(convP)
	c.t += 59 * time.Minute
	if !c.accept(convP, a) {
		t.Fatal("refused 59 min after the starter's message")
	}
	c.t += 59 * time.Minute
	if c.accept(convP, a) {
		t.Fatal("a reply extended it")
	}
	b := c.start(convP)
	if b == a {
		t.Fatal("the next message must open a new conversation")
	}
	for i := range ConvReplies {
		if !c.accept(convP, b) {
			t.Fatalf("reply %d refused", i+1)
		}
	}
	if c.CanAccept(convP, b) || c.accept(convP, b) {
		t.Fatal("reply 21 taken")
	}
	if x := c.start(convP); x == a || x == b {
		t.Fatal("the 20th reply must end the conversation")
	}
	c = newConvCell()
	x, from := c.start(convP), c.t
	for range 25 {
		c.t += 3500 * time.Second
		if c.start(convP) != x && c.t-from < convLife {
			t.Fatal("ended before 24 h while the starter wrote")
		}
	}
	if c.start(convP) == x {
		t.Fatal("still open after 24 h")
	}
}

func TestSixtyRepliesPerHour(t *testing.T) {
	c := newConvCell()
	for range 3 {
		id := c.start(convP)
		for range 20 {
			if !c.accept(convP, id) {
				t.Fatal("refused within 60")
			}
		}
	}
	if c.accept(convP, c.start(convP)) {
		t.Fatal("the 61st within the hour was taken")
	}
	c.t += time.Hour
	if !c.accept(convP, c.start(convP)) {
		t.Fatal("refused in the next hour")
	}
	c = newConvCell()
	for i := range 4 {
		c.Seen(convP, fmt.Sprintf("%026d", i))
		for range 20 {
			if ok := c.reply(convP) != ""; ok != (i < 3) {
				t.Fatalf("conversation %d: sent %v", i, ok)
			}
		}
	}
}

func TestTheReplierPicksTheMostRecentConversation(t *testing.T) {
	c := newConvCell()
	if c.reply(convP) != "" {
		t.Fatal("a reply with nothing started")
	}
	for _, bad := range []string{"", "not a conv!", convA + "\n", strings.Repeat("A", 33)} {
		c.Seen(convP, bad)
	}
	if c.CanReply(convP) {
		t.Fatal("a malformed conversation was noted")
	}
	c.Seen(convP, convA)
	c.t += 10 * time.Second
	c.Seen(convP, convB)
	for range 20 {
		if got := c.reply(convP); got != convB {
			t.Fatalf("went in %q", got)
		}
	}
	if c.reply(convP) != convA {
		t.Fatal("the older one is still open")
	}
	if c.CanReply(convOther) || c.CanReply(ConvPeer{"msh_b", convP.IID}) {
		t.Fatal("another cell can be answered in it")
	}
	c.t += time.Hour
	if c.reply(convP) != "" {
		t.Fatal("open an hour after the last message")
	}
}

func TestTheTablesAreBounded(t *testing.T) {
	c := newConvCell()
	iid := func(i int) ConvPeer { return ConvPeer{"msh_a", fmt.Sprintf("ins_%032x", i)} }
	for i := range ConvMax + 5 {
		c.start(iid(i))
		c.Seen(iid(i), convA)
	}
	if len(c.started.m) != ConvMax || len(c.received.m) != ConvMax || c.started.l.Len() != ConvMax || len(c.openTo) != ConvMax {
		t.Fatalf("%d started, %d received, %d open", len(c.started.m), len(c.received.m), len(c.openTo))
	}
	if c.openTo[iid(0)] != nil || c.CanReply(iid(0)) || !c.CanReply(iid(ConvMax)) {
		t.Fatal("not the least recently used one ended")
	}
	c.EndWhere(func(p ConvPeer) bool { return strings.HasSuffix(p.IID, "1") }, func(ConvPeer) bool { return true })
	if len(c.received.m) != 0 || c.openTo[iid(0x101)] != nil || c.openTo[iid(0x102)] == nil {
		t.Fatal("ended the wrong ones")
	}
}

func TestACellThatOpensManyEndsItsOwn(t *testing.T) {
	c := newConvCell()
	c.Seen(convP, convA)
	for i := range ConvOpenPerPeer + 3 {
		c.t += time.Second
		c.Seen(convOther, fmt.Sprintf("%026d", i))
	}
	if len(c.received.m) != ConvOpenPerPeer+1 {
		t.Fatalf("%d open", len(c.received.m))
	}
	for i := 0; len(c.received.m) < ConvMax; i++ {
		c.Seen(ConvPeer{"msh_a", fmt.Sprintf("ins_x%031x", i/ConvOpenPerPeer)}, fmt.Sprintf("%026d", i%ConvOpenPerPeer))
	}
	c.Seen(ConvPeer{"msh_a", "ins_last"}, convA)
	if !c.CanReply(convP) || len(c.received.m) != ConvMax {
		t.Fatal("a cell with one conversation lost it to others that opened many")
	}
}

func TestACountTakenBack(t *testing.T) {
	c := newConvCell()
	id := c.start(convP)
	for range ConvReplies - 1 {
		c.accept(convP, id)
	}
	back, ok := c.Accept(convP, id) // the 20th ends it
	if !ok || c.CanAccept(convP, id) {
		t.Fatal("not ended by the 20th")
	}
	back()
	back() // once only
	if !c.accept(convP, id) || c.accept(convP, id) || len(c.accepted[convP]) != ConvReplies {
		t.Fatal("exactly one more reply must fit")
	}
	id = c.start(convP)
	back, _ = c.Accept(convP, id)
	c.EndWhere(func(ConvPeer) bool { return true }, func(ConvPeer) bool { return true })
	back()
	if c.CanAccept(convP, id) {
		t.Fatal("a conversation whose rule is gone came back")
	}
	c.Seen(convP, convA)
	for range ConvReplies - 1 {
		c.reply(convP)
	}
	_, back, _ = c.Reply(convP)
	if c.CanReply(convP) {
		t.Fatal("reply 21 possible")
	}
	back()
	if c.reply(convP) != convA || c.CanReply(convP) {
		t.Fatal("exactly one more reply must fit")
	}
}

func TestSweepEndsWhatIsOver(t *testing.T) {
	c := newConvCell()
	c.start(convP)
	c.Seen(convP, convA)
	if c.Sweep() {
		t.Fatal("ended too early")
	}
	c.t += time.Hour
	if !c.Sweep() || len(c.started.m)+len(c.received.m)+len(c.openTo) != 0 || c.Sweep() {
		t.Fatal("not swept once")
	}
}

func TestARuleThatIsGoneEndsItsConversations(t *testing.T) {
	m := &Mode{MeshID: "msh_a"}
	rules := func(bits int64) *AccessRules {
		return &AccessRules{Rev: big.NewInt(1), Peers: map[string]int64{convP.IID[4:]: bits}}
	}
	newID := func() string { return convB }
	for _, tc := range []struct {
		rules           *AccessRules
		started, answer bool
	}{{rules(GrantReplyFrom | GrantReplyTo), true, true}, {rules(GrantReplyFromNamed), true, false},
		{rules(GrantReplyTo), false, true}, {rules(GrantOut | GrantIn), false, false}, {nil, false, false}} {
		m.Convs = MeshConvs{}
		m.Convs.Start(convP, newID)
		m.Convs.Seen(convP, convA)
		m.endConvs(tc.rules)
		if s, a := m.Convs.CanAccept(convP, convB), m.Convs.CanReply(convP); s != tc.started || a != tc.answer {
			t.Errorf("%+v: started %v, answer %v", tc, s, a)
		}
	}
}

func TestWhatIsKeptAboutOlderCellsIsBounded(t *testing.T) {
	c := newConvCell()
	iid := func(i int) ConvPeer { return ConvPeer{"msh_a", fmt.Sprintf("ins_%032x", i)} }
	for i := range ConvMax {
		c.t += time.Millisecond
		c.Heard(iid(i), false)
	}
	for _, i := range []int{0, ConvMax} { // the first one again, then a new one
		c.t += time.Millisecond
		c.Heard(iid(i), false)
	}
	if len(c.bare) != ConvMax || !c.IsBare(iid(0)) || c.IsBare(iid(1)) || !c.IsBare(iid(ConvMax)) {
		t.Fatalf("%d kept, or not the one heard longest ago went", len(c.bare))
	}
	c.t += convLife
	c.Sweep()
	if len(c.bare) != 0 {
		t.Fatal("kept longer than a conversation can last")
	}
}

func TestAnOlderCellIsForgottenWithItsRule(t *testing.T) {
	c := newConvCell()
	c.Heard(convP, false)
	c.Heard(convOther, false)
	c.EndWhere(func(ConvPeer) bool { return true }, func(p ConvPeer) bool { return p == convP })
	if c.IsBare(convP) || !c.IsBare(convOther) {
		t.Fatal("not exactly the one whose rule is gone")
	}
	c.t += time.Hour
	if c.Sweep(); !c.IsBare(convOther) {
		t.Fatal("forgotten after an hour")
	}
	c.t += convLife
	if c.IsBare(convOther) {
		t.Fatal("still there after a day")
	}
}
