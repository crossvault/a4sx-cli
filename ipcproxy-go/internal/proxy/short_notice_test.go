package proxy

import (
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The Go half of tests/test_ipc_proxy_short_notices.py.

type shortRow struct {
	Kind, Key, Name string
	Until           string
	TTL             int `json:"ttl_s"`
	Short           string
}

func shortTable(t *testing.T) (map[string]string, []shortRow) {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/short_notices.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Names   map[string]string
		Notices []shortRow
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Notices) < 100 {
		t.Fatalf("%d rows, %v", len(doc.Notices), err)
	}
	return doc.Names, doc.Notices
}

// Every notice's short form, word for word as Python's, in a line under 150 characters.
func TestShortNoticesAreWordForWord(t *testing.T) {
	names, rows := shortTable(t)
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Kind+" "+r.Key] = true
		form := RcptShort[r.Key]
		if r.Kind == "delivery" {
			form = DeliveryShort[r.Key]
		}
		got := shortNotice(form, names[r.Name], r.Until, r.TTL)
		if got != r.Short {
			t.Errorf("%s %s %s:\n got %q\nwant %q", r.Kind, r.Key, r.Name, got, r.Short)
		}
		line := pyjson.Obj{{K: "type", V: "a4sx.notice"}, {K: "authority", V: "a4sx"}, {K: "text", V: got}}
		if n := len(pyjson.Compact(line)); n >= 150 || strings.Contains(got, "\n") {
			t.Errorf("%s %s: a line of %d: %q", r.Key, r.Name, n, got)
		}
	}
	for k := range DeliveryTexts {
		if !seen["delivery "+k] || DeliveryShort[k] == "" {
			t.Errorf("%s has no short form", k)
		}
	}
	for k := range RcptTexts {
		if !seen["rcpt "+k] {
			t.Errorf("%s isn't in the table", k)
		}
	}
}

// saidShort is a proxy without a session: what it says is kept, with its short form.
func saidShort(t *testing.T) (*Proxy, *Link, func(want ...string)) {
	t.Helper()
	p := queueCell(t)
	p.harnessPid, p.attachEP = 999999999, nil
	l := newLink(p, "p-x", nil, nil)
	return p, l, func(want ...string) {
		t.Helper()
		var got []string
		for _, n := range p.keptNotices {
			got = append(got, n.short)
		}
		if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Fatalf("said %q, want %q", got, want)
		}
		p.keptNotices = nil
	}
}

func TestAReceiptHasItsShortForm(t *testing.T) {
	for _, c := range [][3]string{{"held", "person", "held"}, {"denied", "", "not_delivered"},
		{"expired", "ttl", "not_delivered"}, {"dropped", "rate_limit", "not_delivered"}, {"released", "", "approved"},
		{"released", "uncertain", ""}} {
		p, l, said := saidShort(t)
		p.dstate.Set("M1", &dstate{to: "alice", peer: "p-x", link: l, t: mono(), state: "sent", caps: true,
			said: map[string]bool{}, wait: RcptWaitS})
		fr := map[string]any{"op": "rcpt", "msg_id": "M1", "status": c[0]}
		if c[1] != "" {
			fr["detail"] = c[1]
		}
		p.onRcpt(l, fr)
		said(shortNotice(c[2], "alice", "", 0))
	}
}

func TestACorrectionHasItsShortForm(t *testing.T) {
	for _, c := range [][4]string{{"", "", "rate_limited", "not_delivered"}, {"denied", "", "", "not_delivered"},
		{"dropped", "", "", "not_delivered"}, {"held", "person", "", "held"}, {"inbox", "", "", "arrived"},
		{"released", "", "", "arrived"}, {"inbox", "uncertain", "", ""}} {
		p, l, said := saidShort(t)
		p.swept.Set("M1", sweptEnt{to: "alice", peer: "p-x", t: mono()})
		if !p.lateFinal(l, "M1", c[0], c[1], c[2], false, false) {
			t.Fatalf("%q wasn't a late answer", c)
		}
		said(shortNotice(c[3], "alice", "", 0))
	}
}

func TestARefusalAndALostLinkHaveTheirShortForm(t *testing.T) {
	p, l, said := saidShort(t)
	p.flows = NewFlowSource(p, "", nil)
	p.notifySender("alice", "unknown_sender", "M1", false, true)
	p.dstate.Set("M2", &dstate{to: "alice", peer: "p-x", link: l, t: mono(), state: "sent", caps: true,
		said: map[string]bool{}, wait: RcptWaitS})
	p.sweepLink(l, nil)
	said(shortNotice("not_delivered", "alice", "", 0), shortNotice("not_confirmed", "alice", "", 0))
}

// A queued message: that it waits, and until when; then that its time is over.
func TestAQueuedMessageHasItsShortForms(t *testing.T) {
	p, _, said := saidShort(t)
	aid := p.byName["alice"]
	p.queueOffline("alice", aid, "hello", "M1", 0, 0, "queued", false, false, 0, 0)
	it := p.queues["alice"][0]
	said(shortNotice("waits_unreachable", "alice", formatExpUTC(it.expMs), 0))
	p.queueExpired("alice", it)
	said(shortNotice("not_in_time", "alice", "", it.ttlS))
}

// One the hook didn't take goes the old way, with its short form.
func TestANoticeTheHookLeftKeepsItsShortForm(t *testing.T) {
	p, _, said := saidShort(t)
	p.senderDir = t.TempDir()
	const nid = "01234567-89ab-cdef-0123-456789abcdef"
	if !p.senderNotice("alice", nid, NoticePrefix+"x\n[a4sx msg m]", "deliv-M1", true, false, "S") {
		t.Fatal("not handed to the hook")
	}
	v, _ := p.senderPend.Pop(nid)
	v.t -= SenderHookWaitS
	p.senderPend.Set(nid, v)
	_ = os.WriteFile(p.senderDir+"/"+nid+".json", []byte("{}"), 0o600)
	p.sweepSenderNotices()
	said("S")
}

// A closed link's notice that tells of a message, and any other one; and the short form on the watch's own line.
func TestTheShortFormReachesTheWatch(t *testing.T) {
	f := newAttachFixture(t)
	f.p.dstate, f.p.swept = NewOMap[string, *dstate](), NewOMap[string, sweptEnt]()
	f.p.meshNotice, f.p.noteSock = map[string]float64{}, "note"
	f.p.harnessOn.Store(true)
	c, br := f.openWatch(t)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	read := func(want string) {
		t.Helper()
		raw, err := br.ReadString('\n')
		var m map[string]any
		if err != nil || json.Unmarshal([]byte(raw), &m) != nil {
			t.Fatalf("%v: %q", err, raw)
		}
		got, ok := m["short"].(string)
		if got != want || ok != (want != "") || !strings.Contains(m["text"].(string), NoticePrefix[:len(NoticePrefix)-1]) ||
			strings.Contains(m["text"].(string), "my own") {
			t.Fatalf("short %q, want %q: %s", got, want, raw)
		}
	}
	l := newLink(f.p, "ins_x", nil, nil)
	f.p.meshLinkNotice(l, "gate_refused", false)
	read(shortNotice("not_delivered", "ins_x", "", 0))
	f.p.dstate.Set("M1", &dstate{to: "bob", peer: "ins_x", t: mono(), state: "sent"})
	f.p.meshLinkNotice(l, "leaving", false)
	read(shortNotice("not_confirmed", "ins_x", "", 0))
	f.p.meshLinkNotice(l, "protocol_error", false)
	read("")
	if !f.p.sayFrom("bob", NoticePrefix+"x\n[a4sx msg m]", "n1", "S") {
		t.Fatal("not said")
	}
	read("S")
	f.p.keepWords("m9", "my own words") // only in the short form: the watch keeps the full text on the disk
	if !f.p.sayFrom("bob", NoticePrefix+"x\n[a4sx msg m]", "lost-m9", "S") {
		t.Fatal("not said")
	}
	read(`S ("my own words")`)
	f.p.keptNotices = append(f.p.keptNotices, &keptNotice{to: "bob", text: NoticePrefix + "y", nid: "n2", short: "K", at: mono()})
	f.p.keptTick() // one that waited for the session
	read("K")
}

// A full queue that keeps the newest: the sender of the oldest hears that it was dropped, as in Python.
func TestTheOldestOfAFullQueueIsNamedDropped(t *testing.T) {
	p, _, said := saidShort(t)
	lists := reflect.ValueOf(p.mesh).Elem().FieldByName("lists")
	reflect.NewAt(lists.Type(), lists.Addr().UnsafePointer()).Elem().Set(reflect.ValueOf(map[string]*mesh.RevocationList{
		p.mesh.MeshID: {Exp: time.Now().Unix() + 600, MeshStatus: "active", Claims: map[string]any{"delivery": map[string]any{
			"v": json.Number("1"), "offline": "queue", "queue_max": json.Number("20"), "overflow": "drop_oldest"}}}}))
	if d := p.mesh.Delivery(); d.QueueMax != 20 || d.Overflow != "drop_oldest" {
		t.Fatalf("the mesh's rule isn't read: %+v", d)
	}
	aid := p.byName["alice"]
	for i := range 20 {
		p.queueOffline("alice", aid, "one", "M"+strconv.Itoa(i), 0, 0, "queued", true, false, 0, 0)
	}
	p.keptNotices = nil
	p.queueOffline("alice", aid, "two", "M20", 0, 0, "queued", true, false, 0, 0)
	if q := p.queues["alice"]; len(q) != 20 || q[0].mid != "M1" || len(p.keptNotices) == 0 {
		t.Fatalf("%d waiting, %d said", len(q), len(p.keptNotices))
	}
	text := p.keptNotices[0].text
	if !strings.HasPrefix(text, NoticePrefix+"dropped from the queue: 20 newer messages for «alice» were waiting") {
		t.Fatalf("said %q", text)
	}
	said(shortNotice("not_delivered", "alice", "", 0))
}
