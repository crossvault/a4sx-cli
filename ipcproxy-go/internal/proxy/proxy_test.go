package proxy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	a1 = "IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	b1 = "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

func doc(t *testing.T, s string) any {
	t.Helper()
	v, err := pyjson.Loads([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The cases of tests/test_ipc_proxy_poc.py test_flows_document_validation.
func TestValidateFlowsDoc(t *testing.T) {
	ok := `{"version": 1, "rev": 3, "flows": [
		{"id": "f-1", "from_aid": "` + a1 + `", "to_aid": "` + b1 + `", "direction": "one-way", "replies": "allowed"},
		{"id": "f-2", "from_aid": "*", "to_aid": "` + b1 + `", "direction": "both", "expires": "2030-01-01T00:00:00Z"}]}`
	got, err := ValidateFlowsDoc(doc(t, ok))
	if err != nil || len(got) != 2 || got[0].Raw["id"] != "f-1" || got[1].Exp == nil || *got[1].Exp < float64(time.Now().Unix()) {
		t.Fatalf("valid doc: %v %v", got, err)
	}
	if got[0].Direction != "one-way" || got[0].Replies != "allowed" || got[1].Replies != "none" {
		t.Error("direction/replies normalised")
	}
	bad := []string{`{"version": 2, "flows": []}`, `{"version": true, "flows": []}`, `{"version": 1}`, `{"version": 1, "flows": [{"from_aid": "*", "to_aid": "*"}]}`,
		`{"version": 1, "flows": [{"from_aid": "` + a1 + `"}]}`,
		`{"version": 1, "flows": [{"from_aid": "` + a1 + `", "to_aid": "` + b1 + `", "direction": "sideways"}]}`,
		`{"version": 1, "flows": [{"from_aid": "` + a1 + `", "to_aid": "` + b1 + `", "expires": "tomorrow"}]}`,
		`{"version": 1, "flows": [{"from_aid": "Ishort", "to_aid": "` + b1 + `"}]}`,
		`{"version": 1, "flows": [{"from_aid": "` + a1 + `", "to_aid": "bob"}]}`, `[]`, `"x"`,
		`{"version": 1, "flows": [{"from_aid": "` + a1 + `", "to_aid": "` + b1 + `", "note": 5}]}`}
	for _, s := range bad {
		if _, err := ValidateFlowsDoc(doc(t, s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	if _, err := ValidateFlowsDoc(doc(t, `{"version": 1.0, "flows": []}`)); err != nil {
		t.Error("version 1.0 == 1 in Python")
	}
}

func TestDeniesAndSides(t *testing.T) {
	d := doc(t, `{"version": 1, "flows": [], "denies": [{"from_aid": "*", "to_aid": "`+b1+`"}]}`)
	ds, err := ValidateDeniesDoc(d)
	if err != nil || len(ds) != 1 {
		t.Fatal(ds, err)
	}
	p := &Proxy{}
	p.flows = NewFlowSource(p, "", nil)
	p.flows.denies = ds
	if !p.flows.Denied(Who{Aid: a1, Name: "a"}, Who{Aid: b1, Name: "b"}) || p.flows.Denied(Who{Aid: b1}, Who{Aid: a1}) {
		t.Error("a deny matches its direction only")
	}
	if _, err := ValidateDeniesDoc(doc(t, `{"denies": null}`)); err == nil {
		t.Error("denies: null is not a list")
	}
	f := newFlow(map[string]any{"from": "alice", "to": "bob"}, "both", "none", nil)
	if !f.side("from", Who{Name: "alice"}) || f.side("from", Who{NoName: true}) || f.side("to", Who{Name: "alice"}) {
		t.Error("a static flow matches by name")
	}
	w := newFlow(map[string]any{"from_aid": "*", "to_aid": b1}, "both", "none", nil)
	if !w.side("from", Who{Aid: a1}) || w.side("from", Who{Name: "x"}) {
		t.Error("`*` is any agent with an aid")
	}
}

func TestTexts(t *testing.T) {
	if FmtDur(30) != "30 s" || FmtDur(300) != "5 min" || FmtDur(5400) != "1 h 30 min" || FmtDur(0) != "0 s" || FmtDur(3661) != "1 h 1 min 1 s" {
		t.Error("fmt_dur")
	}
	if RcptText("bob", "inbox", "") != "" {
		t.Error("inbox is silence")
	}
	if got := RcptText("bob", "held", "mode_mismatch"); !strings.HasPrefix(got, "bob received your message") || strings.Contains(got, "{p}") {
		t.Error(got)
	}
	if got := RcptText("bob", "dropped", "rate_limit"); !strings.Contains(got, "(its rate limit)") {
		t.Error(got)
	}
	if got := RcptText("bob", "dropped", "nonsense"); !strings.Contains(got, "(a rate limit, a duplicate or a full queue)") {
		t.Error(got)
	}
	if pyFormat("{p} and {{x}} {q}", map[string]string{"p": "P"}) != "P and {x} {q}" {
		t.Error("pyFormat")
	}
	if _, ok := senderNoticeText("[a4sx ipc-proxy notice] ok\nline"); !ok {
		t.Error("a notice with a newline is fine")
	}
	if _, ok := senderNoticeText("[a4sx ipc-proxy notice] bell\x07"); ok {
		t.Error("a non-printable is refused")
	}
	if _, ok := senderNoticeText("plain text"); ok {
		t.Error("only a4sx's own notices")
	}
}

func TestIdsAndRepr(t *testing.T) {
	u := ULID()
	if len(u) != 26 || strings.Trim(u, Crockford) != "" {
		t.Errorf("ULID %s", u)
	}
	if !NameRe.MatchString("alice.acme") || NameRe.MatchString("Alice") || !NameRe.MatchString("bob") || NameRe.MatchString("bob\n") {
		t.Error("NAME_RE: a name, and no line break at its end")
	}
	for in, want := range map[any]string{"bob": "'bob'", "it's": `"it's"`, nil: "None", "a\nb": `'a\nb'`, true: "True"} {
		if got := PyRepr(in); got != want {
			t.Errorf("repr(%v) = %s, want %s", in, got, want)
		}
	}
	if ProxyIDOf(a1) != "p-AAAAAAAAAA" || ShortIDOf(a1) != "AAAAAAAA" {
		t.Error("ids")
	}
}

func TestRealpathIsNonStrict(t *testing.T) {
	d := t.TempDir()
	symlinkOrSkip(t, d, filepath.Join(d, "link"))
	real, _ := filepath.EvalSymlinks(d)
	if got := Realpath(filepath.Join(d, "link", "missing", "x")); got != filepath.Join(real, "missing", "x") {
		t.Errorf("Realpath = %s", got)
	}
	if !within("/a/b", "/a") || within("/ab", "/a") || !within("/a", "/a") || !within("/x", "/") {
		t.Error("within is commonpath")
	}
}

func TestNativeStatusFields(t *testing.T) {
	if got := pyjson.Dumps(nativeStatusFields("refused", "")); got != `{"status": "expired", "status_detail": "refused"}` {
		t.Error(got)
	}
	if got := pyjson.Dumps(nativeStatusFields("dropped", "duplicate")); got != `{"status": "dropped", "drop_reason": "duplicate"}` {
		t.Error(got)
	}
	if nativeStatusFields("inbox", "") != nil {
		t.Error("inbox has no native status")
	}
}

func TestBucket(t *testing.T) {
	b := NewBucket(2, 60)
	if !b.Take() || !b.Take() || b.Take() {
		t.Error("burst 2")
	}
}

func TestOMap(t *testing.T) {
	m := NewOMap[string, int]()
	m.Set("a", 1)
	m.Set("b", 2)
	m.Set("a", 3)
	if k, v, _ := m.Front(); k != "a" || v != 3 {
		t.Error("an update keeps the place")
	}
	m.MoveToEnd("a")
	if k, _, _ := m.PopFront(); k != "b" || m.Len() != 1 {
		t.Error("order")
	}
}

func TestDedupSurvivesARestart(t *testing.T) {
	d := t.TempDir()
	x := NewDedup(d)
	if !x.Add("m1") || x.Add("m1") || !x.Add("m2") {
		t.Fatal("add")
	}
	x.Remove("m2")
	x.Tick()
	x.mu.Lock()
	x.sync()
	x.mu.Unlock()
	y := NewDedup(d)
	if y.Add("m1") || !y.Add("m2") {
		t.Error("m1 stays seen, m2 was removed")
	}
}

func TestRouteToTreatsAWithdrawnRouteAsOffline(t *testing.T) {
	p := &Proxy{routes: map[string]*Route{}, links: map[string]*Link{}}
	l := &Link{}
	l.alive.Store(true)
	p.links["p-x"] = l
	p.routes[a1] = &Route{Name: "bob", Origin: "p-x", Slots: map[string]Slot{}}
	if _, _, _, _, ok := p.routeTo(a1); ok {
		t.Fatal("no slot left: offline, never a panic under the lock")
	}
	p.routes[a1].Slots["s2"] = Slot{Launch: "L2"}
	p.routes[a1].Slots["s1"] = Slot{Launch: "L1"}
	if lk, slot, launch, _, ok := p.routeTo(a1); !ok || lk != l || slot != "s1" || launch != "L1" {
		t.Error("the first slot, sorted")
	}
	if _, _, _, _, ok := p.routeTo(""); ok {
		t.Error("an unknown name is offline")
	}
	if (&Route{}).firstSlot() != "" {
		t.Error("firstSlot of none")
	}
}

func TestPyIntAndExpandUser(t *testing.T) {
	for in, want := range map[string]int{" 12 ": 12, "+3": 3, "-4": -4, "1_000": 1000} {
		if n, err := pyInt(in); err != nil || n != want {
			t.Errorf("pyInt(%q) = %d %v", in, n, err)
		}
	}
	for _, bad := range []string{"_1", "1__0", "1_", "x", "", "1.5"} {
		if _, err := pyInt(bad); err == nil {
			t.Errorf("pyInt(%q) accepted", bad)
		}
	}
	if runtime.GOOS == "windows" { // ntpath.expanduser: USERPROFILE, else HOMEDRIVE + HOMEPATH; HOME is not read (Python 3.12)
		t.Setenv("HOME", "/h/")
		t.Setenv("USERPROFILE", `C:\Users\u`)
		if expandUser("~") != `C:\Users\u` || expandUser(`~\a`) != `C:\Users\u\a` || expandUser("~/a") != `C:\Users\u/a` ||
			expandUser("x~") != "x~" {
			t.Error("expanduser with USERPROFILE")
		}
		t.Setenv("USERPROFILE", "")
		t.Setenv("HOMEDRIVE", "D:")
		t.Setenv("HOMEPATH", `\home\v`)
		if expandUser(`~\a`) != `D:\home\v\a` {
			t.Error("expanduser with HOMEDRIVE + HOMEPATH")
		}
		t.Setenv("HOMEPATH", "")
		if expandUser("~") != "~" {
			t.Error("expanduser without a home")
		}
		return
	}
	t.Setenv("HOME", "")
	if expandUser("~") != "/" || expandUser("~/.claude") != "/.claude" || expandUser("x~") != "x~" {
		t.Error("expanduser with HOME empty")
	}
	t.Setenv("HOME", "/h/")
	if expandUser("~/a") != "/h/a" {
		t.Error("trailing slash dropped")
	}
	// Without HOME (t.Setenv above puts it back) it's the account's home, which hostpath's own test compares with
	// os/user; here it is testiso's.
	_ = os.Unsetenv("HOME")
	home, err := hostpath.UserHome()
	if err != nil || home == "" || expandUser("~") != home || expandUser("~/.claude") != home+"/.claude" {
		t.Errorf("expanduser without HOME: %q, want %q (%v)", expandUser("~"), home, err)
	}
}

func TestAWildcardNoticeToAPeerWithAShortAidNeverPanics(t *testing.T) {
	if pySlice("Ix", 1, 9) != "x" || pySlice("", 1, 9) != "" || pySlice("Iüabcdefgh", 1, 9) != "üabcdefg" {
		t.Error("pySlice is Python's s[1:9]")
	}
	p := &Proxy{Aid: a1, routes: map[string]*Route{"Ix": {Name: "x"}}, mirrors: map[string]*Mirror{},
		wildNotice: map[wildKey]bool{}, liveKeys: map[string]bool{"k": true},
		pending: []pendingNotice{{aid: "*", key: "k", direction: "both", nid: "widen-1"}}}
	p.FlushNotices() // the peer has no mirror yet: the notice stays pending, nothing panics
	if len(p.pending) != 1 {
		t.Error("a wildcard notice stays pending")
	}
}
