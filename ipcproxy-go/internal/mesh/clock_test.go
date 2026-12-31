package mesh

// This computer's clock is set back while the proxy runs (spec mesh-registry §4.7). The Python proxy has the same cases:
// tests/test_ipc_proxy_clock_set_back.py. The real clock is never changed: time.Now() is the clock after the step, and
// what was issued before it carries stamps `back` seconds ahead.

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type clockRun struct {
	*livePair
	m    *Mode
	h    *noticeHost
	ml   *MeshLink
	at   int64 // the registry's time
	mu   sync.Mutex
	asks []string
	list string // what the registry answers
}

func (r *clockRun) signed(t *testing.T, seq, at int64, entries []any) string {
	return signTestRevList(t, r.priv, "k1", r.iss, makeRevClaims(r.iss, seq, at, at+895, "open", entries, nil))
}

// newClockRun is cell A with a link to B and a list stored just before its clock went back by `back` seconds.
func newClockRun(t *testing.T, back int64) *clockRun {
	t.Helper()
	r := &clockRun{livePair: newLivePair(t), h: &noticeHost{stubHost: stubHost{wants: true}}}
	r.m, _ = liveMode(t, r.livePair, Config{})
	m := r.m
	m.Host, m.revWake = r.h, make(chan struct{}, 1)
	m.JWKS.kidAt, m.JWKS.KidMinGap = time.Now(), time.Hour // no refetch: there is no registry here
	r.at = time.Now().Unix() + back
	held, err := VerifyRevocationList(r.signed(t, 1, r.at, nil), r.jwks, r.iss, testMesh, nil, r.at, nil)
	if err != nil {
		t.Fatal(err)
	}
	stampBefore(held, back)
	m.lists[testMesh], m.listSeq = held, map[string]int64{testMesh: 1}
	m.tokenIat, m.tokenExp = r.at-5, r.at+595
	r.ml = fakeLink(t, insB, "tls")
	r.ml.setClaims(&PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: r.at - 5, Exp: r.at + 595, Kid: "k1"})
	m.direct[insB] = r.ml
	r.list = r.signed(t, 1, r.at, nil)
	m.testRegDo = func(o RequestOpts) RequestResult {
		if !strings.Contains(o.Path, "/revocations") {
			return RequestResult{Status: 503, JSON: map[string]any{}}
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.asks = append(r.asks, o.Path)
		return RequestResult{Status: 200, JSON: map[string]any{"lists": []any{r.list}}}
	}
	return r
}

func (r *clockRun) asked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asks...)
}

// stampBefore gives a held list the clocks of a moment before the wall clock went back by `back` seconds.
func stampBefore(l *RevocationList, back int64) {
	c := readClocks()
	c.wall += float64(back)
	l.clk = &c
}

func TestARevocationCountsAfterAStep(t *testing.T) {
	for _, back := range []int64{0, 10, 600, 86400} {
		r := newClockRun(t, back)
		want := ""
		if back > 0 {
			want = "revocation_stale"
		}
		if code := r.m.Gate(r.ml); code != want {
			t.Errorf("back %d: before the new list: %q, want %q", back, code, want)
		}
		r.m.ApplyLists([]string{r.signed(t, 2, r.at, []any{map[string]any{"kind": "instance", "id": insB, "at": r.at + 1}})})
		want = "revoked"
		if back > SkewS { // not acceptable by this clock
			want = "revocation_stale"
		}
		if code := r.m.Gate(r.ml); code != want {
			t.Errorf("back %d: after it: %q, want %q", back, code, want)
		}
		r.m.recheckLinks()
		if r.ml.Alive() {
			t.Errorf("back %d: the link is still up", back)
		}
	}
}

func TestTheClockPauseIsSaidOnceAndEndsByItself(t *testing.T) {
	for _, back := range []int64{600, 86400} {
		r := newClockRun(t, back)
		for i := 0; i < 5; i++ {
			r.m.clockCheck()
		}
		if got := r.asked(); len(got) != 1 || strings.Contains(got[0], "since") || !strings.Contains(got[0], "wait=0") {
			t.Fatalf("back %d: asked %q", back, got)
		}
		if n := r.h.said(); len(n) != 1 || n[0] != [2]string{"revocation_stale", ClockBackText} {
			t.Fatalf("back %d: said %q", back, n)
		}
		if !r.m.clockWrong() || r.m.OwnOK() != "revocation_stale" || r.m.TrafficPolicy() != "closed" || r.m.listSeq[testMesh] != 1 {
			t.Fatalf("back %d: %v %q %d", back, r.m.clockWrong(), r.m.OwnOK(), r.m.listSeq[testMesh])
		}
		// the time is right again: the held list counts as before, and the loop asks at once
		l := r.m.lists[testMesh]
		l.Iat, l.Exp = l.Iat-back, l.Exp-back
		stampBefore(l, 0)
		r.m.clockCheck()
		if code := r.m.OwnOK(); code != "" || r.m.clockWrong() || len(r.m.revWake) != 1 {
			t.Fatalf("back %d: after it: %q %v", back, code, r.m.clockWrong())
		}
		if len(r.h.said()) != 1 {
			t.Fatalf("said %q", r.h.said())
		}
	}
}

// A registry that refuses every call over this computer's time (more than it corrects for): the same pause.
func TestTheClockPauseWhenTheRegistryRefusesTheTime(t *testing.T) {
	r := newClockRun(t, 86400)
	n := 0
	r.m.testRegDo = func(o RequestOpts) RequestResult {
		if strings.Contains(o.Path, "/revocations") {
			n++
		}
		return ans(401, "pop_invalid", time.Now().Add(86400*time.Second))
	}
	for i := 0; i < 5; i++ {
		r.m.clockCheck()
	}
	said := 0
	for _, x := range r.h.said() {
		if x[1] == ClockBackText {
			said++
		}
	}
	if n != 1 || said != 1 || !r.m.clockWrong() || r.m.Gate(r.ml) != "revocation_stale" {
		t.Fatalf("asked %d, said %q, %v %q", n, r.h.said(), r.m.clockWrong(), r.m.Gate(r.ml))
	}
}

func TestASmallStepFetchesOnceAndGoesOn(t *testing.T) {
	r := newClockRun(t, 10)
	for i := 0; i < 5; i++ {
		r.m.clockCheck()
	}
	if got := r.asked(); len(got) != 1 || strings.Contains(got[0], "since") {
		t.Fatalf("asked %q", got)
	}
	if code := r.m.Gate(r.ml); code != "" || len(r.h.said()) != 0 {
		t.Fatalf("%q %q", code, r.h.said())
	}
}

func TestAHandshakeNeedsAListInForce(t *testing.T) {
	lp := newLivePair(t)
	held, err := VerifyRevocationList(signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 1, lp.now, lp.now+895, "open", nil, nil)), lp.jwks, lp.iss, testMesh, nil, lp.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		back int64
		code string
	}{{0, "token_expired"}, {86400, "revocation_stale"}} {
		iat := lp.now - 86400 - 60
		tok := signJWS(t, lp.priv, map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
			map[string]any{"iss": lp.iss, "aud": testMesh, "sub": insB, "mbr": "mbr_b", "role": "member", "aid": lp.idB.Aid,
				"cnf": map[string]any{"spki_s256": lp.idB.S256}, "iat": iat, "exp": iat + 600})
		_, err := VerifyPeer(VerifyPeerOpts{MemberToken: tok, PeerSPKIDER: lp.idB.SPKI, OwnMeshID: testMesh, JWKS: lp.jwks,
			Issuer: lp.iss, Lists: map[string]*RevocationList{testMesh: held}, NoPin: true, Now: lp.now - c.back})
		assertCode(t, err, c.code)
	}
}

// The registry's clock and this one were ahead by the same time and are put right: the fresh list has the held number
// and a lower Exp.
func TestBothClocksPutRightReopensWithTheSameNumber(t *testing.T) {
	r := newClockRun(t, 7200)
	now := time.Now().Unix()
	r.list = r.signed(t, 1, now, nil)
	r.m.tokenIat, r.m.tokenExp = now-5, now+595
	r.ml.setClaims(&PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: now - 5, Exp: now + 595, Kid: "k1"})
	if own, gate := r.m.OwnOK(), r.m.Gate(r.ml); own != "revocation_stale" || gate != "revocation_stale" {
		t.Fatalf("before the fetch: %q %q", own, gate)
	}
	for i := 0; i < 5; i++ {
		r.m.clockCheck()
	}
	if own, gate := r.m.OwnOK(), r.m.Gate(r.ml); own != "" || gate != "" || r.m.listSeq[testMesh] != 1 {
		t.Fatalf("after it: %q %q, number %d", own, gate, r.m.listSeq[testMesh])
	}
	if n := r.h.said(); len(n) != 0 || len(r.asked()) != 1 {
		t.Fatalf("said %q, asked %q", n, r.asked())
	}
}

func TestAnOlderListNeverReplacesTheOneInForce(t *testing.T) {
	r := newClockRun(t, 0)
	m := r.m
	older, lower := r.signed(t, 1, r.at-300, nil), r.signed(t, 0, r.at, nil)
	held := m.lists[testMesh]
	for _, back := range []int64{0, 4} { // in force, also after an ordinary correction
		stampBefore(held, back)
		m.ApplyLists([]string{older, lower})
		if m.lists[testMesh] != held {
			t.Fatalf("back %d: replaced", back)
		}
	}
	stampBefore(held, 10)
	m.ApplyLists([]string{lower}) // a lower number: refused whatever the clock did
	if m.lists[testMesh] != held || m.OwnOK() != "revocation_stale" {
		t.Fatalf("a lower number was taken: %q", m.OwnOK())
	}
	m.ApplyLists([]string{r.list}) // the registry's: in force from here on
	fresh := m.lists[testMesh]
	if fresh == held || m.OwnOK() != "" {
		t.Fatalf("the fresh list: %q", m.OwnOK())
	}
	if m.ApplyLists([]string{older}); m.lists[testMesh] != fresh {
		t.Fatal("an older list replaced the fresh one")
	}
}

func TestAnAcceptedListKeepsTheClocks(t *testing.T) {
	r := newClockRun(t, 0)
	m := r.m
	m.lists, m.listSeq = map[string]*RevocationList{}, map[string]int64{}
	before := readClocks()
	m.ApplyLists([]string{r.list})
	l := m.lists[testMesh]
	if l == nil || l.clk == nil {
		t.Fatalf("stored without the clocks: %+v", l)
	}
	if d := l.clk.boot - before.boot; d < 0 || d > 30 || l.clk.wall < before.wall-1 {
		t.Fatalf("the clocks of another moment: %+v, before it %+v", *l.clk, before)
	}
	l.clk.wall += 10 // as if this clock had gone back since
	if m.OwnOK() != "revocation_stale" {
		t.Fatalf("own %q", m.OwnOK())
	}
}

// While no list is acceptable the loop asks once per revocations_every_s, not per poll_floor_s, and at once when woken.
func TestTheLoopAsksRarelyWhileTheClockIsWrong(t *testing.T) {
	r := newClockRun(t, 600)
	r.m.Cfg.Timing["poll_floor_s"] = 0.01
	r.m.clockCheck()
	if !r.m.clockWrong() {
		t.Fatal("not paused over the clock")
	}
	n := len(r.asked())
	done := make(chan struct{})
	go func() { defer close(done); r.m.revocationsLoop() }()
	defer func() { r.m.cancel(); <-done }()
	r.waitAsked(t, n+1)
	time.Sleep(300 * time.Millisecond) // 30 times poll_floor_s
	if got := len(r.asked()); got != n+1 {
		t.Fatalf("asked %d times", got-n)
	}
	r.m.revWake <- struct{}{}
	r.waitAsked(t, n+2)
}

func (r *clockRun) waitAsked(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); len(r.asked()) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("asked %d times, want %d", len(r.asked()), n)
		}
	}
}

func TestAStartWithTheClockBehindWaitsForTheRightTime(t *testing.T) {
	for _, back := range []int64{20, 600, 7200, 86400} {
		r := newClockRun(t, back)
		m := r.m
		m.lists, m.listSeq = map[string]*RevocationList{}, map[string]int64{} // nothing is kept over a restart
		want := ""
		if back > SkewS {
			want = "revocation_stale"
		}
		for i := 0; i < 3; i++ {
			m.clockCheck()
			if err := m.pollRevocations(25); err != nil {
				t.Fatal(err)
			}
		}
		if own, gate := m.OwnOK(), m.Gate(r.ml); own != want || gate != want || (len(m.lists) == 0) != (want != "") {
			t.Errorf("back %d: %q %q, want %q; %d lists", back, own, gate, want, len(m.lists))
		}
		if want == "" {
			continue
		}
		now := time.Now().Unix() // the time is right again
		m.tokenIat, m.tokenExp = now-5, now+595
		r.ml.setClaims(&PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: now - 5, Exp: now + 595, Kid: "k1"})
		r.list = r.signed(t, 1, now, nil)
		if err := m.pollRevocations(25); err != nil {
			t.Fatal(err)
		}
		if own, gate := m.OwnOK(), m.Gate(r.ml); own != "" || gate != "" {
			t.Errorf("back %d, after it: %q %q", back, own, gate)
		}
	}
}

// With -race: the check, the fetches and the readers at the same time.
func TestTheClockCheckBesideFetchesAndReaders(t *testing.T) {
	r := newClockRun(t, 10)
	l1, l2 := r.signed(t, 1, r.at, nil), r.signed(t, 2, r.at, nil)
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() { r.m.clockCheck() },
		func() { r.m.ApplyLists([]string{l1}) },
		func() { r.m.ApplyLists([]string{l2}) },
		func() { r.m.Gate(r.ml) },
		func() { r.m.OwnOK(); r.m.TrafficPolicy(); r.m.RulesNow(); r.m.clockWrong() },
		func() { _ = r.m.pollRevocations(1) },
		func() { r.m.recheckLinks(); r.m.clockHoldMint(time.Now()) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				f()
			}
		}()
	}
	wg.Wait()
	if r.m.listSeq[testMesh] != 2 || r.m.OwnOK() != "" {
		t.Fatalf("number %d, own %q", r.m.listSeq[testMesh], r.m.OwnOK())
	}
}

// What counts as set back: the examples both proxies read. The clocks are the file's, so a busy machine changes nothing.
func TestClockBackRule(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/mesh_clock_back.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Start   [2]float64
		InForce []struct {
			Name   string
			Start  *[2]float64
			Iat    int64
			Clocks *bool
			Steps  [][3]any
		} `json:"in_force"`
		Fresh []struct {
			Name     string
			Iat, Exp int64
			Fresh    bool
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.InForce) == 0 || len(doc.Fresh) == 0 {
		t.Fatalf("%v, %d and %d examples", err, len(doc.InForce), len(doc.Fresh))
	}
	for _, c := range doc.InForce {
		start := doc.Start
		if c.Start != nil {
			start = *c.Start
		}
		now := clockPair{wall: start[0], boot: start[1]}
		stored := now
		l := &RevocationList{Seq: 7, Iat: int64(math.Floor(now.wall)) + c.Iat, Exp: 1 << 40, clk: &stored}
		if c.Clocks != nil && !*c.Clocks {
			l.clk = nil
		}
		for i, s := range c.Steps {
			now.wall += s[0].(float64)
			now.boot += s[1].(float64)
			if back := l.clockBackAt(now); (back > 0) != s[2].(bool) {
				t.Errorf("%s, step %d: %v", c.Name, i, back)
			}
		}
	}
	at := int64(doc.Start[0])
	for _, c := range doc.Fresh {
		if got := (&RevocationList{Iat: at + c.Iat, Exp: at + c.Exp}).fresh(at); got != c.Fresh {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
}

func TestInForceKeepsTheRest(t *testing.T) {
	l := &RevocationList{Seq: 7, Exp: 1 << 40}
	if stampBefore(l, 0); l.inForce() != l {
		t.Error("not in force with the clocks as they were")
	}
	stampBefore(l, 600)
	if got := l.inForce(); got.Exp != 0 || got.Seq != 7 || l.Exp != 1<<40 {
		t.Errorf("%+v, held %+v", got, l)
	}
	if (*RevocationList)(nil).inForce() != nil {
		t.Error("no list")
	}
}

func TestBootClockRuns(t *testing.T) {
	a := bootClock()
	time.Sleep(50 * time.Millisecond)
	if d := bootClock() - a; d < 0.02 || d > 5 {
		t.Fatalf("moved %v s", d)
	}
}
