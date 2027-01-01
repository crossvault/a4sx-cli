package mesh

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #3036 round 6: the reviewer's F1-F7 and the review's sharpenings.

var (
	insA = "ins_" + strings.Repeat("a", 32)
	insB = "ins_" + strings.Repeat("b", 32)
)

// livePair is two cells of testMesh with tokens and a list that are valid NOW (makePairConfigs' are for a fixed
// past instant), so a Mode's own handshakeCfg (real time) accepts them.
type livePair struct {
	priv       *rsa.PrivateKey
	jwks       map[string]any
	iss        string
	idA, idB   *Identity
	tokA, tokB string
	list       *RevocationList
	now        int64
}

func newLivePair(t *testing.T) *livePair {
	t.Helper()
	lp := &livePair{now: time.Now().Unix(), iss: "https://reg.example"}
	priv, jwk := makeRSAJWK(t, "k1", 2048)
	lp.priv, lp.jwks = priv, map[string]any{"keys": []any{jwk}}
	var err error
	if lp.idA, err = LoadOrCreateIdentity(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if lp.idB, err = LoadOrCreateIdentity(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	rev := signJWS(t, priv, map[string]any{"alg": "RS256", "typ": RevocationsTyp, "kid": "k1"},
		map[string]any{"iss": lp.iss, "aud": testMesh, "iat": lp.now - 10, "exp": lp.now + 600, "seq": 1,
			"mesh_status": "active", "entries": []any{}, "feds": map[string]any{}, "kids_revoked": []any{}})
	if lp.list, err = VerifyRevocationList(rev, lp.jwks, lp.iss, testMesh, nil, lp.now, nil); err != nil {
		t.Fatal(err)
	}
	tok := func(sub, mbr string, id *Identity) string {
		return signJWS(t, priv, map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
			map[string]any{"iss": lp.iss, "aud": testMesh, "sub": sub, "mbr": mbr, "role": "member", "aid": id.Aid,
				"cnf": map[string]any{"spki_s256": id.S256}, "iat": lp.now - 5, "exp": lp.now + 300})
	}
	lp.tokA, lp.tokB = tok(insA, "mbr_a", lp.idA), tok(insB, "mbr_b", lp.idB)
	return lp
}

// serverB is cell B's side of a handshake (ServeTLS's config).
func (lp *livePair) serverB() HandshakeConfig {
	return HandshakeConfig{Identity: lp.idB, MeshID: testMesh, InstanceID: insB, MemberToken: lp.tokB, JWKS: lp.jwks,
		Issuer: lp.iss, Lists: map[string]*RevocationList{testMesh: lp.list}, Nonces: NewNonceCache(),
		Timeout: 5 * time.Second}
}

// liveMode is cell A as a Mode with a current token, list and JWKS (no registry behind it).
func liveMode(t *testing.T, lp *livePair, cfg Config) (*Mode, *stubHost) {
	t.Helper()
	m, h := stubMode(t, cfg)
	m.Ident, m.IID = lp.idA, insA
	m.token, m.tokenMbr, m.tokenIat, m.tokenExp, m.tokenAt = lp.tokA, "mbr_a", lp.now-5, lp.now+300, time.Now()
	m.lists[testMesh] = lp.list
	m.JWKS = &JWKSCache{doc: lp.jwks, at: time.Now(), MaxAge: time.Hour}
	m.Reg = &RegistryClient{Origin: "https://reg.example", Issuer: lp.iss}
	m.Nonces = NewNonceCache()
	m.ctx, m.cancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		m.cancel()
		// a part that is just ending may still write the peer view: waited for, and none begins after it, or the test's own
		// folder can't be removed. Kept locked on purpose; not waited for longer than this (a test may leave it locked itself).
		for end := time.Now().Add(5 * time.Second); !m.peerViewMu.TryLock() && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
	})
	return m, h
}

// ---- F1: step8's kids_revoked rule (MeshMode.step8) -----------------------------------------------------------------
func TestStep8ClosesOnARevokedKid(t *testing.T) {
	now := time.Now().Unix()
	peer := &PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: now - 5, Exp: now + 300, Kid: "k1"}
	list := func(kids ...string) map[string]*RevocationList {
		return map[string]*RevocationList{testMesh: {Exp: now + 600, MeshStatus: "active", KidsRevoked: kids}}
	}
	if code := Step8(peer, testMesh, list(), now); code != "" {
		t.Fatalf("no kid revoked: %q", code)
	}
	if code := Step8(peer, testMesh, list("k0", "k1"), now); code != "token_signature" {
		t.Fatalf("the token's kid revoked: %q, want token_signature", code)
	}
	if code := Step8(peer, testMesh, list("k2"), now); code != "" {
		t.Fatalf("another kid revoked: %q", code)
	}
	// Python's order: a revoked kid is said before an expired token, after a stale list
	expired := *peer
	expired.Exp = now - 1
	if code := Step8(&expired, testMesh, list("k1"), now); code != "token_signature" {
		t.Fatalf("revoked kid and expired token: %q, want token_signature (step8's order)", code)
	}
	if code := Step8(&expired, testMesh, list(), now); code != "token_expired" {
		t.Fatalf("expired: %q", code)
	}
	stale := list("k1")
	stale[testMesh].Exp = now
	if code := Step8(peer, testMesh, stale, now); code != "revocation_stale" {
		t.Fatalf("stale list: %q", code)
	}
}

// F1: the handshake keeps the peer token's header kid (verify_peer's info["kid"]).
func TestHandshakeRecordsThePeerTokenKid(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	c1, c2 := net.Pipe()
	srv := make(chan *HandshakeResult, 1)
	go func() { r, _ := ServeTLS(c2, cfgB, "", ""); srv <- r }()
	res, err := DialTLS(c1, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	r := <-srv
	if r == nil || res.Peer.Kid != "k1" || r.Peer.Kid != "k1" {
		t.Fatalf("kid not recorded: dialler %q, listener %v", res.Peer.Kid, r)
	}
	_ = r.Conn.Close()
	if jwsKid("x.y.z") != "" || jwsKid(cfgA.MemberToken) != "k1" {
		t.Fatal("jwsKid")
	}
}

// F1 + F6 (the kid check runs on every per-tick re-check): a list that revokes the link token's
// kid closes the link on the next control tick, with no new list arriving; a kid not named leaves it up.
func TestControlTickClosesALinkWhoseKidIsRevoked(t *testing.T) {
	for _, kids := range [][]string{{"k2"}, {"k1"}} {
		lp := newLivePair(t)
		m, h := liveMode(t, lp, Config{})
		ml := fakeLink(t, insB, "tls")
		ml.setClaims(&PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: lp.now - 5, Exp: lp.now + 300, Kid: "k1"})
		m.direct[insB] = ml
		lst := *lp.list
		lst.KidsRevoked = kids
		m.lists[testMesh] = &lst // as if it had been taken earlier: no list arrives in this tick
		m.controlTick()
		revoked := kids[0] == "k1"
		if ml.Alive() == revoked {
			t.Fatalf("kids_revoked %v: link alive %v", kids, ml.Alive())
		}
		ev := h.evs("mesh_link_refused")
		if revoked && (len(ev) != 1 || ev[0]["code"] != "token_signature") {
			t.Fatalf("events %v", ev)
		}
	}
}

// F6: a list that passed its exp closes the links on the next tick (Python's control_tick re-gates every tick).
func TestControlTickClosesLinksOnAStaleList(t *testing.T) {
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{})
	ml := fakeLink(t, insB, "tls")
	ml.setClaims(&PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: lp.now - 5, Exp: lp.now + 300, Kid: "k1"})
	m.direct[insB] = ml
	lst := *lp.list
	lst.Exp = time.Now().Unix()
	m.lists[testMesh] = &lst
	m.controlTick()
	if ml.Alive() {
		t.Fatal("a stale list left the link up")
	}
	if ev := h.evs("mesh_link_refused"); len(ev) != 1 || ev[0]["code"] != "revocation_stale" {
		t.Fatalf("events %v", ev)
	}
}

// ---- F4: MeshAcceptRate in front of the pre-auth slots ----------------------------------------------------------------
func TestAcceptNetwork(t *testing.T) {
	for in, want := range map[string]string{"10.1.2.3": "10.1.2.0/24", "2001:db8:1:2::/64": "2001:db8:1::/48",
		"2001:db8::/48": "2001:db8::/48", "local": "local", "10.1.2.0/24": "10.1.2.0/24"} {
		if got := AcceptNetwork(in); got != want {
			t.Fatalf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestAcceptRateTiers(t *testing.T) {
	at := time.Unix(1000, 0)
	clock := func() time.Time { return at }
	r := NewAcceptRate(30, 60, 3, 10, 10, 20)
	r.Clock = clock
	for i := 0; i < 10; i++ {
		if !r.Admit("10.0.0.1") {
			t.Fatalf("source burst: refused at %d", i)
		}
	}
	if r.Admit("10.0.0.1") {
		t.Fatal("an 11th connection from one source in the same instant")
	}
	// the /24: 20 in a burst over all its sources (10 used above, the refused one took nothing)
	for i := 0; i < 10; i++ {
		if !r.Admit(fmt.Sprintf("10.0.0.%d", 100+i)) {
			t.Fatalf("network burst: refused at %d", i)
		}
	}
	if r.Admit("10.0.0.200") {
		t.Fatal("a 21st connection from one /24")
	}
	// one IPv6 host rotating through the /64s of its /48 is one network
	n := 0
	for i := 0; i < 40; i++ {
		if r.Admit(fmt.Sprintf("2001:db8:7:%x::/64", i)) {
			n++
		}
	}
	if n != 20 {
		t.Fatalf("one /48 admitted %d, want 20", n)
	}
	// all together: 60 in a burst (40 used so far)
	n = 0
	for i := 0; i < 40; i++ {
		if r.Admit(fmt.Sprintf("10.%d.1.1", i+1)) {
			n++
		}
	}
	if n != 20 {
		t.Fatalf("the total burst: %d more, want 20", n)
	}
	at = at.Add(time.Second) // refill: 3/s per source
	for i := 0; i < 3; i++ {
		if !r.Admit("10.0.0.1") {
			t.Fatalf("refill: refused at %d", i)
		}
	}
	if r.Admit("10.0.0.1") {
		t.Fatal("refill beyond 3/s")
	}
}

// F4: the accept loop checks the rate first; a connection over it is reset and counted as "rate", and takes no
// pre-auth slot.
func TestAcceptLoopChecksTheRateFirst(t *testing.T) {
	m, h := stubMode(t, Config{})
	m.acceptRate = NewAcceptRate(30, 60, 3, 2, 10, 20) // 2 from one source in a burst
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go m.acceptLoop(ln)
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			if i == 2 { // over the rate: the server's reset can be here before the dial returns; the event below tells why
				continue
			}
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Read(make([]byte, 1)) // closed by the server: no token here (stubMode), or the rate
		_ = c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		ev := h.evs("mesh_preauth_refused")
		n := m.preauth.Len() // a slot is given back right after its connection was closed
		if len(ev) == 1 && ev[0]["reason"] == "rate" && ev[0]["count"] == 1 && n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refusals %v, want one rate; pre-auth slots held %d, want 0", ev, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---- F5 M1: dialTLS keeps the LAN candidate's sig check (reached past the own-subnet rule) ----------------------
func TestDialTLSRefusesALanCandidateWithAWrongSig(t *testing.T) {
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvErr := make(chan error, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				res, e := ServeTLS(c, lp.serverB(), "", "")
				srvErr <- e
				if res != nil {
					_, _ = io.Copy(io.Discard, res.Conn) // held until our side closes
				}
				_ = c.Close()
			}()
		}
	}()
	var srcs []net.Addr
	m.testConnect = func(d *net.Dialer, addr string, port int) (net.Conn, error) {
		srcs = append(srcs, d.LocalAddr)
		return net.Dial("tcp", ln.Addr().String()) // the LAN address 192.168.1.20 stands for this listener
	}
	rec := &PeerRecord{MeshID: testMesh, InstanceID: insB, SpkiS256: lp.idB.S256, Seq: 9, Name: "bob"}
	site := func(seq int64) *siteCand {
		return &siteCand{cand: map[string]any{"addr": "192.168.1.20", "port": json.Number("4001"),
			"sig": B64U(lp.idB.Sign(SiteSigInput(testMesh, insB, "192.168.1.20", 4001, seq)))},
			addr: "192.168.1.20", port: 4001, src: netip.MustParseAddr("192.168.1.5")}
	}
	if ml := m.dialTLS(rec, "192.168.1.20", 4001, site(10)); ml != nil { // signed for another seq
		t.Fatal("a LAN candidate with a wrong sig was linked")
	}
	if ev := h.evs("dial_failed"); len(ev) != 1 || ev[0]["code"] != "pin_mismatch" || ev[0]["reach"] != "site" {
		t.Fatalf("dial_failed %v", ev)
	}
	if e := <-srvErr; e == nil {
		t.Fatal("the listener got our hello despite the wrong sig")
	}
	ml := m.dialTLS(rec, "192.168.1.20", 4001, site(9))
	if ml == nil || ml.Path != "lan" {
		t.Fatalf("the signed LAN candidate: %v, events %v", ml, h.evs("dial_failed"))
	}
	if e := <-srvErr; e != nil {
		t.Fatalf("listener: %v", e)
	}
	ml.CloseWith("leaving")
	waitPeerViewQuiet(t, m, insB)
	if len(srcs) != 2 || srcs[0] == nil || srcs[0].String() != "192.168.1.5:0" {
		t.Fatalf("the LAN dial is not bound to our own address: %v", srcs)
	}
}

// ---- F5 M3: a failed handshake frees its pre-auth slot --------------------------------------------------------------
func TestFailedHandshakesFreeTheirPreAuthSlots(t *testing.T) {
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{Timing: map[string]float64{"hello_s": 0.3}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go m.acceptLoop(ln)
	var conns []net.Conn
	for i := 0; i < PreAuthPerSrc; i++ { // idle: no ClientHello, so each one runs into hello_s
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("an idle connection got data")
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for m.preauth.Len() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d slots still held after their handshakes failed", m.preauth.Len())
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline = time.Now().Add(3 * time.Second)
	for m.preauth.Len() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("a 5th connection from the source was not admitted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ev := h.evs("mesh_preauth_refused"); len(ev) != 0 {
		t.Fatalf("refusals %v", ev)
	}
}

// ---- F5 M4: a relay_url in the mint answer is never dialled ---------------------------------------------------------
func TestMintAnswersRelayURLIsIgnored(t *testing.T) {
	lp := newLivePair(t)
	m, _ := liveMode(t, lp, Config{})
	var evilHits atomic.Int32
	evil, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer evil.Close()
	go func() {
		for {
			c, err := evil.Accept()
			if err != nil {
				return
			}
			evilHits.Add(1)
			_ = c.Close()
		}
	}()
	var relayHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == "/meshes/"+testMesh+"/credential":
			_ = json.NewEncoder(w).Encode(map[string]any{"member_token": lp.tokA,
				"relay_url": "http://" + evil.Addr().String(), "relay": map[string]any{"url": "http://" + evil.Addr().String()}})
		case strings.HasPrefix(r.URL.Path, "/meshes/"+testMesh+"/relay"):
			relayHits.Add(1)
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	reg, err := NewRegistryClient(srv.URL, lp.iss)
	if err != nil {
		t.Fatal(err)
	}
	m.Reg = reg
	if err := m.mint(); err != nil {
		t.Fatalf("mint: %v", err)
	}
	lst := *lp.list
	lst.Claims = map[string]any{"relay": map[string]any{"v": json.Number("1")}}
	m.lists[testMesh] = &lst
	if _, err := m.dialRelayWS("op=listen"); err == nil {
		t.Fatal("the fake relay answered 404")
	}
	if evilHits.Load() != 0 || relayHits.Load() != 1 {
		t.Fatalf("relay dial went to relay_url %d times, to the registry %d times", evilHits.Load(), relayHits.Load())
	}
}

// ---- F5: relayConsent's guard under concurrent offers for the same peer ------------------------
// Deterministic: both offers are parked inside MeshWants, after the first (unlocked) busy check and before the
// locked re-check, so both have read "not busy"; only the re-check under the lock lets exactly one through.
func TestRelayConsentOneAcceptPerPeerUnderConcurrentOffers(t *testing.T) {
	for round := 0; round < 20; round++ {
		m, h := stubMode(t, Config{})
		m.token, m.tokenExp = "tok", time.Now().Unix()+600
		m.lists[testMesh] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active", Claims: map[string]any{}}
		frm := "ins_" + strings.Repeat("e", 32)
		m.peers[frm] = &PeerRecord{MeshID: testMesh, InstanceID: frm, Aid: "Ia"}
		var arrived sync.WaitGroup
		arrived.Add(2)
		h.wantsHook = func() { arrived.Done(); arrived.Wait() }
		var granted atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if m.relayConsent(frm) {
					granted.Add(1)
				}
			}()
		}
		wg.Wait()
		if granted.Load() != 1 {
			t.Fatalf("round %d: %d concurrent offers for one peer were taken", round, granted.Load())
		}
	}
}

// ---- F7 ---------------------------------------------------------------------------------------------------------------
// The failed mint: a mint_failed event each time, no second try within Python's control tick, the warming gate's
// Retry-After honoured, and no call at all while it is closed.
func TestFailedMintBacksOff(t *testing.T) {
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{})
	var calls atomic.Int32
	status := atomic.Int32{}
	status.Store(500)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if status.Load() == 503 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(503)
			_, _ = io.WriteString(w, `{"error":{"code":"warming","message":"the registry is starting"}}`)
			return
		}
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, `{"error":{"code":"internal","message":"boom"}}`)
	}))
	defer srv.Close()
	reg, err := NewRegistryClient(srv.URL, lp.iss)
	if err != nil {
		t.Fatal(err)
	}
	m.Reg = reg
	m.tokenAt = time.Now().Add(-time.Hour) // due
	m.controlTick()
	m.controlTick() // the same tick window: no second call
	if calls.Load() != 1 {
		t.Fatalf("mint calls %d, want 1", calls.Load())
	}
	if ev := h.evs("mint_failed"); len(ev) != 1 || ev[0]["code"] != "internal" {
		t.Fatalf("mint_failed %v", ev)
	}
	m.mu.Lock()
	m.mintNext = time.Now().Add(-time.Millisecond) // the next tick came
	m.mu.Unlock()
	status.Store(503)
	m.controlTick()
	if calls.Load() != 2 || !m.mintGate.waiting() || m.mintGate.remaining() < 29*time.Second {
		t.Fatalf("warming: calls %d, waiting %v, remaining %v", calls.Load(), m.mintGate.waiting(), m.mintGate.remaining())
	}
	m.mu.Lock()
	m.mintNext = time.Time{}
	m.mu.Unlock()
	for i := 0; i < 3; i++ {
		m.controlTick()
	}
	if calls.Load() != 2 {
		t.Fatalf("mint called %d times while the registry said warming", calls.Load())
	}
}

func TestMintGateCurves(t *testing.T) {
	at := time.Unix(1000, 0)
	g := newMintGate(1, 30, 1, 60)
	g.clock = func() time.Time { return at }
	g.rand = func(lo, hi float64) float64 { return hi } // the top of each range
	g.note(0, "", 0, false)
	if g.waiting() {
		t.Fatal("one unanswered call closed it")
	}
	g.note(0, "", 0, false)
	if !g.waiting() || g.remaining() != time.Second {
		t.Fatalf("two unanswered: %v", g.remaining())
	}
	at = at.Add(2 * time.Second)
	g.note(0, "", 0, false)
	if g.remaining() != 2*time.Second {
		t.Fatalf("the next step: %v", g.remaining())
	}
	g.note(200, "", 0, false)
	if g.waiting() {
		t.Fatal("a success left it closed")
	}
	g.note(502, "", 0, false)
	if g.remaining() != time.Second {
		t.Fatalf("502: %v", g.remaining())
	}
	at = at.Add(2 * time.Second)
	g.note(503, "", 0, false) // no envelope
	if g.remaining() != 2*time.Second {
		t.Fatalf("503 without envelope: %v", g.remaining())
	}
	g.note(503, "warming", 500*time.Second, true)
	if g.remaining() != 300*time.Second {
		t.Fatalf("Retry-After clamp: %v", g.remaining())
	}
	g.note(400, "bad_field", 0, true)
	if g.waiting() {
		t.Fatal("a refusal with the envelope opens it")
	}
}

// F7: the first bootstrap retry line keeps the error's message part (Python: f"{e.code}: {e}; {MESH_TEXT_RETRYING}").
func TestBootstrapRetryLineHasTheMessage(t *testing.T) {
	res := RequestResult{Status: 503, JSON: map[string]any{"error": map[string]any{"code": "warming",
		"message": "starting\x1b[31m up"}}}
	code, msg := errCodeMsg(regErrFrom(res))
	got := fmt.Sprintf(MeshBootstrapRetryText, code, msg, MeshRetryingText)
	if want := "warming: starting [31m up; " + MeshRetryingText; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
	code, msg = errCodeMsg(regErrFrom(RequestResult{Status: 0}))
	if code != "unreachable" || msg != "unreachable" {
		t.Fatalf("no answer: %s %s", code, msg)
	}
	code, msg = errCodeMsg(fmt.Errorf("jwks_unavailable"))
	if code != "jwks_unavailable" || msg != "jwks_unavailable" {
		t.Fatal("a local code is its own message")
	}
}

// F7: a listener opened after Stop is closed at once, never served.
func TestListenerOpenedAfterStopIsClosed(t *testing.T) {
	m, _ := stubMode(t, Config{ListenHost: "127.0.0.1", ListenPort: 0})
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	if err := m.openListener(); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	ln, port := m.listenLn, m.listenPort
	m.mu.Unlock()
	if ln != nil || port != 0 {
		t.Fatalf("a listener after Stop was kept (%v, port %d)", ln, port)
	}
}

// waitPeerViewQuiet waits until peer's link is gone and no peers.json write is in flight (the key dir is a TempDir).
func waitPeerViewQuiet(t *testing.T, m *Mode, peer string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.mu.Lock()
		_, still := m.direct[peer]
		m.mu.Unlock()
		if !still {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the link was never taken down")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	m.peerViewMu.Lock()
	m.peerViewMu.Unlock() //nolint:staticcheck // waits for a write in flight
}

// F5 (M2, equivalent today: the certificate callback's pinMatches still enforces the pin): the dial side never
// verifies a peer without its pin. Python omits the pin only on the accept, island, re-verify and relay-responder
// sides, never in dial_tls; every VerifyPeerOpts in DialTLS must carry ExpectedS256 and no NoPin.
func TestDialTLSNeverSkipsThePin(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "transport.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "DialTLS" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := cl.Type.(*ast.Ident); !ok || id.Name != "VerifyPeerOpts" {
				return true
			}
			seen++
			pin := false
			for _, e := range cl.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch kv.Key.(*ast.Ident).Name {
				case "NoPin":
					t.Errorf("DialTLS passes NoPin (%s)", fset.Position(kv.Pos()))
				case "ExpectedS256":
					pin = true
				}
			}
			if !pin {
				t.Errorf("DialTLS verifies without ExpectedS256 (%s)", fset.Position(cl.Pos()))
			}
			return true
		})
	}
	if seen == 0 {
		t.Fatal("no VerifyPeerOpts in DialTLS")
	}
}
