package mesh

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// stubHost records what a Mode tells its host (tests of the #3036 round 5 fixes).
type stubHost struct {
	mu     sync.Mutex
	events []map[string]any
	order  []string
	wants  bool
	away   atomic.Bool // MeshPresence says "away"
	onUp   func(ml *MeshLink)
	// wantsHook (round 6) runs inside MeshWants: the relayConsent race test parks its callers there.
	wantsHook func()
	// inFlight (relay_upgrade tests): links a message of ours still waits on for its receipt (MeshInFlight)
	inFlight map[*MeshLink]bool
}

func (h *stubHost) AgentName() string { return "tester" }
func (h *stubHost) Event(ev string, kv ...any) {
	e := map[string]any{"ev": ev}
	for i := 0; i+1 < len(kv); i += 2 {
		e[fmt.Sprint(kv[i])] = kv[i+1]
		_ = pyjson.Dumps(kv[i+1]) // what Proxy.Event does with it: a type it can't write panics there (and here)
	}
	h.mu.Lock()
	h.events = append(h.events, e)
	h.mu.Unlock()
}
func (h *stubHost) MeshWants(string) bool {
	if h.wantsHook != nil {
		h.wantsHook()
	}
	return h.wants
}
func (h *stubHost) AddMeshAid(string) {}
func (h *stubHost) OnMeshLinkUp(ml *MeshLink) {
	h.mu.Lock()
	h.order = append(h.order, "up:"+ml.Peer)
	fn := h.onUp
	h.mu.Unlock()
	if fn != nil {
		fn(ml)
	}
}
func (h *stubHost) OnMeshLinkDown(ml *MeshLink) {
	h.mu.Lock()
	h.order = append(h.order, "down:"+ml.Peer)
	h.mu.Unlock()
}
func (h *stubHost) OnMeshFrame(*MeshLink, map[string]any)          {}
func (h *stubHost) OnMeshNotice(*MeshLink, string, string, string) {}
func (h *stubHost) OnMeshLinkNotice(*MeshLink, string, bool)       {}
func (h *stubHost) OnMeshLocalNotice(string, string, bool)         {}
func (h *stubHost) OnMeshPolicyChanged()                           {}
func (h *stubHost) MeshPresence() string {
	if h.away.Load() {
		return "away"
	}
	return "online"
}
func (h *stubHost) CellIdent(string) (string, string, string, bool) { return "", "", "", false }
func (h *stubHost) HasWaitingFor(string) bool                       { return false }
func (h *stubHost) MeshInFlight(ml *MeshLink) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.inFlight != nil && h.inFlight[ml]
}
func (h *stubHost) FormatPolicyNotice(string, *big.Int, map[string]bool, map[string]bool, map[string]bool,
	map[string]bool, func(string) string, bool) string {
	return ""
}
func (h *stubHost) PeerViewInactiveFlows() []string      { return []string{} }
func (h *stubHost) RulesUnavailableText() string         { return "" }
func (h *stubHost) NoOutRulesText(string, string) string { return "" }

func (h *stubHost) evs(name string) []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]any
	for _, e := range h.events {
		if e["ev"] == name {
			out = append(out, e)
		}
	}
	return out
}

const testMesh = "msh_round5"

// stubMode is a Mode with no registry: OwnOK fails (no token), so a dial stops right after the filter and budget.
func stubMode(t *testing.T, cfg Config) (*Mode, *stubHost) {
	t.Helper()
	h := &stubHost{wants: true}
	cfg.MeshID = testMesh
	if cfg.Timing == nil {
		cfg.Timing = map[string]float64{}
	}
	for k, v := range DefaultTiming {
		if _, ok := cfg.Timing[k]; !ok {
			cfg.Timing[k] = v
		}
	}
	m := &Mode{Host: h, Cfg: cfg, MeshID: testMesh, IID: "ins_" + strings.Repeat("1", 32),
		policy: NewPolicyEngine(testMesh, "ins_"+strings.Repeat("1", 32), "", nil),
		budget: NewDialBudget(), preauth: NewPreAuth(PreAuthTLS, PreAuthPerSrc),
		lists: map[string]*RevocationList{}, listSeq: map[string]int64{}, peers: map[string]*PeerRecord{},
		peerNames: map[string]string{}, peerGoneWhy: map[string]string{}, direct: map[string]*MeshLink{},
		dialing: map[string]bool{}, backoff: map[string]backoffEnt{}, policyHeld: map[string]*policyHeldEnt{},
		policyCut: map[string]time.Time{}, preRefused: map[string]int{}, relayAccepting: map[string]bool{},
		acceptRate: NewAcceptRate(30, 60, 3, 10, 10, 20), mintGate: newMintGate(1, 30, 1, 60)}
	return m, h
}

func fakeLAN(p ...OwnPrefix) func([]string) []OwnPrefix {
	return func([]string) []OwnPrefix { return p }
}

func pfx(name, own, net string) OwnPrefix {
	return OwnPrefix{Name: name, Own: netip.MustParseAddr(own), Net: netip.MustParsePrefix(net)}
}

func siteCandFor(t *testing.T, id *Identity, mesh, iid, addr string, port int, seq int64) map[string]any {
	t.Helper()
	return map[string]any{"kind": "tls", "addr": addr, "port": json.Number(fmt.Sprint(port)), "reach": "site",
		"net": "192.168.0.0/20", "sig": B64U(id.Sign(SiteSigInput(mesh, iid, addr, port, seq)))}
}

// BLOCK (1): a LAN candidate is dialled only with reach "site", a string `net` and `sig`, from a record of our own
// mesh with a `seq`, inside one of our own counted prefixes (never our own address), and the first MaxSite only;
// `direct` candidates only with reach "direct" (a private address there fails the dial filter); the order is LAN,
// then direct IPv6, then direct IPv4.
func TestDialSeqPortsLanCandidatesAndTheDirectFilter(t *testing.T) {
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	peer := "ins_" + strings.Repeat("f", 32)
	m, h := stubMode(t, Config{OwnPrefixes: fakeLAN(pfx("eth0", "192.168.1.10", "192.168.0.0/20"),
		pfx("tun0", "10.200.0.1", "10.200.0.0/24"), pfx("eth1", "10.9.0.2", "10.9.0.0/20"))})
	var got []string
	m.testDialHook = func(addr string, port int, site bool) { got = append(got, fmt.Sprintf("%s:%d:%v", addr, port, site)) }
	good := siteCandFor(t, id, testMesh, peer, "192.168.1.20", 4001, 9)
	noNet := siteCandFor(t, id, testMesh, peer, "192.168.1.21", 4002, 9)
	delete(noNet, "net")
	noSig := siteCandFor(t, id, testMesh, peer, "192.168.1.22", 4003, 9)
	delete(noSig, "sig")
	directReach := siteCandFor(t, id, testMesh, peer, "192.168.1.23", 4004, 9)
	directReach["reach"] = "direct"                                      // a private address as `direct`: the dial filter refuses it
	foreign := siteCandFor(t, id, testMesh, peer, "172.16.5.5", 4005, 9) // not in any own prefix
	overlay := siteCandFor(t, id, testMesh, peer, "10.200.0.9", 4006, 9) // only on tun0 (an overlay link)
	own := siteCandFor(t, id, testMesh, peer, "192.168.1.10", 4007, 9)   // our own address
	rec := &PeerRecord{MeshID: testMesh, InstanceID: peer, Aid: "I" + strings.Repeat("A", 43), SpkiS256: id.S256,
		Seq: 9, HasSeq: true, Candidates: []map[string]any{noNet, noSig, directReach, foreign, overlay, own, good,
			{"kind": "tls", "addr": "2606:4700::1", "port": json.Number("4443"), "reach": "direct"},
			{"kind": "tls", "addr": "1.1.1.1", "port": json.Number("4444"), "reach": "direct"},
			{"kind": "tls", "addr": "1.1.1.2", "port": json.Number("4445")}, // no reach: never dialled cold
			{"kind": "tls", "reach": "punch"}}}
	// lan_candidates takes the first MaxSite site candidates WITH net and sig: foreign and overlay, both refused
	if lc := m.lanCandidates(rec, nil, false); len(lc) != 0 {
		t.Fatalf("lan candidates %v", lc)
	}
	rec.Candidates = []map[string]any{noNet, noSig, good, foreign, own,
		{"kind": "tls", "addr": "1.1.1.1", "port": json.Number("4444"), "reach": "direct"},
		{"kind": "tls", "addr": "2606:4700::1", "port": json.Number("4443"), "reach": "direct"}, directReach}
	m.dialSeq(rec)
	want := []string{"192.168.1.20:4001:true", "2606:4700::1:4443:false", "1.1.1.1:4444:false"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("dialled %v, want %v", got, want)
	}
	if n := len(h.evs("dial_refused")); n != 1 { // directReach: the filter
		t.Fatalf("dial_refused %d: %v", n, h.evs("dial_refused"))
	}
	// our own address is never a LAN candidate (mesh_site_source: ip != own), even first in the record
	if lc := m.lanCandidates(&PeerRecord{MeshID: testMesh, InstanceID: peer, Seq: 9, HasSeq: true,
		Candidates: []map[string]any{own}}, nil, false); len(lc) != 0 {
		t.Fatalf("our own address taken: %v", lc)
	}
	// no seq, another mesh: no LAN candidate at all
	got = nil
	rec2 := *rec
	rec2.HasSeq = false
	if lc := m.lanCandidates(&rec2, nil, false); len(lc) != 0 {
		t.Fatal("a record without seq gave a LAN candidate")
	}
	rec3 := *rec
	rec3.MeshID = "msh_other"
	if lc := m.lanCandidates(&rec3, nil, false); len(lc) != 0 {
		t.Fatal("a record of another mesh gave a LAN candidate")
	}
}

// BLOCK (1), rule 2: the site candidate's sig is checked against the key the TLS pin just proved, inside the
// handshake: a wrong one (another seq) fails as pin_mismatch and the listener never gets our hello.
func TestDialTLSChecksTheSiteSignatureBeforeOurHello(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	good := map[string]any{"addr": "192.168.1.20", "port": json.Number("4001"),
		"sig": B64U(cfgB.Identity.Sign(SiteSigInput("msh_1", "ins_b", "192.168.1.20", 4001, 9)))}
	for _, tc := range []struct {
		seq int64
		ok  bool
	}{{9, true}, {10, false}} {
		c1, c2 := net.Pipe()
		srv := make(chan error, 1)
		go func() { _, err := ServeTLS(c2, cfgB, "", ""); srv <- err }()
		cfg := cfgA
		cfg.Nonces = NewNonceCache()
		seq := tc.seq
		cfg.PinnedCheck = func(spki []byte) bool { return SiteSigOK(good, "msh_1", "ins_b", seq, spki) }
		res, err := DialTLS(c1, cfg, "msh_1", "ins_b", cfgB.Identity.S256)
		if tc.ok {
			if err != nil {
				t.Fatalf("seq %d: %v", seq, err)
			}
			_ = res.Conn.Close()
		} else {
			assertCode(t, err, "pin_mismatch")
			_ = c1.Close()
		}
		if e := <-srv; (e == nil) != tc.ok {
			t.Fatalf("seq %d: listener %v", seq, e)
		}
	}
	for _, c := range []map[string]any{{"addr": "192.168.1.20", "port": json.Number("4001")},
		{"addr": "192.168.1.20", "port": json.Number("4001"), "sig": 5},
		{"addr": "192.168.1.21", "port": json.Number("4001"), "sig": good["sig"]},
		{"addr": "192.168.1.20", "port": json.Number("4001.0"), "sig": good["sig"]},
		{"addr": "192.168.1.20", "port": true, "sig": good["sig"]}} {
		if SiteSigOK(c, "msh_1", "ins_b", 9, cfgB.Identity.SPKI) {
			t.Fatalf("%v passed", c)
		}
	}
}

// BLOCK (1): every cold dial takes the ONE budget of the mesh mode: the 7th dial to one addr:port in a minute is
// refused, and the 61st in all.
func TestColdDialsTakeTheDialBudget(t *testing.T) {
	m, h := stubMode(t, Config{})
	rec := &PeerRecord{MeshID: testMesh, InstanceID: "ins_" + strings.Repeat("f", 32), SpkiS256: strings.Repeat("A", 43)}
	n := 0
	m.testDialHook = func(string, int, bool) { n++ }
	for i := 0; i < 7; i++ {
		m.dialTLS(rec, "1.1.1.1", 4444, nil)
	}
	if n != 6 || len(h.evs("dial_refused")) != 1 || h.evs("dial_refused")[0]["reason"] != "budget" {
		t.Fatalf("dialled %d, refusals %v", n, h.evs("dial_refused"))
	}
	for i := 0; i < 60; i++ {
		m.dialTLS(rec, fmt.Sprintf("1.1.2.%d", i+1), 4444, nil)
	}
	if n != 60 {
		t.Fatalf("total budget: dialled %d, want 60", n)
	}
}

// BLOCK (2): with the loopback switch off, loopback candidates fail the filter (no dial, no budget taken).
func TestLoopbackDialNeedsTheSwitch(t *testing.T) {
	for _, lb := range []bool{false, true} {
		m, _ := stubMode(t, Config{AllowLoopback: lb})
		n := 0
		m.testDialHook = func(string, int, bool) { n++ }
		m.dialTLS(&PeerRecord{MeshID: testMesh, InstanceID: "ins_" + strings.Repeat("f", 32)}, "127.0.0.1", 4444, nil)
		if (n == 1) != lb {
			t.Fatalf("allow_loopback %v: dialled %d", lb, n)
		}
	}
}

// BLOCK (3): MeshPreAuth — 4 per source, 32 in all, the oldest evicted (and its Done says so).
func TestPreAuthCapsPerSourceAndInAll(t *testing.T) {
	pa := NewPreAuth(PreAuthTLS, PreAuthPerSrc)
	var keys []*PreAuthKey
	var conns []net.Conn
	for i := 0; i < 4; i++ {
		c1, c2 := net.Pipe()
		defer c2.Close()
		conns = append(conns, c1)
		k := pa.Admit("10.0.0.1", c1)
		if k == nil {
			t.Fatalf("conn %d refused", i)
		}
		keys = append(keys, k)
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	if pa.Admit("10.0.0.1", c1) != nil {
		t.Fatal("a 5th connection from one source was admitted")
	}
	if !keys[0].Done() || pa.Admit("10.0.0.1", c1) == nil {
		t.Fatal("a freed slot is not reusable")
	}
	for s := 2; pa.Len() < PreAuthTLS; s++ {
		a, b := net.Pipe()
		defer b.Close()
		if pa.Admit(fmt.Sprintf("10.0.0.%d", s), a) == nil {
			t.Fatalf("source %d refused below the total", s)
		}
	}
	a, b := net.Pipe()
	defer b.Close()
	if pa.Admit("10.0.1.1", a) == nil || pa.Len() != PreAuthTLS {
		t.Fatal("the 33rd connection did not evict")
	}
	if keys[1].Done() { // the oldest still held (keys[0] was freed): evicted
		t.Fatal("the evicted connection's Done says it is fine")
	}
	if _, err := conns[1].Write([]byte("x")); err == nil {
		t.Fatal("the evicted connection is still open")
	}
}

func TestPreAuthSourceKeys(t *testing.T) {
	for in, want := range map[string]string{"10.1.2.3:5": "10.1.2.3", "[::ffff:10.1.2.3]:5": "10.1.2.3",
		"[2001:db8:1:2:3:4:5:6]:5": "2001:db8:1:2::/64", "[fe80::1%eth0]:5": "fe80::/64"} {
		ta, err := net.ResolveTCPAddr("tcp", in)
		if err != nil {
			t.Fatal(err)
		}
		if got := PreAuthSource(ta); got != want {
			t.Fatalf("%s: %s, want %s", in, got, want)
		}
	}
	if PreAuthSource(nil) != "local" {
		t.Fatal("nil")
	}
}

// LATER: policy_mode — absent or "preset" is a preset; any other value (empty, a number, null) is access rules.
func TestPolicyModeFailsClosed(t *testing.T) {
	m, _ := stubMode(t, Config{})
	for _, tc := range []struct {
		claims map[string]any
		on     bool
	}{{map[string]any{}, false}, {map[string]any{"policy_mode": "preset"}, false},
		{map[string]any{"policy_mode": ""}, true}, {map[string]any{"policy_mode": json.Number("5")}, true},
		{map[string]any{"policy_mode": nil}, true}, {map[string]any{"policy_mode": "grants"}, true}} {
		m.lists[testMesh] = &RevocationList{Claims: tc.claims, Exp: time.Now().Unix() + 600, MeshStatus: "active"}
		if m.GrantsOn() != tc.on {
			t.Fatalf("%v: GrantsOn %v", tc.claims, !tc.on)
		}
		if tc.on && m.RulesNow() != nil {
			t.Fatalf("%v: rules in force", tc.claims)
		}
	}
}

// LATER: the relay is dialled on the registry's own host (the `relay` claim's port of our own signed list), never
// on a host an answer names.
func TestRelayGoesToTheRegistryHost(t *testing.T) {
	reg, err := NewRegistryClient("https://reg.example:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := stubMode(t, Config{})
	m.Reg = reg
	if _, ok := m.relayClaim(); ok {
		t.Fatal("a relay claim without a list")
	}
	m.lists[testMesh] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active",
		Claims: map[string]any{"relay": map[string]any{"v": json.Number("1"), "port": json.Number("9443")}}}
	p, ok := m.relayClaim()
	if !ok || p != 9443 || m.relayOriginURL(p) != "https://reg.example:9443" {
		t.Fatalf("claim %d %v %s", p, ok, m.relayOriginURL(p))
	}
	m.lists[testMesh].Claims["relay"] = map[string]any{"v": json.Number("1"), "port": json.Number("9443"),
		"host": "relay.evil.example", "url": "https://relay.evil.example"} // a host in the claim is never read
	if p, _ := m.relayClaim(); m.relayOriginURL(p) != "https://reg.example:9443" {
		t.Fatalf("relay origin %s", m.relayOriginURL(p))
	}
	m.lists[testMesh].Claims["relay"] = map[string]any{"v": json.Number("1")}
	if p, ok := m.relayClaim(); !ok || p != 0 || m.relayOriginURL(p) != "https://reg.example:8443" {
		t.Fatal("no port: the registry's own")
	}
	m.lists[testMesh].Claims["relay"] = map[string]any{"v": json.Number("2")}
	if _, ok := m.relayClaim(); ok {
		t.Fatal("v 2 taken")
	}
}

func fakeLink(t *testing.T, peer, kind string) *MeshLink {
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c2.Close() })
	ml := &MeshLink{Peer: peer, MeshID: testMesh, Kind: kind, Conn: tls.Client(c1, &tls.Config{}), rxAt: time.Now()}
	ml.alive.Store(true)
	return ml
}

// BLOCK (3): relay offers are capped like _relay_incoming: a known same-mesh peer we want and have no link to,
// one accept in flight per peer, and fewer than MESH_RELAY_LINKS_MAX relayed links.
func TestRelayIncomingConsentAndCap(t *testing.T) {
	m, h := stubMode(t, Config{})
	m.token, m.tokenExp = "tok", time.Now().Unix()+600
	m.lists[testMesh] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active", Claims: map[string]any{}}
	frm := "ins_" + strings.Repeat("e", 32)
	if m.relayConsent(frm) {
		t.Fatal("consent to an unknown peer")
	}
	m.peers[frm] = &PeerRecord{MeshID: testMesh, InstanceID: frm, Aid: "Ia"}
	if !m.relayConsent(frm) || m.relayConsent(frm) {
		t.Fatal("the first offer must be taken and a second one for the same peer declined while it runs")
	}
	delete(m.relayAccepting, frm)
	for i := 0; i < RelayLinksMax; i++ {
		p := fmt.Sprintf("ins_%032x", i)
		m.direct[p] = fakeLink(t, p, "relay")
	}
	if m.relayConsent(frm) {
		t.Fatal("consent above the relayed-link cap")
	}
	delete(m.direct, fmt.Sprintf("ins_%032x", 0))
	h.wants = false
	if m.relayConsent(frm) {
		t.Fatal("consent to a peer the flows don't want")
	}
	h.wants = true
	if !m.relayConsent(frm) {
		t.Fatal("no consent below the cap")
	}
	m.peers[frm].MeshID = "msh_other"
	delete(m.relayAccepting, frm)
	if m.relayConsent(frm) {
		t.Fatal("consent to another mesh's peer")
	}
}

// LATER: onDown is set before the link is published, and "down" never reaches the host before "up".
func TestLinkDownAfterUpEvenWhenItDiesDuringUp(t *testing.T) {
	m, h := stubMode(t, Config{})
	h.onUp = func(ml *MeshLink) { ml.CloseWith("") } // dies while the host takes it up
	ml := fakeLink(t, "ins_"+strings.Repeat("2", 32), "tls")
	ml.Outbound = true
	if !m.linkUp(ml) {
		t.Fatal("not kept")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		m.mu.Lock()
		_, still := m.direct[ml.Peer]
		m.mu.Unlock()
		h.mu.Lock()
		order := append([]string(nil), h.order...)
		h.mu.Unlock()
		if !still && len(order) == 2 {
			if order[0] != "up:"+ml.Peer || order[1] != "down:"+ml.Peer {
				t.Fatalf("order %v", order)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the dead link is still published (%v) or the host never heard it go: %v", still, order)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// LATER (-race): the policy engine and a link's claims are read and replaced concurrently.
func TestPolicyAndClaimsAreRaceFree(t *testing.T) {
	m, _ := stubMode(t, Config{})
	m.lists[testMesh] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active",
		Claims: map[string]any{"traffic": "open"}}
	ml := fakeLink(t, "ins_"+strings.Repeat("3", 32), "tls")
	ml.setClaims(&PeerClaims{Aud: testMesh, Sub: ml.Peer, Exp: time.Now().Unix() + 60})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = m.LinkAllowed(testMesh, ml.Peer)
				_ = m.RulesNow()
				_ = m.PolicyCovers("Ix", ml)
				_, _, _, _ = m.GrantsIdentity("Ix", ml)
			}
		}()
	}
	for i := 0; i < 200; i++ {
		m.mu.Lock()
		m.hasGrantsSet = false
		m.mu.Unlock()
		m.applyRules()
		ml.setClaims(&PeerClaims{Aud: testMesh, Sub: ml.Peer, Exp: time.Now().Unix() + int64(60+i)})
	}
	close(stop)
	wg.Wait()
}

// R1 at mint: launch_mode goes out as the dict (never the raw flag string), with a launch id; none without a mode.
func TestMintBodyCarriesTheLaunchModeDict(t *testing.T) {
	lm, ok := ParseLaunchMode("permission_bypass=1,auto_allow_ipc=0")
	if !ok {
		t.Fatal("parse")
	}
	m, _ := stubMode(t, Config{LaunchMode: lm})
	m.launchID = newLaunchID()
	b, _ := json.Marshal(m.mintBody())
	if got := string(b); !strings.Contains(got, `"launch_mode":{"auto_allow_ipc":false,"permission_bypass":true}`) ||
		!strings.Contains(got, `"launch_id":"`+m.launchID+`"`) || len(m.launchID) != 22 {
		t.Fatalf("mint body %s", got)
	}
	m2, _ := stubMode(t, Config{})
	if b, _ := json.Marshal(m2.mintBody()); strings.Contains(string(b), "launch_mode") {
		t.Fatalf("a launch_mode without one: %s", b)
	}
}

// _record_ok: records of another mesh, ours, malformed aid/pin/name, or too many candidates are dropped.
func TestRecordOK(t *testing.T) {
	m, _ := stubMode(t, Config{})
	base := func() map[string]any {
		return map[string]any{"mesh_id": testMesh, "instance_id": "ins_" + strings.Repeat("a", 32),
			"aid": "I" + strings.Repeat("A", 43), "pop_spki_s256": strings.Repeat("B", 43), "name": "bob",
			"candidates": []any{}}
	}
	if !m.recordOK(base()) {
		t.Fatal("a good record refused")
	}
	for _, mut := range []func(map[string]any){
		func(r map[string]any) { r["mesh_id"] = "msh_other" },
		func(r map[string]any) { r["instance_id"] = m.IID },
		func(r map[string]any) { r["instance_id"] = "mbr_x" },
		func(r map[string]any) { r["aid"] = "Ix" },
		func(r map[string]any) { r["pop_spki_s256"] = "short" },
		func(r map[string]any) { r["name"] = "Bob" },
		func(r map[string]any) { r["name"] = "bob\n" },
		func(r map[string]any) { r["name"] = 5 },
		func(r map[string]any) { delete(r, "candidates") },
		func(r map[string]any) { r["candidates"] = make([]any, MaxCandidates+1) },
	} {
		r := base()
		mut(r)
		if m.recordOK(r) {
			t.Fatalf("%v taken", r)
		}
	}
	r := base()
	delete(r, "name")
	if !m.recordOK(r) {
		t.Fatal("a record without a name refused")
	}
}

// LATER: write_peer_view — peers.json in the 0700 key dir: same-mesh rows only (no address, no token), the publish
// status and policy; mode 0600; rewritten only when it changes.
func TestWritePeerView(t *testing.T) {
	m, _ := stubMode(t, Config{})
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m.Ident = id
	m.lists[testMesh] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active",
		Claims: map[string]any{"traffic": "open"}}
	b := "ins_" + strings.Repeat("b", 32)
	m.peers[b] = &PeerRecord{MeshID: testMesh, InstanceID: b, Aid: "Ib", Name: "bob",
		Candidates: []map[string]any{{"kind": "tls", "addr": "1.2.3.4", "port": json.Number("4001"), "reach": "direct"}}}
	m.peers["ins_x"] = &PeerRecord{MeshID: "msh_other", InstanceID: "ins_x", Aid: "Ix"}
	m.writePeerView()
	p := id.Dir + "/peers.json"
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if !filePrivateForTest(p, st) { // POSIX: mode 0600; Windows: its ACL
		t.Fatalf("mode %v", st.Mode())
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rows, _ := doc["peers"].([]any)
	if doc["v"] != 1.0 || doc["mesh_id"] != testMesh || doc["traffic"] != "open" || len(rows) != 1 ||
		doc["list_fresh"] != true || doc["mesh_status"] != "active" || strings.Contains(string(raw), "1.2.3.4") {
		t.Fatalf("%s", raw)
	}
	row := rows[0].(map[string]any)
	if row["instance_id"] != b || row["name"] != "bob" || row["may_in"] != true || row["may_out"] != true ||
		row["lan"] != false {
		t.Fatalf("row %v", row)
	}
	at := doc["at"]
	past := st.ModTime().Add(-10 * time.Second)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatalf("chtimes peers.json: %v", err)
	}
	stBefore, err := os.Stat(p)
	if err != nil {
		t.Fatalf("re-stat peers.json: %v", err)
	}
	m.writePeerView()
	stAfter, err := os.Stat(p)
	if err != nil {
		t.Fatalf("post-write stat peers.json: %v", err)
	}
	raw2, _ := os.ReadFile(p)
	_ = json.Unmarshal(raw2, &doc)
	if !stAfter.ModTime().Equal(stBefore.ModTime()) || doc["at"] != at {
		t.Fatal("rewritten without a change")
	}
	m.peers[b].Name = "bobby"
	m.writePeerView()
	raw3, _ := os.ReadFile(p)
	if !strings.Contains(string(raw3), "bobby") {
		t.Fatal("not rewritten on a change")
	}
}

// The LAN attempt's setup: our own source address, the short timeouts, and the sig check wired to the record.
func TestSiteDialSetup(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	m, _ := stubMode(t, Config{})
	rec := &PeerRecord{MeshID: "msh_1", InstanceID: "ins_b", Seq: 9, HasSeq: true}
	cand := map[string]any{"addr": "192.168.1.20", "port": json.Number("4001"),
		"sig": B64U(cfgB.Identity.Sign(SiteSigInput("msh_1", "ins_b", "192.168.1.20", 4001, 9)))}
	d := &net.Dialer{}
	hcfg := cfgA
	m.siteDial(d, &hcfg, rec, &siteCand{cand: cand, addr: "192.168.1.20", port: 4001,
		src: netip.MustParseAddr("192.168.1.10")})
	if d.Timeout != 1500*time.Millisecond || hcfg.Timeout != 2*time.Second ||
		d.LocalAddr.String() != "192.168.1.10:0" || hcfg.PinnedCheck == nil {
		t.Fatalf("%v %v %v", d.Timeout, hcfg.Timeout, d.LocalAddr)
	}
	if !hcfg.PinnedCheck(cfgB.Identity.SPKI) || hcfg.PinnedCheck(cfgA.Identity.SPKI) {
		t.Fatal("the sig check is not bound to the record and the pinned key")
	}
}

// The access_rules / no_out_rules events carry policy_rev (a *big.Int since #3029) in a form the event log writes.
func TestAccessRulesEventsEncode(t *testing.T) {
	m, h := stubMode(t, Config{})
	peer := strings.Repeat("a", 32)
	m.lists[testMesh] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active", Claims: map[string]any{
		"policy_mode": "grants", "rules": map[string]any{"v": json.Number("1"), "sub": m.IID,
			"policy_rev": json.Number("99999999999999999999"), "attended": true,
			"peers": map[string]any{peer: json.Number("2")}}}}
	m.applyRules()
	ev := h.evs("access_rules")
	if len(ev) != 1 || ev[0]["ok"] != true || fmt.Sprint(ev[0]["policy_rev"]) != "99999999999999999999" {
		t.Fatalf("%v", ev)
	}
	if len(h.evs("no_out_rules")) != 1 {
		t.Fatal("no no_out_rules event")
	}
}
