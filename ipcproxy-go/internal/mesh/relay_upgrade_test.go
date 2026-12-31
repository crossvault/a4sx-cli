package mesh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// The relay_upgrade duplicate-link rule (cli/ipc_proxy.py _link_up, _retire, _unretire, link_gone): a direct link
// replaces a relayed one only when the peer's hellos on BOTH links said `relay_upgrade: 1` (and ours did); the
// relayed link then retires (only its opener closes it). Without the flag on both, §8.2 step 7: the link the lower
// instance id opened stays, of two the same end opened the older one.

var (
	ruCertOnce sync.Once
	ruCert     tls.Certificate
)

func ruTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	ruCertOnce.Do(func() {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			panic(err)
		}
		ruCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	})
	return ruCert
}

// farEnd is the peer's side of a test link: every frame it reads lands in frames (closed when the link ends).
type farEnd struct {
	conn   *tls.Conn
	frames chan map[string]any
}

func (f *farEnd) send(t *testing.T, fr map[string]any) {
	t.Helper()
	if err := WriteFrame(f.conn, fr); err != nil {
		t.Fatalf("far end write: %v", err)
	}
}

// waitFrame waits for a frame of type `typ` (others are skipped); false when the link ended or the wait passed.
func (f *farEnd) waitFrame(typ string, d time.Duration) (map[string]any, bool) {
	end := time.After(d)
	for {
		select {
		case fr, ok := <-f.frames:
			if !ok {
				return nil, false
			}
			if fr["t"] == typ {
				return fr, true
			}
		case <-end:
			return nil, false
		}
	}
}

// ruLink is a real TLS link over a pipe, as linkUp gets one from a handshake: `outbound` = we opened it, `upgrades` =
// the peer's hello on it carried relay_upgrade: 1.
func ruLink(t *testing.T, peer, kind string, outbound, upgrades bool) (*MeshLink, *farEnd) {
	t.Helper()
	c1, c2 := net.Pipe()
	cli := tls.Client(c1, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	srv := tls.Server(c2, &tls.Config{Certificates: []tls.Certificate{ruTestCert(t)}, MinVersion: tls.VersionTLS13})
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	f := &farEnd{conn: srv, frames: make(chan map[string]any, 64)}
	go func() {
		defer close(f.frames)
		for {
			fr, err := ReadFrame(srv, FrameMax)
			if err != nil {
				return
			}
			f.frames <- fr
		}
	}()
	t.Cleanup(func() { _ = srv.Close(); _ = cli.Close() })
	path := "direct"
	if kind == "relay" {
		path = "relay"
	}
	ml := &MeshLink{Peer: peer, MeshID: testMesh, Kind: kind, Path: path, Conn: cli, Outbound: outbound,
		PeerUpgrades: upgrades, rxAt: time.Now(), lastPing: time.Now()}
	ml.alive.Store(true)
	return ml, f
}

func ruMode(t *testing.T, cfg Config) (*Mode, *stubHost) {
	t.Helper()
	m, h := stubMode(t, cfg)
	m.testRetire = &retireTiming{max: 600 * time.Millisecond, min: 100 * time.Millisecond,
		seen: 400 * time.Millisecond, orphan: 900 * time.Millisecond, step: 10 * time.Millisecond}
	return m, h
}

// Our id is ins_111…; these peers sit above and below it.
var (
	ruHigher = "ins_" + strings.Repeat("9", 32)
	ruLower  = "ins_" + strings.Repeat("0", 32)
)

func (m *Mode) cur(peer string) *MeshLink {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.direct[peer]
}

func (m *Mode) retiringOf(peer string) (retirePair, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.retiring[peer]
	return r, ok
}

func waitTrue(t *testing.T, d time.Duration, what string, fn func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for !fn() {
		if time.Now().After(end) {
			t.Fatal(what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func refusedDup(h *stubHost) int {
	n := 0
	for _, e := range h.evs("link_refused") {
		if e["reason"] == "duplicate" {
			n++
		}
	}
	return n
}

// Both said relay_upgrade: the direct link replaces the relayed one whoever opened which; the relayed one is NOT
// closed at once (it retires), and the opener closes it with `leaving` once the far end showed the direct link.
func TestRelayUpgradeDirectReplacesRelayEvenAgainstTheOpenerRule(t *testing.T) {
	m, h := ruMode(t, Config{})
	// we (the lower id) opened the relayed link; the higher id opened the direct one: §8.2 alone keeps the relay
	relay, rf := ruLink(t, ruHigher, "relay", true, true)
	if !m.linkUp(relay) {
		t.Fatal("relay not kept")
	}
	direct, df := ruLink(t, ruHigher, "tls", false, true)
	if !m.linkUp(direct) {
		t.Fatal("relay_upgrade on both: the direct link must stay")
	}
	if m.cur(ruHigher) != direct || !relay.Alive() {
		t.Fatal("the direct link is the peer's link and the relayed one still runs while it retires")
	}
	if r, ok := m.retiringOf(ruHigher); !ok || r.relay != relay || r.direct != direct {
		t.Fatal("not marked retiring")
	}
	if len(h.evs("relay_upgraded")) != 1 || refusedDup(h) != 0 {
		t.Fatalf("events %v", h.events)
	}
	if _, ok := df.waitFrame("ping", time.Second); !ok {
		t.Fatal("the opener asks over the direct link (a ping) whether the far end has it")
	}
	time.Sleep(150 * time.Millisecond)
	if !relay.Alive() {
		t.Fatal("retired before the far end showed the direct link (nor the seen wait passed)")
	}
	df.send(t, map[string]any{"t": "pong"})
	if fr, ok := rf.waitFrame("close", 2*time.Second); !ok || fr["code"] != "leaving" {
		t.Fatalf("the opener closes the relayed link with leaving: %v", fr)
	}
	waitTrue(t, time.Second, "retiring not cleared", func() bool { _, ok := m.retiringOf(ruHigher); return !ok })
	if ev := h.evs("relay_retired"); len(ev) != 1 || ev[0]["opener"] != true {
		t.Fatalf("relay_retired %v", ev)
	}
	if m.cur(ruHigher) != direct || !direct.Alive() {
		t.Fatal("the direct link must stay up")
	}
}

// The other end (we did not open the relayed link) never closes it itself before the orphan wait: the opener does.
func TestRelayUpgradeOnlyTheOpenerRetiresTheOtherEndWaitsForTheOrphanBound(t *testing.T) {
	m, h := ruMode(t, Config{})
	relay, rf := ruLink(t, ruLower, "relay", false, true) // opened by the lower peer
	m.linkUp(relay)
	direct, df := ruLink(t, ruLower, "tls", true, true)
	if !m.linkUp(direct) {
		t.Fatal("not kept")
	}
	if _, ok := df.waitFrame("ping", 200*time.Millisecond); ok {
		t.Fatal("only the relayed link's opener pings")
	}
	df.send(t, map[string]any{"t": "pong"})
	time.Sleep(600 * time.Millisecond) // past seen and max, below the orphan bound
	if !relay.Alive() {
		t.Fatal("the non-opener closed the relayed link before the orphan bound")
	}
	if fr, ok := rf.waitFrame("close", 2*time.Second); !ok || fr["code"] != "leaving" {
		t.Fatal("after the orphan bound the non-opener closes it")
	}
	if ev := h.evs("relay_retired"); len(ev) != 1 || ev[0]["opener"] != false {
		t.Fatalf("relay_retired %v", ev)
	}
}

// The opener waits while a message of ours on the relayed link waits for its receipt, at most the max wait.
func TestRelayUpgradeRetireWaitsForInFlightReceiptsUpToTheMax(t *testing.T) {
	m, h := ruMode(t, Config{})
	relay, _ := ruLink(t, ruHigher, "relay", true, true)
	m.linkUp(relay)
	h.mu.Lock()
	h.inFlight = map[*MeshLink]bool{relay: true}
	h.mu.Unlock()
	direct, df := ruLink(t, ruHigher, "tls", false, true)
	m.linkUp(direct)
	t0 := time.Now()
	df.send(t, map[string]any{"t": "pong"})
	time.Sleep(300 * time.Millisecond)
	if !relay.Alive() {
		t.Fatal("closed while a message on it waits for its receipt")
	}
	h.mu.Lock()
	h.inFlight = nil
	h.mu.Unlock()
	waitTrue(t, time.Second, "not retired once nothing waits", func() bool { return !relay.Alive() })
	if time.Since(t0) > 900*time.Millisecond {
		t.Fatal("too late")
	}

	// still in flight: the max wait bounds it
	m2, h2 := ruMode(t, Config{})
	relay2, _ := ruLink(t, ruHigher, "relay", true, true)
	m2.linkUp(relay2)
	h2.mu.Lock()
	h2.inFlight = map[*MeshLink]bool{relay2: true}
	h2.mu.Unlock()
	direct2, df2 := ruLink(t, ruHigher, "tls", false, true)
	m2.linkUp(direct2)
	df2.send(t, map[string]any{"t": "pong"})
	waitTrue(t, 2*time.Second, "the max wait must bound the retire", func() bool { return !relay2.Alive() })
}

// Both said it, the other order: a relayed link that comes up beside a direct one is refused, whoever opened it.
func TestRelayUpgradeARelayedLinkNeverReplacesADirectOne(t *testing.T) {
	m, h := ruMode(t, Config{})
	direct, _ := ruLink(t, ruHigher, "tls", false, true) // the higher id opened it
	m.linkUp(direct)
	relay, rf := ruLink(t, ruHigher, "relay", true, true) // we (lower) open the relayed one: §8.2 would keep it
	if m.linkUp(relay) {
		t.Fatal("a relayed link replaced a direct one")
	}
	if fr, ok := rf.waitFrame("close", time.Second); !ok || fr["code"] != "leaving" {
		t.Fatal("the refused link closes with leaving")
	}
	if m.cur(ruHigher) != direct || !direct.Alive() || refusedDup(h) != 1 {
		t.Fatalf("direct link must stay; events %v", h.events)
	}
}

// Only one side said it (the peer's hello on one of the links lacks it, or our own hellos lack it): the opener rule.
func TestRelayUpgradeWithoutTheFlagOnBothLinksTheOpenerRuleStands(t *testing.T) {
	cases := []struct {
		name              string
		cfg               Config
		relayUp, directUp bool
	}{
		{"peer said it on the direct link only", Config{}, false, true},
		{"peer said it on the relayed link only", Config{}, true, false},
		{"peer said it on neither", Config{}, false, false},
		{"our own hellos leave it out", Config{NoRelayUpgrade: true}, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// we (lower) opened the relayed link, the higher peer the direct one: the relayed link stays
			m, h := ruMode(t, c.cfg)
			relay, _ := ruLink(t, ruHigher, "relay", true, c.relayUp)
			m.linkUp(relay)
			direct, df := ruLink(t, ruHigher, "tls", false, c.directUp)
			if m.linkUp(direct) {
				t.Fatal("the opener rule keeps the lower id's link")
			}
			if fr, ok := df.waitFrame("close", time.Second); !ok || fr["code"] != "leaving" {
				t.Fatal("the direct link closes with leaving")
			}
			if m.cur(ruHigher) != relay || !relay.Alive() || refusedDup(h) != 1 || len(h.evs("relay_upgraded")) != 0 {
				t.Fatalf("events %v", h.events)
			}

			// the higher peer opened the relayed link, we (lower) the direct one: the opener rule keeps the direct one.
			// The relayed link retires when the peer said relay_upgrade on the NEW link (_link_up checks only that
			// one), else it closes at once with `leaving`
			m2, h2 := ruMode(t, c.cfg)
			m2.testRetire.seen, m2.testRetire.orphan = 5*time.Second, 5*time.Second
			relay2, rf2 := ruLink(t, ruHigher, "relay", false, c.relayUp)
			m2.linkUp(relay2)
			direct2, _ := ruLink(t, ruHigher, "tls", true, c.directUp)
			if !m2.linkUp(direct2) || m2.cur(ruHigher) != direct2 {
				t.Fatal("our (lower) direct link must replace the higher peer's relayed one")
			}
			retires := c.directUp && !c.cfg.NoRelayUpgrade
			fr, closed := rf2.waitFrame("close", 300*time.Millisecond)
			if retires {
				if closed || !relay2.Alive() || len(h2.evs("relay_upgraded")) != 1 {
					t.Fatal("the relayed link retires (the non-opener keeps it)")
				}
			} else if !closed || fr["code"] != "leaving" || len(h2.evs("relay_upgraded")) != 0 {
				t.Fatal("the relayed link closes at once with leaving")
			}
		})
	}
}

// §8.2 step 7 as _link_up: `old.opened_by <= link.opened_by` keeps the old link, so of two links the same end opened
// the older one stays, at both ends (the Go build kept the newer one when the lower id had opened both).
func TestDuplicateLinkOfTheSameOpenerKeepsTheOlder(t *testing.T) {
	m, h := ruMode(t, Config{})
	a, _ := ruLink(t, ruHigher, "tls", true, false)
	m.linkUp(a)
	b, bf := ruLink(t, ruHigher, "tls", true, false)
	if m.linkUp(b) {
		t.Fatal("the newer link of the same opener replaced the older one")
	}
	if _, ok := bf.waitFrame("close", time.Second); !ok || m.cur(ruHigher) != a || refusedDup(h) != 1 {
		t.Fatal("the newer link must close")
	}
	m2, _ := ruMode(t, Config{})
	c, _ := ruLink(t, ruLower, "tls", false, false)
	m2.linkUp(c)
	d, _ := ruLink(t, ruLower, "tls", false, false)
	if m2.linkUp(d) || m2.cur(ruLower) != c {
		t.Fatal("the peer opened both: the older stays")
	}
	// two different openers: the lower id's link, either order
	m3, _ := ruMode(t, Config{})
	e, _ := ruLink(t, ruHigher, "tls", false, false)
	m3.linkUp(e)
	f, _ := ruLink(t, ruHigher, "tls", true, false)
	if !m3.linkUp(f) || m3.cur(ruHigher) != f {
		t.Fatal("our (lower) link replaces the higher peer's")
	}
	waitTrue(t, time.Second, "the replaced link must close", func() bool { return !e.Alive() })
}

// _unretire: the direct link that replaced a relayed one still retiring goes first: the relayed link is the peer's
// link again, and the host hears it is up BEFORE it hears the direct one is down.
func TestRelayUpgradeDirectLossRestoresTheRetiringRelay(t *testing.T) {
	m, h := ruMode(t, Config{})
	m.testRetire.seen, m.testRetire.orphan = 5*time.Second, 5*time.Second
	relay, _ := ruLink(t, ruLower, "relay", false, true)
	m.linkUp(relay)
	direct, _ := ruLink(t, ruLower, "tls", true, true)
	m.linkUp(direct)
	h.mu.Lock()
	h.order = nil
	h.mu.Unlock()
	direct.CloseWith("")
	waitTrue(t, 2*time.Second, "the relayed link must be back", func() bool { return m.cur(ruLower) == relay })
	waitTrue(t, 2*time.Second, "host never heard", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.order) >= 2
	})
	h.mu.Lock()
	order := append([]string(nil), h.order...)
	h.mu.Unlock()
	if order[0] != "up:"+ruLower || order[1] != "down:"+ruLower {
		t.Fatalf("order %v", order)
	}
	if _, ok := m.retiringOf(ruLower); ok || len(h.evs("relay_restored")) != 1 || !relay.Alive() {
		t.Fatal("restored: no longer retiring, and it stays up")
	}
	time.Sleep(200 * time.Millisecond)
	if !relay.Alive() {
		t.Fatal("the retire loop closed a restored link")
	}
}

// The relayed link that goes by itself while it retires: no longer retiring, the direct link stays, nothing back.
func TestRelayUpgradeRelayGoneWhileRetiring(t *testing.T) {
	m, h := ruMode(t, Config{})
	m.testRetire.seen, m.testRetire.orphan = 5*time.Second, 5*time.Second
	relay, _ := ruLink(t, ruLower, "relay", false, true)
	m.linkUp(relay)
	direct, _ := ruLink(t, ruLower, "tls", true, true)
	m.linkUp(direct)
	relay.CloseWith("")
	waitTrue(t, 2*time.Second, "still retiring", func() bool { _, ok := m.retiringOf(ruLower); return !ok })
	if m.cur(ruLower) != direct || len(h.evs("relay_restored")) != 0 || len(h.evs("relay_retired")) != 0 {
		t.Fatal("the direct link must stay, nothing restored")
	}
	direct.CloseWith("")
	waitTrue(t, 2*time.Second, "direct not gone", func() bool { return m.cur(ruLower) == nil })
}

// A stop of mesh mode (Stop, the shutdown, and stopMode) closes a relayed link that retires too, with `leaving`,
// whichever end opened it: it is no longer in direct, and left open the far end would restore its own relayed link
// once our direct link closed, so the pair stayed linked though our mesh mode stopped (as _close_all). It is never
// restored after the stop either.
func TestRelayUpgradeStopClosesTheRetiringRelay(t *testing.T) {
	for _, how := range []string{"Stop", "stopMode"} {
		for _, opener := range []bool{true, false} {
			name := how + "/opener"
			if !opener {
				name = how + "/other_end"
			}
			t.Run(name, func(t *testing.T) {
				m, h := ruMode(t, Config{})
				m.testRetire.seen, m.testRetire.orphan = 5*time.Second, 5*time.Second
				m.ctx, m.cancel = context.WithCancel(context.Background())
				relay, rf := ruLink(t, ruLower, "relay", opener, true)
				m.linkUp(relay)
				direct, df := ruLink(t, ruLower, "tls", !opener, true)
				if !m.linkUp(direct) {
					t.Fatal("not kept")
				}
				if _, ok := m.retiringOf(ruLower); !ok || !relay.Alive() {
					t.Fatal("not retiring")
				}
				if how == "Stop" {
					m.Stop()
				} else {
					m.stopMode("credential_store", "proxy")
				}
				if fr, ok := rf.waitFrame("close", 2*time.Second); !ok || fr["code"] != "leaving" {
					t.Fatalf("the retiring relayed link must close with leaving: %v", fr)
				}
				if fr, ok := df.waitFrame("close", 2*time.Second); !ok || fr["code"] != "leaving" {
					t.Fatalf("the direct link closes with leaving: %v", fr)
				}
				waitTrue(t, 2*time.Second, "direct link not gone", func() bool { return m.cur(ruLower) == nil })
				time.Sleep(100 * time.Millisecond)
				if _, ok := m.retiringOf(ruLower); ok || relay.Alive() || m.cur(ruLower) != nil {
					t.Fatal("after the stop nothing retires and the relayed link is down")
				}
				if len(h.evs("relay_restored")) != 0 {
					t.Fatal("restored after a stop")
				}
			})
		}
	}
}

// The direct link that goes while a relayed one still retires, mesh mode already stopped: the relayed one is closed
// (`leaving`), never restored (_unretire after a stop).
func TestRelayUpgradeNoRestoreAfterStop(t *testing.T) {
	m, h := ruMode(t, Config{})
	m.testRetire.seen, m.testRetire.orphan = 5*time.Second, 5*time.Second
	relay, rf := ruLink(t, ruLower, "relay", true, true)
	m.linkUp(relay)
	direct, _ := ruLink(t, ruLower, "tls", false, true)
	m.linkUp(direct)
	m.mu.Lock()
	m.stopped = true // the flag only: the direct link goes before the stop's own close reaches it
	m.mu.Unlock()
	direct.CloseWith("")
	if fr, ok := rf.waitFrame("close", 2*time.Second); !ok || fr["code"] != "leaving" {
		t.Fatalf("the relayed link must close with leaving: %v", fr)
	}
	waitTrue(t, 2*time.Second, "direct link not gone", func() bool { return m.cur(ruLower) == nil })
	if _, ok := m.retiringOf(ruLower); ok || len(h.evs("relay_restored")) != 0 {
		t.Fatal("restored after a stop")
	}
}

// The hello flag is read as Python's `fr.get("relay_upgrade") == 1`.
func TestRelayUpgradeFlagIsPythonsEqualsOne(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want bool
	}{{`1`, true}, {`1.0`, true}, {`1e0`, true}, {`true`, true}, {`2`, false}, {`0`, false}, {`false`, false},
		{`"1"`, false}, {`null`, false}, {`[1]`, false}} {
		fr, err := jsonObj([]byte(`{"t":"hello","relay_upgrade":` + c.raw + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := pyEqualsOne(fr[RelayUpgradeK]); got != c.want {
			t.Errorf("%s: %v", c.raw, got)
		}
	}
	if pyEqualsOne(map[string]any{}[RelayUpgradeK]) {
		t.Error("missing must be false")
	}
}
