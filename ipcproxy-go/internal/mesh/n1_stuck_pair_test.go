package mesh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func tlsPipe(t *testing.T) (*tls.Conn, *tls.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c1, c2 := net.Pipe()
	srv := tls.Server(c1, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	cli := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := cli.Read(buf); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { srv.Close(); cli.Close() })
	return srv, cli
}

type stuckPairHost struct {
	stubHost
	mu          sync.Mutex
	links       map[string]*MeshLink
	peerSeq     map[string]uint64
	linkA       *MeshLink
	aPaused     chan struct{}
	aRelease    chan struct{}
	bUpDone     chan struct{}
	aPausedOnce atomic.Bool
}

func (h *stuckPairHost) Event(name string, kv ...any) {
	if name == "mesh_link_up" {
		h.mu.Lock()
		shouldPause := false
		select {
		case <-h.bUpDone:
		default:
			shouldPause = true
		}
		h.mu.Unlock()
		if shouldPause && h.aPausedOnce.CompareAndSwap(false, true) {
			close(h.aPaused)
			<-h.aRelease
		}
	}
}

func (h *stuckPairHost) OnMeshLinkUp(ml *MeshLink) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if seq := ml.Seq(); seq > 0 {
		if seq < h.peerSeq[ml.Peer] || !ml.Alive() {
			return
		}
		h.peerSeq[ml.Peer] = seq
	}
	h.links[ml.Peer] = ml
	if ml != h.linkA {
		select {
		case <-h.bUpDone:
		default:
			close(h.bUpDone)
		}
	}
}

func (h *stuckPairHost) OnMeshLinkDown(ml *MeshLink) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.links[ml.Peer] == ml {
		delete(h.links, ml.Peer)
	}
}

func TestN1StuckPairForcedRaceInModeLinkUp(t *testing.T) {
	const peer = "ins_peer_b"
	const meshID = "msh_test_n1"
	const aid = "Ibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	a1, _ := tlsPipe(t)
	b1, _ := tlsPipe(t)

	linkA := newMeshLink(&HandshakeResult{
		Peer: &PeerClaims{Sub: peer, Aud: meshID, Aid: aid},
		Conn: a1,
	}, "relay", "bob", false) // inbound -> openedBy = peer ("ins_peer_b")
	linkB := newMeshLink(&HandshakeResult{
		Peer: &PeerClaims{Sub: peer, Aud: meshID, Aid: aid},
		Conn: b1,
	}, "tls", "bob", true) // outbound -> openedBy = m.IID ("ins_aaa") < peer, so B displaces A!

	host := &stuckPairHost{
		links:    map[string]*MeshLink{},
		peerSeq:  map[string]uint64{},
		linkA:    linkA,
		aPaused:  make(chan struct{}),
		aRelease: make(chan struct{}),
		bUpDone:  make(chan struct{}),
	}
	m := &Mode{
		Host:    host,
		MeshID:  meshID,
		IID:     "ins_aaa",
		direct:  map[string]*MeshLink{},
		backoff: map[string]backoffEnt{},
	}

	// 1. Start goroutine A: installs linkA in m.direct[peer] (seq=1), then pauses before OnMeshLinkUp(A).
	aDone := make(chan bool, 1)
	go func() {
		aDone <- m.linkUp(linkA)
	}()
	<-host.aPaused

	// 2. Goroutine B replaces A in m.direct[peer] (seq=2), closes A, and registers B in host.links[peer].
	if !m.linkUp(linkB) {
		t.Fatalf("expected linkB to win linkUp")
	}
	<-host.bUpDone

	// 3. Release slower goroutine A: it must NOT overwrite host.links[peer] with A!
	close(host.aRelease)
	<-aDone
	time.Sleep(50 * time.Millisecond)

	m.mu.Lock()
	dCur := m.direct[peer]
	m.mu.Unlock()
	if dCur != linkB {
		t.Fatalf("m.direct[%s] = %v, want linkB", peer, dCur)
	}
	host.mu.Lock()
	hCur := host.links[peer]
	host.mu.Unlock()
	if hCur != linkB {
		t.Fatalf("host.links[%s] = %v, want linkB (stuck-pair race!)", peer, hCur)
	}
	if !(linkB.Seq() > linkA.Seq() && linkA.Seq() > 0) {
		t.Fatalf("expected linkB.Seq() > linkA.Seq() > 0, got B=%d A=%d", linkB.Seq(), linkA.Seq())
	}
}

type relayGapHost struct {
	stuckPairHost
}

func (h *relayGapHost) MeshInFlight(*MeshLink) bool { return true }

// TestN1RelayUpgradeGapReaderAndRestore verifies that if a relayed link A is replaced by a direct link B
// (relay upgrade, both ends can upgrade) after A is in direct and before OnMeshLinkUp(A), A still starts
// its readLinkLoop while retiring and continues reading if B later dies and A is restored.
func TestN1RelayUpgradeGapReaderAndRestore(t *testing.T) {
	const peer = "ins_peer_b"
	const meshID = "msh_test_n1_gap"
	const aid = "Ibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	a1, a2 := tlsPipeNoDrain(t)
	b1, _ := tlsPipe(t)

	linkA := newMeshLink(&HandshakeResult{
		Peer: &PeerClaims{Sub: peer, Aud: meshID, Aid: aid},
		Conn: a1,
	}, "relay", "bob", false)
	linkA.Path = "relay"
	linkA.PeerUpgrades = true

	linkB := newMeshLink(&HandshakeResult{
		Peer: &PeerClaims{Sub: peer, Aud: meshID, Aid: aid},
		Conn: b1,
	}, "tls", "bob", true)
	linkB.PeerUpgrades = true

	host := &relayGapHost{
		stuckPairHost: stuckPairHost{
			links:    map[string]*MeshLink{},
			peerSeq:  map[string]uint64{},
			linkA:    linkA,
			aPaused:  make(chan struct{}),
			aRelease: make(chan struct{}),
			bUpDone:  make(chan struct{}),
		},
	}
	m := &Mode{
		Host:    host,
		MeshID:  meshID,
		IID:     "ins_aaa",
		direct:  map[string]*MeshLink{},
		backoff: map[string]backoffEnt{},
	}

	aDone := make(chan bool, 1)
	go func() { aDone <- m.linkUp(linkA) }()
	<-host.aPaused

	if !m.linkUp(linkB) {
		t.Fatalf("expected linkB to win linkUp")
	}
	close(host.aRelease)
	<-aDone

	// Drain a2 outgoing pings/frames in background while writing a pong from a2 -> a1.
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := a2.Read(buf); err != nil {
				return
			}
		}
	}()

	base := time.Now()
	time.Sleep(40 * time.Millisecond) // the Windows clock moves in steps: a frame read within one step would carry the same time
	if err := WriteFrame(a2, map[string]any{"t": "pong"}); err != nil {
		t.Fatalf("WriteFrame on retiring linkA: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		linkA.rxMu.Lock()
		ok := linkA.rxAt.After(base)
		linkA.rxMu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	linkA.rxMu.Lock()
	rxRetiring := linkA.rxAt.After(base)
	linkA.rxMu.Unlock()
	if !rxRetiring {
		t.Fatalf("retiring relayed linkA did not read frame (no readLinkLoop!)")
	}

	// Now B dies: A is restored as direct[peer] and host.links[peer], and must still read frames!
	linkB.markDead()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		host.mu.Lock()
		cur := host.links[peer]
		host.mu.Unlock()
		if cur == linkA {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	host.mu.Lock()
	cur := host.links[peer]
	host.mu.Unlock()
	if cur != linkA {
		t.Fatalf("after B died, host.links[%s] = %v, want linkA", peer, cur)
	}
	base2 := time.Now()
	time.Sleep(40 * time.Millisecond) // the Windows clock moves in steps: a frame read within one step would carry the same time
	if err := WriteFrame(a2, map[string]any{"t": "pong"}); err != nil {
		t.Fatalf("WriteFrame on restored linkA: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		linkA.rxMu.Lock()
		ok := linkA.rxAt.After(base2)
		linkA.rxMu.Unlock()
		if ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("restored relayed linkA has no reader")
}

func tlsPipeNoDrain(t *testing.T) (*tls.Conn, *tls.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c1, c2 := net.Pipe()
	srv := tls.Server(c1, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	cli := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close(); cli.Close() })
	return srv, cli
}
