package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

func testTLSPipe(t *testing.T) (*tls.Conn, *tls.Conn) {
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

func TestN1StuckPairForcedRaceOrderKeepsLinkBAndSends(t *testing.T) {
	p := queueCell(t)
	const peer = "ins_peer_stuck"
	aid := p.byName["alice"]

	a1, a2 := testTLSPipe(t)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := a2.Read(buf); err != nil {
				return
			}
		}
	}()
	b1, b2 := testTLSPipe(t)

	// Drain b2 so writes to b1 never block on net.Pipe
	gotFrame := make(chan string, 8)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, err := b2.Read(buf)
			if n > 0 {
				select {
				case gotFrame <- string(buf[:n]):
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()

	mlA := mesh.NewMeshLinkForTest(peer, "m-test", aid, "alice", "relay", a1, 1)
	mlB := mesh.NewMeshLinkForTest(peer, "m-test", aid, "alice", "tls", b1, 2)

	// 1. Link B (seq=2) registers in host.links[peer] first.
	p.OnMeshLinkUp(mlB)
	p.mu.Lock()
	lB := p.links[peer]
	p.mu.Unlock()
	if lB == nil || lB.MeshLink != mlB {
		t.Fatalf("expected p.links[%s] to be mlB, got %v", peer, lB)
	}

	// 2. Slower goroutine now invokes OnMeshLinkUp(mlA) (seq=1 < 2): must NOT overwrite mlB!
	p.OnMeshLinkUp(mlA)
	p.mu.Lock()
	cur := p.links[peer]
	p.mu.Unlock()
	if cur != lB {
		t.Fatalf("stale mlA overwrote mlB in p.links[%s]", peer)
	}

	// 3. Duplicate mlA closes and fires OnMeshLinkDown(mlA): must NOT delete mlB!
	mlA.CloseWith("leaving")
	p.OnMeshLinkDown(mlA)
	p.mu.Lock()
	curAfter := p.links[peer]
	p.mu.Unlock()
	if curAfter != lB {
		t.Fatalf("OnMeshLinkDown(mlA) removed mlB from p.links[%s]", peer)
	}

	// 4. Sending to alice over mlB succeeds immediately (not stuck queued).
	p.mu.Lock()
	p.routes[aid] = &Route{
		Name:   "alice",
		Origin: peer,
		Link:   lB,
		Slots:  map[string]Slot{"s1": {Launch: "L1"}},
		Caps:   map[string]bool{"rcpt": true, "ttl": true, DupRcptCap: true},
	}
	p.mu.Unlock()
	p.mesh = nil // bare test Mode has no revocation list; verify sendOutMesh routes through lB onto mlB wire
	p.senderChk = false
	p.sendOutMesh("alice", "hello after stuck-pair race", "mid-n1-race", 0, false, 0, 0, "")
	deadline := time.After(2 * time.Second)
	for {
		select {
		case raw := <-gotFrame:
			if strings.Contains(raw, "hello after stuck-pair race") {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for msg frame on mlB")
		}
	}
}

func TestN1WantMirrorKeepsOfflineMirrorOnDisconnect(t *testing.T) {
	p := queueCell(t)
	p.senderChk = true
	aid := p.byName["alice"]
	p.mu.Lock()
	p.cells["alice"] = &cellMem{aid: aid, t: mono(), meshID: "m-test", iid: "ins_alice", mbr: "mbr_1"}
	delete(p.byName, "alice")
	delete(p.routes, aid)
	p.mu.Unlock()
	p.flows.mu.Lock()
	p.flows.entries = []*Flow{{Raw: map[string]any{"from": p.Agent, "to": "alice"}, Direction: "both"}}
	p.flows.mu.Unlock()

	if !p.WantMirror("alice") {
		t.Fatalf("WantMirror(alice) returned false after brief disconnect; expected true to keep mirror alive")
	}
}

func TestN1ShutdownDrainsQueuedMessagesBeforeStop(t *testing.T) {
	p := queueCell(t)
	p.shutdownDrainMax = 2 * time.Second
	aid := p.byName["alice"]

	p.mu.Lock()
	delete(p.byName, "alice")
	delete(p.routes, aid)
	p.cells["alice"] = &cellMem{aid: aid, t: mono(), meshID: "m-test", iid: "ins_alice", mbr: "mbr_1"}
	p.mu.Unlock()
	if !p.queueOffline("alice", aid, "drain-me-before-stop", "mid-n1-drain", 0, 0, "", true, false, 0, 0) {
		t.Fatalf("expected queueOffline to succeed")
	}

	go func() {
		time.Sleep(80 * time.Millisecond)
		p.mu.Lock()
		p.byName["alice"] = aid
		p.routes[aid] = &Route{
			Name:   "alice",
			Origin: "p-x",
			Slots:  map[string]Slot{"s1": {Launch: "L1"}},
			Caps:   map[string]bool{"rcpt": true, "ttl": true, DupRcptCap: true},
		}
		p.mu.Unlock()
		connect(t, p, takesAll)
	}()

	p.drainBeforeStop()

	p.mu.Lock()
	qLen := len(p.queues["alice"])
	st, _ := p.dstate.Get("mid-n1-drain")
	p.mu.Unlock()
	if qLen != 0 {
		t.Fatalf("expected queue to drain before stop, still had %d items", qLen)
	}
	if st != nil && st.state == "sent" {
		t.Fatalf("expected mid-n1-drain to be confirmed, still in state=%s", st.state)
	}
}

func TestN1ShutdownReportsUnsentQueuedAndUnconfirmedOnTimeout(t *testing.T) {
	p := queueCell(t)
	p.shutdownDrainMax = 150 * time.Millisecond
	aid := p.byName["alice"]

	p.mu.Lock()
	delete(p.byName, "alice")
	delete(p.routes, aid)
	p.cells["alice"] = &cellMem{aid: aid, t: mono(), meshID: "m-test", iid: "ins_alice", mbr: "mbr_1"}
	p.mu.Unlock()
	if !p.queueOffline("alice", aid, "cannot-deliver", "mid-n1-q", 0, 0, "", true, false, 0, 0) {
		t.Fatalf("expected queueOffline to succeed")
	}

	oldLink := newLink(p, "p-old", nil, nil)
	p.mu.Lock()
	p.dstate.Set("mid-n1-sent", &dstate{to: "alice", peer: "p-old", link: oldLink, state: "sent", caps: true, t: mono()})
	p.mu.Unlock()

	t0 := time.Now()
	p.drainBeforeStop()
	if elapsed := time.Since(t0); elapsed > time.Second {
		t.Fatalf("bounded drain took too long: %v", elapsed)
	}

	p.stopping.Store(true)
	p.failQueuedOnStop()
	p.sweepLink(oldLink, nil)
	p.failUnconfirmedOnStop()

	p.mu.Lock()
	qLen := len(p.queues)
	_, stillSent := p.dstate.Get("mid-n1-sent")
	p.mu.Unlock()
	if qLen != 0 {
		t.Fatalf("expected p.queues empty after failQueuedOnStop + sweepLink(stopping), got %d", qLen)
	}
	if stillSent {
		t.Fatalf("expected mid-n1-sent cleared after stop")
	}
}

func TestN1SupersededAliveLinkKeepsMeshLinksForFrames(t *testing.T) {
	p := queueCell(t)
	const peer = "ins_peer_retire"
	aid := p.byName["alice"]

	a1, a2 := testTLSPipe(t)
	b1, b2 := testTLSPipe(t)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := a2.Read(buf); err != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := b2.Read(buf); err != nil {
				return
			}
		}
	}()

	mlA := mesh.NewMeshLinkForTest(peer, "m-test", aid, "alice", "relay", a1, 1)
	mlB := mesh.NewMeshLinkForTest(peer, "m-test", aid, "alice", "tls", b1, 2)

	// B registers first (seq=2), then alive retiring A calls OnMeshLinkUp(A) (seq=1).
	p.OnMeshLinkUp(mlB)
	p.OnMeshLinkUp(mlA)

	p.mu.Lock()
	curLink := p.links[peer]
	linkB := p.meshLinks[mlB]
	linkA := p.meshLinks[mlA]
	p.mu.Unlock()
	if curLink != linkB {
		t.Fatalf("p.links[%s] overwritten by superseded linkA", peer)
	}
	if linkA == nil {
		t.Fatalf("expected superseded alive linkA to still be registered in p.meshLinks for OnMeshFrame")
	}
}

func TestN1ShutdownSkipsOldPeerWithoutCaps(t *testing.T) {
	p := queueCell(t)
	p.shutdownDrainMax = 2 * time.Second
	oldLink := newLink(p, "p-old-nocaps", nil, nil)
	p.mu.Lock()
	p.dstate.Set("mid-nocaps", &dstate{to: "alice", peer: "p-old-nocaps", link: oldLink, state: "sent", caps: false, t: mono()})
	p.mu.Unlock()

	t0 := time.Now()
	p.drainBeforeStop()
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Fatalf("drainBeforeStop waited %v for caps=false old peer; expected immediate return", elapsed)
	}
}

func TestN1ShutdownQueueStoppedTextMatchesGenerated(t *testing.T) {
	p := queueCell(t)
	p.sessions = t.TempDir()
	aid := p.byName["alice"]
	p.mu.Lock()
	delete(p.byName, "alice")
	delete(p.routes, aid)
	p.cells["alice"] = &cellMem{aid: aid, t: mono(), meshID: "m-test", iid: "ins_alice", mbr: "mbr_1"}
	p.mu.Unlock()
	if !p.queueOffline("alice", aid, "queued-at-stop", "mid-n1-stoptext", 0, 0, "", true, false, 0, 0) {
		t.Fatalf("expected queueOffline to succeed")
	}
	p.stopping.Store(true)
	p.failQueuedOnStop()

	p.mu.Lock()
	var texts []string
	for _, kn := range p.keptNotices {
		texts = append(texts, kn.text)
	}
	p.mu.Unlock()
	found := false
	for _, txt := range texts {
		if strings.Contains(txt, "this cell's a4sx stopped before your queued message") {
			found = true
		}
		if strings.Contains(txt, "delivery time limit") {
			t.Fatalf("failQueuedOnStop used queue_expired text instead of queue_stopped: %q", txt)
		}
	}
	if !found {
		t.Fatalf("expected queue_stopped notice in keptNotices, got %v", texts)
	}
}

func TestN1TwoBobsDifferentMembersKeepsVerifiedAndNeverSendsToOther(t *testing.T) {
	p := queueCell(t)
	p.mesh.Host = p
	bob1Aid := "I" + strings.Repeat("1", 43)
	bob2Aid := "I" + strings.Repeat("2", 43)
	p.flows = NewFlowSource(p, "", []any{
		map[string]any{"from_aid": p.mesh.Ident.Aid, "to_aid": bob1Aid, "direction": "both"},
		map[string]any{"from_aid": p.mesh.Ident.Aid, "to_aid": bob2Aid, "direction": "both"},
	})

	// Member 1's verified «bob» was remembered from a real link announce (in p.cells).
	p.mu.Lock()
	p.cells["bob"] = &cellMem{aid: bob1Aid, meshID: p.mesh.MeshID, iid: "ins_bob_mbr1", mbr: "mbr_1", iat: 100, t: mono()}
	p.meshAids[bob1Aid] = true
	p.meshAids[bob2Aid] = true
	p.mu.Unlock()

	// Member 2 also registers a «bob» in the registry (never overwrites p.cells["bob"]).
	p.mesh.SetPeersForTest(map[string]*mesh.PeerRecord{
		"ins_bob_mbr1": {MeshID: p.mesh.MeshID, InstanceID: "ins_bob_mbr1", Aid: bob1Aid, Name: "bob", Until: time.Now().Add(time.Minute), HasRelay: true},
		"ins_bob_mbr2": {MeshID: p.mesh.MeshID, InstanceID: "ins_bob_mbr2", Aid: bob2Aid, Name: "bob", Until: time.Now().Add(time.Minute), HasRelay: true},
	})

	// Verified bob1 stays in p.cells and is chosen; nothing is ever queued/sent for bob2.
	if got := p.cellAid("bob"); got != bob1Aid {
		t.Fatalf("cellAid(bob) = %q, want verified bob1Aid %q", got, bob1Aid)
	}
	if !p.WantMirror("bob") {
		t.Fatalf("expected WantMirror(bob)=true for verified bob1")
	}
	p.sendOut("bob", "hello verified bob", "mid-n1-twobobs")
	p.mu.Lock()
	q := p.queues["bob"]
	p.mu.Unlock()
	if len(q) != 1 || q[0].aid != bob1Aid {
		t.Fatalf("expected queued message strictly for verified bob1Aid %q, got %+v", bob1Aid, q)
	}

	// If no verified cell is in p.cells, two «bob» records in m.peers are ambiguous:
	// RecordAid returns "" and WantMirror refuses rather than picking the other member.
	p.mu.Lock()
	delete(p.cells, "bob")
	p.mu.Unlock()
	if got := p.mesh.RecordAid("bob"); got != "" {
		t.Fatalf("expected RecordAid(bob)='' when two members share name, got %q", got)
	}
	if p.WantMirror("bob") {
		t.Fatalf("expected WantMirror(bob)=false when two unverified peers share name")
	}
}
