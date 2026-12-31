package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// churnAgyRunner is a thread-safe CommandRunner for agy-attach in the 1,000-message churn test.
// It records every delivered (conversationID, shortRef, msgID) pushed by agentapi send-message.
type churnAgyRunner struct {
	mu          sync.Mutex
	store       *agyattach.Store
	delivered   map[string]int // msg_id -> delivery count
	byConv      map[string]int // conv_id -> delivery count
	totalPushes int
	helpOut     string
}

func newChurnAgyRunner(store *agyattach.Store) *churnAgyRunner {
	return &churnAgyRunner{
		store:     store,
		delivered: map[string]int{},
		byConv:    map[string]int{},
		helpOut:   "Usage: agentapi send-message [--title=<title>] [--as-user [--model=<m>]] <recipient_id> <content>\n",
	}
}

func (r *churnAgyRunner) RunOutput(_ context.Context, _ string, _ []string) ([]byte, error) {
	return []byte(r.helpOut), nil
}

func (r *churnAgyRunner) StartAndWait(_ context.Context, _ string, args []string) (bool, error) {
	// argv: ["agentapi", "send-message", "--title=...", "<convID>", "<pointer>"]
	convID := ""
	ref := ""
	if len(args) >= 4 {
		convID = args[3]
	}
	if len(args) >= 5 {
		ptr := args[4]
		if idx := strings.Index(ptr, "ref "); idx >= 0 {
			rest := ptr[idx+4:]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				ref = strings.TrimRight(fields[0], ".,;:)]")
			}
		} else if idx := strings.Index(ptr, "ref="); idx >= 0 {
			rest := ptr[idx+4:]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				ref = strings.TrimRight(fields[0], ".,;:)]")
			}
		}
	}
	r.mu.Lock()
	store := r.store
	r.mu.Unlock()

	msgID := ""
	if ref != "" && store != nil {
		if m, err := store.ReadMessage(ref); err == nil {
			msgID = m.MsgID
			_ = store.MarkRead(m.MsgID)
		}
	}
	if msgID == "" && store != nil {
		for _, tok := range strings.Fields(strings.Join(args, " ")) {
			cand := strings.Trim(tok, ".,;:()[]\"'`")
			if len(cand) == 12 {
				if m, err := store.ReadMessage(cand); err == nil {
					msgID = m.MsgID
					_ = store.MarkRead(m.MsgID)
					break
				}
			}
		}
	}
	r.mu.Lock()
	r.totalPushes++
	if convID != "" {
		r.byConv[convID]++
	}
	if msgID != "" {
		r.delivered[msgID]++
	}
	r.mu.Unlock()
	return true, nil
}

func (r *churnAgyRunner) count(mid string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.delivered[mid]
}

func (r *churnAgyRunner) convCount(convID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byConv[convID]
}

// faultTCPRelay is a real local TCP relay proxy between Proxy instances with deterministic fault injection:
// abrupt TCP cuts (SetLinger(0)+Close) and full reconnects.
type faultTCPRelay struct {
	mu    sync.Mutex
	conns map[string][]net.Conn // pairKey -> active TCP conns in this relay bridge
}

func newFaultTCPRelay() *faultTCPRelay {
	return &faultTCPRelay{conns: map[string][]net.Conn{}}
}

func pairKey(a, b string) string {
	if a < b {
		return a + "<->" + b
	}
	return b + "<->" + a
}

// Connect wires two real Proxies together through a local 127.0.0.1 TCP relay listener.
func (r *faultTCPRelay) Connect(t *testing.T, a, b *churnCell) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer ln.Close()

	type acceptRes struct {
		c   net.Conn
		err error
	}
	accCh := make(chan acceptRes, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			accCh <- acceptRes{c, err}
		}
	}()

	addr := ln.Addr().String()
	ca, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial A->relay: %v", err)
	}
	rA := <-accCh
	if rA.err != nil {
		ca.Close()
		t.Fatalf("accept A: %v", rA.err)
	}

	cb, err := net.Dial("tcp", addr)
	if err != nil {
		ca.Close()
		rA.c.Close()
		t.Fatalf("dial B->relay: %v", err)
	}
	rB := <-accCh
	if rB.err != nil {
		ca.Close()
		cb.Close()
		rA.c.Close()
		t.Fatalf("accept B: %v", rB.err)
	}

	pk := pairKey(a.name, b.name)
	r.mu.Lock()
	r.conns[pk] = append(r.conns[pk], rA.c, rB.c, ca, cb)
	r.mu.Unlock()

	// Bidirectional TCP relay pump
	go func() {
		_, _ = io.Copy(rB.c, rA.c)
		_ = rB.c.Close()
	}()
	go func() {
		_, _ = io.Copy(rA.c, rB.c)
		_ = rA.c.Close()
	}()

	a.attachLink(b, ca)
	b.attachLink(a, cb)
}

// Cut abruptly severs the TCP relay sockets between cells a and b (real TCP RST/EOF -> link_down + sweepLink).
func (r *faultTCPRelay) Cut(a, b string) {
	pk := pairKey(a, b)
	r.mu.Lock()
	cs := r.conns[pk]
	delete(r.conns, pk)
	r.mu.Unlock()
	for _, c := range cs {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
	}
}

// CutAll severs all active TCP relay links.
func (r *faultTCPRelay) CutAll() {
	r.mu.Lock()
	all := r.conns
	r.conns = map[string][]net.Conn{}
	r.mu.Unlock()
	for _, cs := range all {
		for _, c := range cs {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}
}

type churnCell struct {
	name      string
	aid       string
	id        string
	iid       string
	kind      string // AgyAttachHarness, AttachHarness, MCPAttachHarness
	stateDir  string
	attachDir string
	inboxDir  string
	convID    string
	hostHdr   string

	mu        sync.Mutex
	p         *Proxy
	clk       *clock
	agyEP     *agyEndpoint
	agyRunner *churnAgyRunner
	ccEP      *attachEndpoint
	ccWatch   net.Conn
	ccGot     map[string]int // claude-attach watcher delivered msg_id -> count
	mcpEP     *mcpAttachEndpoint
	mcpPollMu sync.Mutex
	mcpGot    map[string]int // mcp-attach (opencode) pulled msg_id -> count
	mcpStop   chan struct{}
	launchSeq int
	flows     []any
}

func newChurnCell(t *testing.T, name, aid, id, iid, kind string, flows []any) *churnCell {
	t.Helper()
	base := t.TempDir()
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Skipf("no proc start: %v", err)
	}
	c := &churnCell{
		name:      name,
		aid:       aid,
		id:        id,
		iid:       iid,
		kind:      kind,
		stateDir:  filepath.Join(base, "state"),
		attachDir: filepath.Join(base, "attach"),
		inboxDir:  filepath.Join(base, "inbox"),
		convID:    "1aa4bf1f-ec0f-4ed5-943e-5b407f6260a1",
		hostHdr:   strconv.Itoa(os.Getpid()) + ":" + start,
		clk:       &clock{t: 10000},
		ccGot:     map[string]int{},
		mcpGot:    map[string]int{},
		flows:     flows,
	}
	if err := os.MkdirAll(c.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c.startProxy(t, false)
	return c
}

func (c *churnCell) startProxy(t *testing.T, restored bool) {
	t.Helper()
	c.launchSeq++
	launch := fmt.Sprintf("L%d", c.launchSeq)
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}

	p := &Proxy{
		Agent:       c.name,
		Aid:         c.aid,
		ID:          c.id,
		State:       c.stateDir,
		launch:      launch,
		conf:        map[string]any{"harness": c.kind, "attach_dir": c.attachDir, "attach_cell": c.iid, "state_dir": c.stateDir},
		links:       map[string]*Link{},
		dialing:     map[string]bool{},
		routes:      map[string]*Route{},
		byName:      map[string]string{},
		homes:       map[string]string{},
		seenAnn:     NewOMap[string, bool](),
		outbox:      NewOMap[string, outboxEnt](),
		mirrors:     map[string]*Mirror{},
		windows:     map[winKey]*window{},
		flowsPolld:  -1e18,
		wildNotice:  map[wildKey]bool{},
		recCache:    map[string]recCached{},
		mirrorFail:  map[string][2]float64{},
		syncWanted:  make(chan struct{}, 1),
		meshNotice:  map[string]float64{},
		meshAids:    map[string]bool{},
		meshLinks:   map[*mesh.MeshLink]*Link{},
		cells:       map[string]*cellMem{},
		queues:      map[string][]*queueItem{},
		draining:    map[string]bool{},
		drainPace:   map[string]*Bucket{},
		drainWaits:  map[string]*drainSlot{},
		sentCopy:    NewOMap[string, *sentCopyEnt](),
		grantsPlans: NewOMap[string, *grantsPlan](),
		dstate:      NewOMap[string, *dstate](),
		unconfGone:  NewOMap[string, float64](),
		nativeIn:    NewOMap[string, *rcptEnt](),
		mdeliv:      map[int64]*mdeliv{},
		rcptKept:    map[string]bool{},
		nativeOut:   NewOMap[string, string](),
		senderPend:  NewOMap[string, senderPending](),
		swept:       NewOMap[string, sweptEnt](),
		seqHi:       -1,
		testMono:    c.clk.now,
	}
	p.away.Store(&awayTime{off: false, since: c.clk.now()})
	// High rate limits so 1,000 messages execute deterministically in seconds while exercising Bucket & drainPacing.
	p.rate = map[string]int{"burst": 1000, "per_min": 60000, "total_burst": 1000, "total_per_min": 60000}
	p.inbound = NewBucket(p.rate["total_burst"], p.rate["total_per_min"])
	p.dedup = NewDedup(p.State) // reloads dedup.log across restarts!
	p.flows = NewFlowSource(p, "", c.flows)
	p.mesh = &mesh.Mode{
		Host:   p,
		MeshID: "msh_churn1000",
		IID:    c.id,
		Ident:  &mesh.Identity{Aid: c.aid},
	}
	p.harnessOn.Store(true)

	switch c.kind {
	case AgyAttachHarness:
		if !restored {
			writeJSON(t, filepath.Join(c.attachDir, "sessions.json"), map[string]any{
				"v": 1, "seq": 2,
				"regs": []any{
					map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": c.convID, "seq": 1},
				},
			})
			writeJSON(t, filepath.Join(c.attachDir, "bindings.json"), map[string]any{
				"v": 1, "seq": 2,
				"sessions": map[string]any{
					c.convID: map[string]any{
						"seq": 2, "instance_id": c.iid, "cell": c.name,
						"harness": AgyAttachHarness, "mesh_name": "ChurnMesh",
						"comes_back_after_restart": true,
					},
				},
			})
		} else {
			// Post-restart state: newest registration in sessions.json is an UNRELATED chat (PreInvocation),
			// while restored.json carries the restored mark for c.convID with comes_back_after_restart=true!
			unrelatedConv := "99999999-ec0f-4ed5-943e-5b407f626099"
			writeJSON(t, filepath.Join(c.attachDir, "sessions.json"), map[string]any{
				"v": 1, "seq": 10,
				"regs": []any{
					map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": unrelatedConv, "seq": 10},
				},
			})
			writeJSON(t, filepath.Join(c.attachDir, agyRestoredFile), map[string]any{
				"v": 1,
				"marks": []any{
					map[string]any{
						"host_pid":    os.Getpid(),
						"proc_start":  start,
						"session_id":  c.convID,
						"instance_id": c.iid,
						"seq":         11,
						"reason":      "restart",
					},
				},
			})
		}
		ep := newAgyEndpoint(p, c.attachDir, c.iid, []string{
			"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242",
			"ANTIGRAVITY_CSRF_TOKEN=churn-csrf-token",
		})
		if c.agyRunner == nil {
			c.agyRunner = newChurnAgyRunner(ep.store)
		} else {
			c.agyRunner.mu.Lock()
			c.agyRunner.store = ep.store
			c.agyRunner.mu.Unlock()
		}
		ep.runner = c.agyRunner
		ep.binPath = "/fake/language_server"
		ep.verifyFn = func(path string) (*agyattach.TrustResult, error) {
			return &agyattach.TrustResult{
				Path:          path,
				Identity:      agyattach.FileIdentity{Volume: 1, IndexLow: 42, SizeLow: 1000},
				SignerSubject: "CN=Google LLC,O=Google LLC",
				IssuerCN:      agyattach.AllowedIssuingCAs[0],
			}, nil
		}
		if err := ep.start(); err != nil {
			t.Fatalf("agyEndpoint.start: %v", err)
		}
		p.agyAttachEP = ep
		c.agyEP = ep

	case AttachHarness:
		writeJSON(t, filepath.Join(c.attachDir, "sessions.json"), map[string]any{
			"v": 1, "seq": 2,
			"regs": []any{
				map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": "s1", "seq": 1},
			},
		})
		writeJSON(t, filepath.Join(c.attachDir, "bindings.json"), map[string]any{
			"v": 1, "seq": 2,
			"sessions": map[string]any{
				"s1": map[string]any{"seq": 2, "instance_id": c.iid, "mesh_name": "ChurnMesh"},
			},
		})
		ep := newAttachEndpoint(p, c.attachDir, c.iid)
		if err := ep.start(); err != nil {
			t.Fatalf("attachEndpoint.start: %v", err)
		}
		p.attachEP = ep
		p.sup = newSupervisor()
		p.testSpawnMirror = func(name, aid string) *Mirror {
			m := &Mirror{Aid: aid}
			p.mu.Lock()
			p.mirrors[name] = m
			p.mu.Unlock()
			return m
		}
		c.ccEP = ep
		c.startClaudeWatcher(t)

	case MCPAttachHarness:
		p.conf["harness_display"] = "opencode"
		ep, err := newMCPAttachEndpoint(p, c.attachDir, c.inboxDir, c.iid, "opencode")
		if err != nil {
			t.Fatalf("newMCPAttachEndpoint: %v", err)
		}
		if err := ep.start(); err != nil {
			t.Fatalf("mcpAttachEndpoint.start: %v", err)
		}
		p.mcpAttachEP = ep
		c.mcpEP = ep
		c.startMCPPoller()
	}

	c.mu.Lock()
	c.p = p
	c.mu.Unlock()
}

func (c *churnCell) startClaudeWatcher(t *testing.T) {
	t.Helper()
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(c.ccEP.port))
	if err != nil {
		t.Fatalf("dial /v1/watch: %v", err)
	}
	req := "GET /v1/watch HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer " + c.ccEP.token +
		"\r\nX-A4sx-Host: " + c.hostHdr + "\r\nX-A4sx-Watch-Origin: plugin\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		t.Fatalf("write /v1/watch: %v", err)
	}
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		conn.Close()
		t.Fatalf("/v1/watch status = %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			t.Fatalf("/v1/watch hdr: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	deadline := time.Now().Add(3 * time.Second)
	for c.ccEP.watcher("s1") == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if c.ccEP.watcher("s1") == nil {
		conn.Close()
		t.Fatal("claude-attach watcher did not register")
	}
	c.mu.Lock()
	c.ccWatch = conn
	c.mu.Unlock()

	go func() {
		sc := bufio.NewScanner(br)
		sc.Buffer(make([]byte, 65536), 1<<20)
		for sc.Scan() {
			var ev map[string]any
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				continue
			}
			if ev["type"] == "a4sx.peer_message" {
				if mid, ok := ev["msg_id"].(string); ok && mid != "" {
					c.mu.Lock()
					c.ccGot[mid]++
					c.mu.Unlock()
				}
			}
		}
	}()
}

func (c *churnCell) stopProxy() {
	c.mu.Lock()
	p := c.p
	agyEP := c.agyEP
	ccEP := c.ccEP
	ccWatch := c.ccWatch
	mcpEP := c.mcpEP
	mcpStop := c.mcpStop
	c.agyEP, c.ccEP, c.ccWatch, c.mcpEP, c.mcpStop = nil, nil, nil, nil, nil
	c.mu.Unlock()
	if mcpStop != nil {
		close(mcpStop)
	}

	if p != nil {
		p.mu.Lock()
		var links []*Link
		for _, l := range p.links {
			links = append(links, l)
		}
		p.mu.Unlock()
		for _, l := range links {
			l.Close()
		}
		if p.sup != nil {
			close(p.sup.jobs)
			p.sup = nil
		}
		if p.dedup != nil {
			p.dedup.Tick()
			p.dedup.mu.Lock()
			if p.dedup.fh != nil {
				_ = p.dedup.w.Flush()
				_ = p.dedup.fh.Sync()
				_ = p.dedup.fh.Close()
				p.dedup.fh = nil
			}
			p.dedup.mu.Unlock()
		}
	}
	if ccWatch != nil {
		_ = ccWatch.Close()
	}
	if agyEP != nil {
		agyEP.stop()
	}
	if ccEP != nil {
		ccEP.stop()
	}
	if mcpEP != nil {
		mcpEP.stop()
	}
}

func (c *churnCell) rememberPeer(peer *churnCell) {
	c.mu.Lock()
	p := c.p
	c.mu.Unlock()
	p.mu.Lock()
	p.homes[peer.name] = peer.id
	p.meshAids[peer.aid] = true
	p.cells[peer.name] = &cellMem{aid: peer.aid, meshID: "msh_churn1000", iid: peer.id, t: mono()}
	p.mu.Unlock()
}

func (c *churnCell) attachLink(peer *churnCell, conn net.Conn) {
	c.mu.Lock()
	p := c.p
	c.mu.Unlock()
	p.mu.Lock()
	p.homes[peer.name] = peer.id
	p.meshAids[peer.aid] = true
	p.cells[peer.name] = &cellMem{aid: peer.aid, meshID: "msh_churn1000", iid: peer.id, t: mono()}
	if old := p.links[peer.id]; old != nil {
		old.Close()
		delete(p.links, peer.id)
	}
	l := newLink(p, peer.id, conn, &RegEntry{Aid: peer.aid, Name: peer.name})
	p.links[peer.id] = l
	p.mu.Unlock()
	if p.harnessPresent() {
		p.announce(l, "announce")
	}
	p.replayRcpts(l)
	l.start()
}

func (c *churnCell) waitRoute(t *testing.T, peerName string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		p := c.p
		c.mu.Unlock()
		p.mu.Lock()
		aid, ok := p.byName[peerName]
		rt := p.routes[aid]
		ready := ok && rt != nil && rt.Link != nil && rt.Link.Alive()
		p.mu.Unlock()
		if ready {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s never got live route to %s", c.name, peerName)
}

func (c *churnCell) waitLinkDown(t *testing.T, peerID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		p := c.p
		c.mu.Unlock()
		p.mu.Lock()
		l := p.links[peerID]
		down := l == nil || !l.Alive()
		p.mu.Unlock()
		if down {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s link to %s never went down", c.name, peerID)
}

func (c *churnCell) deliveredCount(mid string) int {
	switch c.kind {
	case AgyAttachHarness:
		if c.agyRunner == nil {
			return 0
		}
		return c.agyRunner.count(mid)
	case AttachHarness:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.ccGot[mid]
	case MCPAttachHarness:
		c.pollMCPInboxOnce()
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.mcpGot[mid]
	}
	return 0
}

func (c *churnCell) startMCPPoller() {
	stop := make(chan struct{})
	c.mu.Lock()
	c.mcpStop = stop
	c.mu.Unlock()
	go func() {
		tk := time.NewTicker(15 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				c.pollMCPInboxOnce()
			}
		}
	}()
}

func (c *churnCell) pollMCPInboxOnce() {
	c.mcpPollMu.Lock()
	defer c.mcpPollMu.Unlock()
	c.mu.Lock()
	ep := c.mcpEP
	c.mu.Unlock()
	if ep == nil {
		return
	}
	msgs, _, err := ep.inbox.List(true, MCPInboxMaxMessages)
	if err != nil {
		return
	}
	for _, sm := range msgs {
		if _, err := ep.inbox.Read(sm.MsgID); err != nil {
			continue
		}
		_ = ep.inbox.Ack(sm.MsgID)
		c.mu.Lock()
		c.mcpGot[sm.MsgID]++
		c.mu.Unlock()
	}
}

func (c *churnCell) drainAll(t *testing.T, peerNames ...string) {
	t.Helper()
	c.mu.Lock()
	p := c.p
	c.mu.Unlock()
	for step := 0; step < 80; step++ {
		c.clk.step(35.0)
		for _, name := range p.queueDue() {
			p.drainQueue(name)
		}
		p.mu.Lock()
		rem := 0
		for _, pn := range peerNames {
			rem += len(p.queues[pn])
		}
		draining := false
		for _, pn := range peerNames {
			if p.draining[pn] {
				draining = true
			}
		}
		p.mu.Unlock()
		if rem == 0 && !draining {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// senderNotifiedFailure inspects the sender's proxy.log for an explicit failure/offline/lost/expired
// outcome for msgID.
func (c *churnCell) senderNotifiedFailure(mid string) (bool, string) {
	raw, err := os.ReadFile(filepath.Join(c.stateDir, "proxy.log"))
	if err != nil {
		return false, ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, mid) {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev["ev"] == "outcome" && ev["dir"] == "out" && ev["msg_id"] == mid {
			st, _ := ev["status"].(string)
			rsn, _ := ev["reason"].(string)
			switch st {
			case "refused", "lost", "expired", "dropped", "denied", "unconfirmed", "untracked":
				return true, st + "/" + rsn
			}
		}
	}
	return false, ""
}

// TestChurn1000 is the Goal 1 ("Nothing gets lost") 1,000-message churn & fault-injection suite:
// 3 real Go mesh proxies (agy-attach, claude-attach, mcp-attach/opencode) connected over a
// fault-injecting local TCP relay proxy, sending 1,000 numbered messages while injecting:
//  1. Real TCP connection cuts / relay drops (link_down + sweepLink) & reconnects,
//  2. Wire-level duplicate replays (must be deduplicated by dedup.go, including across restarts),
//  3. Receiver proxy kill + restart mid-flight (with restored.json / PreInvocation sessions.json + dedup.log reload),
//  4. Bursts of >16 messages while receiver is offline/restarting (queue + explicit queue_full notices),
//  5. Simulated full-disk / read-only store write failure on agy-attach (never silently reported delivered!).
//
// Invariant: EVERY SINGLE ONE of the 1,000 messages either arrives EXACTLY ONCE (dups==0)
// OR its sender receives an explicit failure/offline/lost/expired notice (silent_loss==0).
func TestChurn1000(t *testing.T) {
	prevAck := deliveryDrainAck
	deliveryDrainAck = 2 * time.Second
	t.Cleanup(func() { deliveryDrainAck = prevAck })

	aidAgy := "I" + strings.Repeat("A", 43)
	aidCC := "I" + strings.Repeat("C", 43)
	aidMCP := "I" + strings.Repeat("M", 43)

	allFlows := []any{
		map[string]any{"from_aid": aidAgy, "to_aid": aidCC, "direction": "both"},
		map[string]any{"from_aid": aidCC, "to_aid": aidMCP, "direction": "both"},
		map[string]any{"from_aid": aidMCP, "to_aid": aidAgy, "direction": "both"},
	}

	agy := newChurnCell(t, "agy-cell", aidAgy, "p-agycell0001", "ins_ChurnAgy01", AgyAttachHarness, allFlows)
	cc := newChurnCell(t, "claude-cell", aidCC, "p-cccell00001", "ins_ChurnCC001", AttachHarness, allFlows)
	mcp := newChurnCell(t, "mcp-cell", aidMCP, "p-mcpcell0001", "ins_ChurnMCP01", MCPAttachHarness, allFlows)
	cells := []*churnCell{agy, cc, mcp}
	t.Cleanup(func() {
		for _, c := range cells {
			c.stopProxy()
		}
	})

	relay := newFaultTCPRelay()
	t.Cleanup(relay.CutAll)

	connectAll := func() {
		relay.Connect(t, agy, cc)
		relay.Connect(t, cc, mcp)
		relay.Connect(t, mcp, agy)
		agy.waitRoute(t, cc.name)
		agy.waitRoute(t, mcp.name)
		cc.waitRoute(t, agy.name)
		cc.waitRoute(t, mcp.name)
		mcp.waitRoute(t, agy.name)
		mcp.waitRoute(t, cc.name)
	}
	connectAll()

	type sentRec struct {
		mid  string
		from *churnCell
		to   *churnCell
		body string
	}
	var sent []sentRec
	var seq atomic.Int64

	sendMsg := func(from, to *churnCell, tag string) sentRec {
		n := seq.Add(1)
		mid := fmt.Sprintf("01CHURN%04d.L1", n)
		body := fmt.Sprintf("churn-msg-%04d-%s", n, tag)
		rec := sentRec{mid: mid, from: from, to: to, body: body}
		sent = append(sent, rec)
		if to == mcp {
			// Keep the live MCP consumer caught up during tight send loops so
			// delivery under -race / GOMAXPROCS=2 does not outrun the 15ms ticker
			// and spuriously overflow MCPInboxMaxPerSender (16).
			mcp.pollMCPInboxOnce()
		}
		from.mu.Lock()
		p := from.p
		from.mu.Unlock()
		p.sendOut(to.name, body, mid)
		return rec
	}

	waitAllInFlightSettled := func(timeout time.Duration) {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			pending := 0
			for _, c := range cells {
				c.mu.Lock()
				p := c.p
				c.mu.Unlock()
				p.mu.Lock()
				p.dstate.Each(func(_ string, st *dstate) {
					if st.state == "sent" {
						pending++
					}
				})
				for _, q := range p.queues {
					pending += len(q)
				}
				p.mu.Unlock()
			}
			if agy.agyEP != nil && agy.agyEP.store != nil {
				if unann, err := agy.agyEP.store.UnannouncedUnread(); err == nil {
					pending += len(unann)
				}
			}
			if pending == 0 {
				return
			}
			for _, c := range cells {
				c.drainAll(t, agy.name, cc.name, mcp.name)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	pairs := [][2]*churnCell{
		{agy, cc}, {cc, mcp}, {mcp, agy},
		{agy, mcp}, {mcp, cc}, {cc, agy},
	}

	// =========================================================================
	// PHASE A (msgs 1..300): Steady traffic + mid-flight TCP connection cuts /
	// relay drops + reconnect + wire-level duplicate replay.
	// =========================================================================
	var replayCandidates []sentRec
	for i := 0; i < 300; i++ {
		pr := pairs[i%len(pairs)]
		rec := sendMsg(pr[0], pr[1], "phaseA")
		if i < 6 {
			replayCandidates = append(replayCandidates, rec)
		}
		// Let most of the batch deliver, leaving ~3 messages actively in-flight right when the TCP cut hits!
		if i == 77 || i == 157 || i == 237 {
			waitAllInFlightSettled(5 * time.Second)
		}
		if i == 80 {
			relay.Cut(agy.name, cc.name)
			agy.waitLinkDown(t, cc.id)
			cc.waitLinkDown(t, agy.id)
			relay.Connect(t, agy, cc)
			agy.waitRoute(t, cc.name)
			cc.waitRoute(t, agy.name)
		} else if i == 160 {
			relay.Cut(cc.name, mcp.name)
			cc.waitLinkDown(t, mcp.id)
			mcp.waitLinkDown(t, cc.id)
			relay.Connect(t, cc, mcp)
			cc.waitRoute(t, mcp.name)
			mcp.waitRoute(t, cc.name)
		} else if i == 240 {
			relay.CutAll()
			for _, c := range cells {
				for _, o := range cells {
					if c != o {
						c.waitLinkDown(t, o.id)
					}
				}
			}
			connectAll()
		}
	}
	waitAllInFlightSettled(10 * time.Second)

	// Inject wire-level duplicate replays for already-delivered messages over live TCP links.
	for _, rc := range replayCandidates {
		rc.from.mu.Lock()
		fp := rc.from.p
		rc.from.mu.Unlock()
		fp.mu.Lock()
		l := fp.links[rc.to.id]
		fp.mu.Unlock()
		if l != nil && l.Alive() {
			frame := pyjson.Obj{
				{"v", V}, {"op", "msg"}, {"msg_id", rc.mid}, {"origin_proxy", rc.from.id}, {"delivery", "any"},
				{"to", pyjson.Obj{{"aid", rc.to.aid}, {"slot", "s1"}, {"launch", "L1"}, {"name", rc.to.name}}},
				{"from", pyjson.Obj{{"aid", rc.from.aid}, {"slot", "s1"}, {"launch", fp.launch}, {"name", rc.from.name}}},
				{"seq", fp.NextSeq()}, {"epoch", 1}, {"ts", nowMs()}, {"grant_ref", "static"}, {"in_reply_to", nil},
				{"perm", "prompting"}, {"body", rc.body}, {"sig", ""}, {"rcpt", true},
				{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{rc.from.id}}}},
			}
			l.Send(frame)
		}
	}
	time.Sleep(80 * time.Millisecond)

	// =========================================================================
	// PHASE B (msgs 301..550): Kill agy-cell proxy mid-flight, send bursts of
	// 24 messages (>16 queue cap) from claude-cell + 24 from mcp-cell while
	// agy-cell is offline/restarting, then restart agy-cell with restored.json
	// (PreInvocation unrelated newer chat + restored mark) & reloaded dedup.log!
	// =========================================================================
	preRestartAgyMids := []sentRec{}
	for _, rc := range sent {
		if rc.to == agy && agy.deliveredCount(rc.mid) == 1 && len(preRestartAgyMids) < 3 {
			preRestartAgyMids = append(preRestartAgyMids, rc)
		}
	}

	relay.Cut(agy.name, cc.name)
	relay.Cut(agy.name, mcp.name)
	agy.stopProxy()
	cc.waitLinkDown(t, agy.id)
	mcp.waitLinkDown(t, agy.id)

	// Burst of 24 (>16) messages from claude-cell -> agy-cell while agy-cell is dead:
	// First 16 queue offline; messages 17..24 overflow queue_max=16 with explicit queue_full notice!
	for i := 0; i < 24; i++ {
		sendMsg(cc, agy, "burst-cc-to-dead-agy")
	}
	// Burst of 24 (>16) messages from mcp-cell -> agy-cell while agy-cell is dead:
	for i := 0; i < 24; i++ {
		sendMsg(mcp, agy, "burst-mcp-to-dead-agy")
	}
	// Traffic between live claude-cell <-> mcp-cell continues uninterrupted (52 msgs)
	for i := 0; i < 52; i++ {
		if i%2 == 0 {
			sendMsg(cc, mcp, "phaseB-live")
		} else {
			sendMsg(mcp, cc, "phaseB-live")
		}
	}

	// Restart agy-cell with restored.json + PreInvocation unrelated newer chat + reloaded dedup.log!
	agy.startProxy(t, true)
	agy.rememberPeer(cc)
	agy.rememberPeer(mcp)
	relay.Connect(t, agy, cc)
	relay.Connect(t, mcp, agy)
	agy.waitRoute(t, cc.name)
	agy.waitRoute(t, mcp.name)
	cc.waitRoute(t, agy.name)
	mcp.waitRoute(t, agy.name)

	waitAllInFlightSettled(10 * time.Second)

	// Verify pre-restart msg_id replayed after restart is STILL deduplicated by reloaded dedup.log!
	for _, rc := range preRestartAgyMids {
		rc.from.mu.Lock()
		fp := rc.from.p
		rc.from.mu.Unlock()
		fp.mu.Lock()
		l := fp.links[agy.id]
		fp.mu.Unlock()
		if l != nil && l.Alive() {
			frame := pyjson.Obj{
				{"v", V}, {"op", "msg"}, {"msg_id", rc.mid}, {"origin_proxy", rc.from.id}, {"delivery", "any"},
				{"to", pyjson.Obj{{"aid", agy.aid}, {"slot", "s1"}, {"launch", agy.p.launch}, {"name", agy.name}}},
				{"from", pyjson.Obj{{"aid", rc.from.aid}, {"slot", "s1"}, {"launch", fp.launch}, {"name", rc.from.name}}},
				{"seq", fp.NextSeq()}, {"epoch", 1}, {"ts", nowMs()}, {"grant_ref", "static"}, {"in_reply_to", nil},
				{"perm", "prompting"}, {"body", rc.body}, {"sig", ""}, {"rcpt", true},
				{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{rc.from.id}}}},
			}
			l.Send(frame)
		}
	}

	// Send 150 more messages across all 3 cells post-restart (up to 550 total)
	for i := 0; i < 150; i++ {
		pr := pairs[i%len(pairs)]
		sendMsg(pr[0], pr[1], "phaseB-post-restart")
	}
	waitAllInFlightSettled(10 * time.Second)

	// Verify restored.json routed post-restart deliveries to the restored conversation, NEVER the unrelated chat!
	if got := agy.agyRunner.convCount("99999999-ec0f-4ed5-943e-5b407f626099"); got != 0 {
		t.Fatalf("post-restart agy-attach leaked %d deliveries to unrelated PreInvocation chat", got)
	}
	if got := agy.agyRunner.convCount(agy.convID); got == 0 {
		t.Fatalf("post-restart agy-attach delivered 0 messages to restored conversation %s", agy.convID)
	}

	// =========================================================================
	// PHASE C (msgs 551..800): Offline burst >16 to mcp-cell + TCP churn on
	// claude-cell + steady cross-cell traffic.
	// =========================================================================
	relay.Cut(mcp.name, agy.name)
	relay.Cut(mcp.name, cc.name)
	agy.waitLinkDown(t, mcp.id)
	cc.waitLinkDown(t, mcp.id)
	mcp.waitLinkDown(t, agy.id)
	mcp.waitLinkDown(t, cc.id)

	// Burst of 22 (>16) messages to offline mcp-cell from agy-cell
	for i := 0; i < 22; i++ {
		sendMsg(agy, mcp, "burst-agy-to-offline-mcp")
	}
	relay.Connect(t, mcp, agy)
	relay.Connect(t, cc, mcp)
	mcp.waitRoute(t, agy.name)
	mcp.waitRoute(t, cc.name)
	agy.waitRoute(t, mcp.name)
	cc.waitRoute(t, mcp.name)
	waitAllInFlightSettled(10 * time.Second)

	// 228 more messages with another mid-flight TCP cut on claude-cell (up to 800 total)
	for i := 0; i < 228; i++ {
		pr := pairs[i%len(pairs)]
		sendMsg(pr[0], pr[1], "phaseC")
		if i == 107 {
			waitAllInFlightSettled(5 * time.Second)
		}
		if i == 110 {
			relay.Cut(cc.name, agy.name)
			relay.Cut(cc.name, mcp.name)
			cc.waitLinkDown(t, agy.id)
			cc.waitLinkDown(t, mcp.id)
			agy.waitLinkDown(t, cc.id)
			mcp.waitLinkDown(t, cc.id)
			relay.Connect(t, agy, cc)
			relay.Connect(t, cc, mcp)
			cc.waitRoute(t, agy.name)
			cc.waitRoute(t, mcp.name)
			agy.waitRoute(t, cc.name)
			mcp.waitRoute(t, cc.name)
		}
	}
	waitAllInFlightSettled(10 * time.Second)

	// =========================================================================
	// PHASE D (msgs 801..1000): Simulated full-disk / read-only store write
	// failure on agy-cell (must NEVER silently report delivered!), then restore
	// write permissions and complete all 1,000 messages.
	// =========================================================================
	if os.Getuid() != 0 {
		agyStorePath := agy.agyEP.store.Path()
		agyStoreDir := filepath.Dir(agyStorePath)
		if err := os.Chmod(agyStorePath, 0o400); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("chmod agy store file: %v", err)
		}
		if err := os.Chmod(agyStoreDir, 0o500); err != nil {
			t.Fatalf("chmod agy store dir: %v", err)
		}

		// 1) Direct send while agy-cell store is read-only -> agy-cell MUST NOT silently report delivered!
		//    Instead, agy-cell returns nack(offline, not_ready) and sender gets explicit refused/offline notice!
		roFailRec := sendMsg(cc, agy, "diskfull-persist")
		// Told at once, or after QueuedNoticeHoldS when the message had to wait for its link first.
		deadline := time.Now().Add((2*QueuedNoticeHoldS + 5) * time.Second)
		notifiedRO := false
		notifiedWhy := ""
		for time.Now().Before(deadline) {
			if ok, why := cc.senderNotifiedFailure(roFailRec.mid); ok {
				notifiedRO, notifiedWhy = true, why
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if agy.deliveredCount(roFailRec.mid) != 0 {
			t.Fatalf("message %s was silently reported delivered despite read-only agy store!", roFailRec.mid)
		}
		if !notifiedRO {
			t.Fatalf("sender was NOT notified when agy store write failed for %s", roFailRec.mid)
		}
		t.Logf("verified explicit sender notice on full-disk/RO store failure (%s): %s", roFailRec.mid, notifiedWhy)

		// 2) Queued message drained while store is read-only -> drainQueue gets nack(offline, not_ready) and
		//    requeues it; once store permissions recover, retry delivers it EXACTLY ONCE!
		n := seq.Add(1)
		roRecoverMid := fmt.Sprintf("01CHURN%04d.L1", n)
		roRecoverBody := fmt.Sprintf("churn-msg-%04d-diskfull-recover", n)
		roRecoverRec := sentRec{mid: roRecoverMid, from: mcp, to: agy, body: roRecoverBody}
		sent = append(sent, roRecoverRec)
		mcp.p.queueOffline(agy.name, agy.aid, roRecoverBody, roRecoverMid, 0, 0, "", true, false, 0, 0)
		// Attempt drain while store is still read-only -> must fail & stay queued (0 deliveries)
		mcp.clk.step(35.0)
		for _, name := range mcp.p.queueDue() {
			mcp.p.drainQueue(name)
		}
		if agy.deliveredCount(roRecoverRec.mid) != 0 {
			t.Fatalf("message %s delivered while store was still read-only", roRecoverRec.mid)
		}

		// Restore write permissions on agy-cell store -> retry delivers EXACTLY ONCE!
		if err := os.Chmod(agyStoreDir, 0o700); err != nil {
			t.Fatalf("restore agy store dir: %v", err)
		}
		_ = os.Chmod(agyStorePath, 0o600)
		waitAllInFlightSettled(5 * time.Second)
		if got := agy.deliveredCount(roRecoverRec.mid); got != 1 {
			t.Fatalf("message %s after store recovery: delivered %d times, want 1", roRecoverRec.mid, got)
		}
	}

	// Send remaining messages to reach EXACTLY 1,000 sent messages
	for len(sent) < 1000 {
		pr := pairs[len(sent)%len(pairs)]
		sendMsg(pr[0], pr[1], "phaseD-tail")
	}
	waitAllInFlightSettled(15 * time.Second)

	// =========================================================================
	// EXACT 1,000-MESSAGE ACCOUNTING
	// =========================================================================
	if len(sent) != 1000 {
		t.Fatalf("sent = %d, want 1000", len(sent))
	}

	var (
		arrivedOnce       int
		inStoreUnread     int
		unannouncedUnread int
		duplicates        int
		senderNotified    int
		silentLoss        int
		lossDetails       []string
		unannDetails      []string
		notifyReasons     = map[string]int{}
	)
	for _, rc := range sent {
		cnt := rc.to.deliveredCount(rc.mid)
		switch {
		case cnt == 1:
			arrivedOnce++
		case cnt > 1:
			duplicates += cnt - 1
			t.Errorf("DUPLICATE delivery: %s (%s->%s) arrived %d times", rc.mid, rc.from.name, rc.to.name, cnt)
		default:
			if rc.to == agy && agy.agyEP != nil && agy.agyEP.store != nil {
				if m, err := agy.agyEP.store.ReadMessage(rc.mid); err == nil && !m.Read {
					inStoreUnread++
					if !m.IsAnnounced() {
						unannouncedUnread++
						if len(unannDetails) < 10 {
							unannDetails = append(unannDetails, fmt.Sprintf("%s (%s->%s)", rc.mid, rc.from.name, rc.to.name))
						}
					}
					continue
				}
			}
			if notified, why := rc.from.senderNotifiedFailure(rc.mid); notified {
				senderNotified++
				notifyReasons[rc.from.name+"->"+rc.to.name+":"+why]++
			} else {
				silentLoss++
				if len(lossDetails) < 10 {
					lossDetails = append(lossDetails, fmt.Sprintf("%s (%s->%s)", rc.mid, rc.from.name, rc.to.name))
				}
			}
		}
	}

	if agy.agyEP != nil && agy.agyEP.store != nil {
		if rem, err := agy.agyEP.store.UnannouncedUnread(); err == nil && len(rem) > 0 {
			for _, m := range rem {
				unannouncedUnread++
				if len(unannDetails) < 10 {
					unannDetails = append(unannDetails, fmt.Sprintf("%s (from=%s)", m.MsgID, m.From))
				}
			}
		}
	}

	t.Logf("GOAL1_1000MSG_ACCOUNTING: sent=%d arrived_once=%d in_store_unread=%d unannounced_unread=%d duplicates=%d sender_notified=%d silent_loss=%d reasons=%v",
		len(sent), arrivedOnce, inStoreUnread, unannouncedUnread, duplicates, senderNotified, silentLoss, notifyReasons)

	if duplicates != 0 {
		t.Fatalf("duplicates = %d, want 0", duplicates)
	}
	if unannouncedUnread != 0 {
		t.Fatalf("unannounced_unread = %d, want 0 (first examples: %v)", unannouncedUnread, unannDetails)
	}
	if silentLoss != 0 {
		t.Fatalf("silent_loss = %d, want 0 (first examples: %v)", silentLoss, lossDetails)
	}
	if arrivedOnce+inStoreUnread+senderNotified != 1000 {
		t.Fatalf("accounting mismatch: arrived_once(%d) + in_store_unread(%d) + sender_notified(%d) != 1000", arrivedOnce, inStoreUnread, senderNotified)
	}
	if arrivedOnce+inStoreUnread < 900 {
		t.Fatalf("expected at least 900 messages delivered or stored unread, got %d", arrivedOnce+inStoreUnread)
	}
}
