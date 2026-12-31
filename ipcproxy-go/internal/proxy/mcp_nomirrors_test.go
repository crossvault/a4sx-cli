package proxy

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	nmSelfAid  = "IMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM"
	nmBobAid   = "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	nmBobAid2  = "IBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB2"
	nmCarolAid = "ICCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	nmDaveAid  = "IDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
)

func TestUsesMirrorsPredicate(t *testing.T) {
	var nilProxy *Proxy
	if !nilProxy.usesMirrors() {
		t.Fatalf("nil proxy should default to usesMirrors()==true")
	}
	cases := []struct {
		name string
		conf map[string]any
		want bool
	}{
		{"nil conf", nil, true},
		{"default empty", map[string]any{}, true},
		{"claude", map[string]any{"harness": "claude"}, true},
		{"claude-attach", map[string]any{"harness": AttachHarness}, true},
		{"grok", map[string]any{"harness": "grok"}, true},
		{"codex", map[string]any{"harness": "codex"}, true},
		{"agy", map[string]any{"harness": "agy"}, true},
		{"claude-stream", map[string]any{"harness": "claude-stream"}, true},
		{"opencode", map[string]any{"harness": "opencode"}, true},
		{"mcp-attach", map[string]any{"harness": MCPAttachHarness}, false},
		{"mcp_attach alias", map[string]any{"harness": "mcp_attach"}, false},
		{"agy-attach", map[string]any{"harness": AgyAttachHarness}, false},
	}
	for _, tc := range cases {
		p := &Proxy{conf: tc.conf}
		if got := p.usesMirrors(); got != tc.want {
			t.Errorf("%s: usesMirrors() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func writeFlowsJSON(t *testing.T, path string, flows []map[string]any, denies []map[string]any) {
	t.Helper()
	if flows == nil {
		flows = []map[string]any{}
	}
	if denies == nil {
		denies = []map[string]any{}
	}
	doc := map[string]any{
		"version": 1,
		"flows":   flows,
		"denies":  denies,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pf.Replace(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func attachMCPPeerRoute(p *Proxy, peerProxy, peerName, peerAid string) *Link {
	l := makeWireTestLink(p, peerProxy)
	p.mu.Lock()
	p.homes[peerName] = peerProxy
	p.links[peerProxy] = l
	p.routes[peerAid] = &Route{
		Name:   peerName,
		Origin: peerProxy,
		Link:   l,
		Slots:  map[string]Slot{"s1": {Launch: "Lpeer", Seq: 1, Epoch: 1}},
		Caps:   map[string]bool{"rcpt": true},
	}
	p.byName[peerName] = peerAid
	p.mu.Unlock()
	return l
}

func newFullMCPFixture(t *testing.T, display string, flowsPath string) (*mcpFixture, *atomic.Int64) {
	t.Helper()
	f := newMCPFixture(t, display)
	var spawns atomic.Int64
	f.p.ID = "p-mcp-test"
	f.p.Aid = nmSelfAid
	f.p.launch = "Lmcp1"
	f.p.senderChk = true
	f.p.rate = RateConf(nil)
	f.p.inbound = NewBucket(100, 100)
	f.p.homes = map[string]string{}
	f.p.dedup = NewDedup(f.p.State)
	f.p.mirrorFail = map[string][2]float64{}
	f.p.meshNotice = map[string]float64{}
	f.p.meshAids = map[string]bool{}
	f.p.wildNotice = map[wildKey]bool{}
	f.p.drainPace, f.p.drainWaits = map[string]*Bucket{}, map[string]*drainSlot{}
	f.p.grantsPlans = NewOMap[string, *grantsPlan]()
	f.p.syncWanted = make(chan struct{}, 1)
	f.p.sup = newSupervisor()
	f.p.harnessOn.Store(true)
	f.p.flows = NewFlowSource(f.p, flowsPath, nil)
	f.p.testSpawnMirror = func(name, aid string) *Mirror {
		spawns.Add(1)
		t.Errorf("mcp-attach spawned mirror for %q (%s)", name, aid)
		return nil
	}
	return f, &spawns
}

func TestMCPAttachSpawnsZeroMirrorsAcrossLifecycle(t *testing.T) {
	dir := t.TempDir()
	flowsPath := filepath.Join(dir, "flows.json")
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
	}, nil)

	f, spawns := newFullMCPFixture(t, "claude-desktop", flowsPath)
	p := f.p

	// 1. Startup: bindNoteSock, initial CheckFlows, SyncMirrors -> 0 mirrors, no noteSock.
	p.bindNoteSock()
	if p.noteSock != "" {
		t.Fatalf("mcp-attach bound noteSock = %q, want empty", p.noteSock)
	}
	p.CheckFlows()
	p.SyncMirrors()
	if spawns.Load() != 0 {
		t.Fatalf("startup spawned %d mirrors, want 0", spawns.Load())
	}

	// 2. Peer updates: live route + remembered offline cell -> SyncMirrors spawns 0, /v1/peers lists bob.
	bobLink := attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
	p.mu.Lock()
	p.cells["carol"] = &cellMem{aid: nmCarolAid, iid: "ins_Carol01", t: mono()}
	p.mu.Unlock()
	p.SyncMirrors()
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("peer update spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}
	code, m, raw := f.req(t, http.MethodGet, "/v1/peers", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/peers = %d (%s)", code, raw)
	}
	peers, _ := m["peers"].([]any)
	if len(peers) != 1 || peers[0] != "bob" {
		t.Fatalf("GET /v1/peers = %v, want [bob]", peers)
	}

	// 3. Direct EnsureMirror / ensureMirror / spawnMirror / DropMirror are strict no-ops.
	if got := p.EnsureMirror("bob"); got != nil {
		t.Fatalf("EnsureMirror returned %v, want nil", got)
	}
	if got := p.ensureMirror("bob"); got != nil {
		t.Fatalf("ensureMirror returned %v, want nil", got)
	}
	if got := p.spawnMirror("bob", nmBobAid); got != nil {
		t.Fatalf("spawnMirror returned %v, want nil", got)
	}
	p.DropMirror("bob")

	// 4. Inbound wire message onMsg delivers into durable MCPInbox with 0 mirrors and sends rcpt inbox.
	inFrame := map[string]any{
		"v": V, "op": "msg", "msg_id": "01MCPIN001.L1", "origin_proxy": "p-bob", "rcpt": true,
		"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
		"from": map[string]any{"aid": nmBobAid, "name": "bob"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "hello over mcp without mirrors",
	}
	p.onMsg(bobLink, inFrame, &msgMarks{})
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("inbound onMsg spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}
	frames := drainWireFrames(bobLink)
	if len(frames) != 1 || frames[0]["op"] != "rcpt" || frames[0]["status"] != "inbox" {
		t.Fatalf("inbound onMsg wire frames = %v, want rcpt inbox", frames)
	}
	code, m, raw = f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/inbox = %d (%s)", code, raw)
	}
	msgs, _ := m["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["msg_id"] != "01MCPIN001.L1" {
		t.Fatalf("GET /v1/inbox = %v, want 01MCPIN001.L1", msgs)
	}

	// 5. HostHold release delivers without spawning a mirror.
	hh := &HostHold{p: p, held: NewOMap[string, *held](), closed: true}
	x := &held{
		id: "h_mcp1", mid: "01MCPHOLD1.L1", name: "bob", label: "bob (unverified)",
		mode: "prompting", text: harness.RelayFirst + "bob]\nheld body\n" + harness.RelayLast + "m1]",
		nid: "nid-mcp-1", link: bobLink, fr: inFrame,
		ent:   &rcptEnt{mid: "01MCPHOLD1.L1", link: bobLink, name: "bob", t: mono(), said: map[string]bool{}},
		until: mono() + 60,
	}
	hh.held.Set(x.id, x)
	if rc := hh.deliver(x.id); rc != "" {
		t.Fatalf("HostHold.deliver = %q, want empty", rc)
	}
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("HostHold.deliver spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}

	// 6. Grant widening + block/deny reload: widening notice flushes without mirrors, 0 spawns.
	attachMCPPeerRoute(p, "p-carol", "carol", nmCarolAid)
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, nil)
	p.CheckFlows()
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("grant widening spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}
	code, st, raw := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/status = %d (%s)", code, raw)
	}
	notices, _ := st["notices"].([]any)
	if len(notices) == 0 {
		t.Fatalf("expected widening notice in /v1/status without mirrors, got %v", st)
	}

	// Verify proxy.log contains zero mirror lifecycle events.
	logBytes, err := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	if err != nil {
		t.Fatalf("read proxy.log: %v", err)
	}
	logText := string(logBytes)
	for _, forbidden := range []string{`"mirror_up"`, `"mirror_error"`, `"mirror_backoff"`, `"mirror_down"`} {
		if strings.Contains(logText, forbidden) {
			t.Fatalf("proxy.log unexpectedly logged %s:\n%s", forbidden, logText)
		}
	}
}

func TestAgyAttachSpawnsZeroMirrors(t *testing.T) {
	f := newAgyFixture(t, true)
	p := f.p
	var spawns atomic.Int64
	p.Aid = nmSelfAid
	p.senderChk = true
	p.rate = RateConf(nil)
	p.inbound = NewBucket(100, 100)
	p.homes = map[string]string{}
	p.routes = map[string]*Route{}
	p.windows = map[winKey]*window{}
	p.dedup = NewDedup(p.State)
	p.mirrorFail = map[string][2]float64{}
	p.sup = newSupervisor()
	p.testSpawnMirror = func(name, aid string) *Mirror {
		spawns.Add(1)
		t.Errorf("agy-attach spawned mirror for %q (%s)", name, aid)
		return nil
	}
	bobLink := attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
	p.flows = NewFlowSource(p, "", []any{map[string]any{"from": "bob", "to": p.Agent, "direction": "both"}})

	p.bindNoteSock()
	p.SyncMirrors()
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("agy-attach SyncMirrors spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}

	// Inbound delivery succeeds on agy-attach with empty p.mirrors (no fake mirror needed!).
	fr := map[string]any{
		"v": V, "op": "msg", "msg_id": "01AGYNOMIR1.L1", "origin_proxy": "p-bob", "rcpt": true,
		"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
		"from": map[string]any{"aid": nmBobAid, "name": "bob"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "hello agy without mirrors",
	}
	p.onMsg(bobLink, fr, &msgMarks{})
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("agy-attach onMsg spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}
	frames := drainWireFrames(bobLink)
	if len(frames) != 1 || frames[0]["op"] != "rcpt" || frames[0]["status"] != "inbox" {
		t.Fatalf("agy-attach wire frames = %v, want rcpt inbox", frames)
	}
}

func newPipeBackedFakeMirror(t *testing.T, p *Proxy, name, aid string, dropped *atomic.Int64) *Mirror {
	t.Helper()
	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	m := &Mirror{
		ctl:  ctlW,
		Sock: "/fake-mirror/" + name + "-" + aid[len(aid)-4:],
		Pid:  10000,
		Aid:  aid,
		dead: make(chan struct{}),
	}
	p.mu.Lock()
	delete(p.mirrorFail, name)
	p.mirrors[name] = m
	p.mu.Unlock()
	go func() {
		buf := make([]byte, 16)
		for {
			if _, rerr := ctlR.Read(buf); rerr != nil {
				break
			}
		}
		_ = ctlR.Close()
		m.markDead()
		dropped.Add(1)
	}()
	return m
}

func TestClaudeAttachStillSpawnsAndReconcilesMirrors(t *testing.T) {
	dir := t.TempDir()
	flowsPath := filepath.Join(dir, "flows.json")
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, nil)

	var spawnCount, dropCount atomic.Int64
	var spawnMu sync.Mutex
	spawned := map[string][]string{}

	p := &Proxy{
		ID:         "p-cc-attach",
		Agent:      "cc-cell",
		Aid:        nmSelfAid,
		State:      dir,
		launch:     "Lcc1",
		conf:       map[string]any{"harness": AttachHarness, "state_dir": dir},
		senderChk:  true,
		links:      map[string]*Link{},
		routes:     map[string]*Route{},
		byName:     map[string]string{},
		mirrors:    map[string]*Mirror{},
		mirrorFail: map[string][2]float64{},
		windows:    map[winKey]*window{},
		homes:      map[string]string{},
		cells:      map[string]*cellMem{},
		wildNotice: map[wildKey]bool{},
		nativeIn:   NewOMap[string, *rcptEnt](),
		mdeliv:     map[int64]*mdeliv{},
		rcptKept:   map[string]bool{},
		syncWanted: make(chan struct{}, 1),
		sup:        newSupervisor(),
	}
	p.flows = NewFlowSource(p, flowsPath, nil)
	p.testSpawnMirror = func(name, aid string) *Mirror {
		spawnCount.Add(1)
		spawnMu.Lock()
		spawned[name] = append(spawned[name], aid)
		spawnMu.Unlock()
		return newPipeBackedFakeMirror(t, p, name, aid, &dropCount)
	}
	t.Cleanup(func() {
		p.mu.Lock()
		names := make([]string, 0, len(p.mirrors))
		for n := range p.mirrors {
			names = append(names, n)
		}
		p.mu.Unlock()
		for _, n := range names {
			p.dropMirror(n)
		}
	})

	attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
	attachMCPPeerRoute(p, "p-carol", "carol", nmCarolAid)
	attachMCPPeerRoute(p, "p-dave", "dave", nmDaveAid) // no flow -> must not spawn

	// 1. Initial reconciliation spawns bob + carol, skips dave.
	p.CheckFlows()
	if !p.usesMirrors() {
		t.Fatalf("claude-attach usesMirrors() = false, want true")
	}
	p.mu.Lock()
	_, hasBob := p.mirrors["bob"]
	_, hasCarol := p.mirrors["carol"]
	_, hasDave := p.mirrors["dave"]
	p.mu.Unlock()
	if !hasBob || !hasCarol || hasDave || spawnCount.Load() != 2 {
		t.Fatalf("initial sync: bob=%v carol=%v dave=%v spawns=%d", hasBob, hasCarol, hasDave, spawnCount.Load())
	}

	// 2. Peer AID change for bob -> drops old mirror and spawns new mirror with nmBobAid2.
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob2", "from_aid": nmSelfAid, "to_aid": nmBobAid2, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, nil)
	p.mu.Lock()
	p.byName["bob"] = nmBobAid2
	p.routes[nmBobAid2] = &Route{Name: "bob", Origin: "p-bob", Link: p.links["p-bob"]}
	p.mu.Unlock()
	p.CheckFlows()
	p.mu.Lock()
	bobM := p.mirrors["bob"]
	p.mu.Unlock()
	if bobM == nil || bobM.Aid != nmBobAid2 {
		t.Fatalf("bob mirror after AID change = %+v, want Aid=%s", bobM, nmBobAid2)
	}
	if spawnCount.Load() != 3 || dropCount.Load() < 1 {
		t.Fatalf("after peer AID change: spawns=%d drops=%d", spawnCount.Load(), dropCount.Load())
	}

	// 3. Local deny added for carol -> CheckFlows drops carol's mirror, keeps bob's.
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob2", "from_aid": nmSelfAid, "to_aid": nmBobAid2, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, []map[string]any{
		{"from_aid": nmSelfAid, "to_aid": nmCarolAid},
	})
	p.CheckFlows()
	p.mu.Lock()
	_, hasBob = p.mirrors["bob"]
	_, hasCarol = p.mirrors["carol"]
	p.mu.Unlock()
	if !hasBob || hasCarol {
		t.Fatalf("after carol deny: bob=%v carol=%v, want true/false", hasBob, hasCarol)
	}
}

func TestMCPAttachLocalDenyImmediateWithoutMirrors(t *testing.T) {
	dir := t.TempDir()
	flowsPath := filepath.Join(dir, "flows.json")
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, nil)

	f, spawns := newFullMCPFixture(t, "cursor", flowsPath)
	p := f.p
	bobLink := attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
	carolLink := attachMCPPeerRoute(p, "p-carol", "carol", nmCarolAid)
	p.CheckFlows()

	// Before deny: both peers listed, outbound POST /v1/send to bob succeeds (200), inbound from bob stored.
	code, m, _ := f.req(t, http.MethodGet, "/v1/peers", f.ep.token, "", nil)
	if code != 200 || len(m["peers"].([]any)) != 2 {
		t.Fatalf("before deny GET /v1/peers = (%d, %v)", code, m)
	}
	code, m, _ = f.req(t, http.MethodPost, "/v1/send", f.ep.token, "", map[string]any{"to": "bob", "text": "before deny"})
	if code != 200 || m["ok"] != true {
		t.Fatalf("before deny POST /v1/send bob = (%d, %v)", code, m)
	}
	drainWireFrames(bobLink) // drain outbound msg frame
	p.onMsg(bobLink, map[string]any{
		"v": V, "op": "msg", "msg_id": "01DENYPRE1.L1", "origin_proxy": "p-bob", "rcpt": true,
		"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
		"from": map[string]any{"aid": nmBobAid, "name": "bob"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "pre-deny inbound",
	}, &msgMarks{})
	if frs := drainWireFrames(bobLink); len(frs) != 1 || frs[0]["op"] != "rcpt" || frs[0]["status"] != "inbox" {
		t.Fatalf("before deny inbound bob = %v, want rcpt inbox", frs)
	}

	// Add bidirectional local deny for bob in flows.json.
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, []map[string]any{
		{"from_aid": nmSelfAid, "to_aid": nmBobAid},
		{"from_aid": nmBobAid, "to_aid": nmSelfAid},
	})
	p.CheckFlows()

	// Immediately after deny:
	// (a) GET /v1/peers omits bob, keeps carol.
	code, m, _ = f.req(t, http.MethodGet, "/v1/peers", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("after deny GET /v1/peers = %d", code)
	}
	peers := m["peers"].([]any)
	if len(peers) != 1 || peers[0] != "carol" {
		t.Fatalf("after deny peers = %v, want [carol]", peers)
	}
	// (b) Outbound POST /v1/send to bob refused with 404 no_peer, direct sendOut refused with denied_sender_side.
	code, m, _ = f.req(t, http.MethodPost, "/v1/send", f.ep.token, "", map[string]any{"to": "bob", "text": "blocked out"})
	if code != 404 || m["error"] != "no_peer" {
		t.Fatalf("after deny POST /v1/send bob = (%d, %v), want (404, no_peer)", code, m)
	}
	p.sendOut("bob", "blocked direct", "01BLOCKOUT1.L1")
	if frs := drainWireFrames(bobLink); len(frs) != 0 {
		t.Fatalf("denied outbound still wrote wire frames to bob: %v", frs)
	}
	// (c) Inbound onMsg from bob refused with nack denied and NOT added to inbox.
	p.onMsg(bobLink, map[string]any{
		"v": V, "op": "msg", "msg_id": "01DENYBLK1.L1", "origin_proxy": "p-bob", "rcpt": true,
		"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
		"from": map[string]any{"aid": nmBobAid, "name": "bob"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "must be blocked",
	}, &msgMarks{})
	if frs := drainWireFrames(bobLink); len(frs) != 1 || frs[0]["op"] != "nack" || frs[0]["reason"] != "denied" {
		t.Fatalf("denied inbound bob frames = %v, want nack denied", frs)
	}
	// (d) Carol still works normally.
	p.onMsg(carolLink, map[string]any{
		"v": V, "op": "msg", "msg_id": "01CAROLOK1.L1", "origin_proxy": "p-carol", "rcpt": true,
		"hop":  map[string]any{"count": 1, "path": []any{"p-carol"}},
		"from": map[string]any{"aid": nmCarolAid, "name": "carol"},
		"to":   map[string]any{"aid": nmSelfAid},
		"body": "carol still allowed",
	}, &msgMarks{})
	if frs := drainWireFrames(carolLink); len(frs) != 1 || frs[0]["op"] != "rcpt" || frs[0]["status"] != "inbox" {
		t.Fatalf("carol inbound frames = %v, want rcpt inbox", frs)
	}

	// Verify inbox has ONLY 01DENYPRE1.L1 and 01CAROLOK1.L1 (never 01DENYBLK1.L1).
	code, m, _ = f.req(t, http.MethodGet, "/v1/inbox", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/inbox = %d", code)
	}
	msgs := m["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("inbox count = %d (%v), want 2", len(msgs), msgs)
	}
	for _, rawMsg := range msgs {
		if rawMsg.(map[string]any)["msg_id"] == "01DENYBLK1.L1" {
			t.Fatalf("blocked message entered MCPInbox: %v", rawMsg)
		}
	}

	// Remove deny -> bob immediately allowed again, still 0 mirrors spawned.
	writeFlowsJSON(t, flowsPath, []map[string]any{
		{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
	}, nil)
	p.CheckFlows()
	code, m, _ = f.req(t, http.MethodGet, "/v1/peers", f.ep.token, "", nil)
	if code != 200 || len(m["peers"].([]any)) != 2 {
		t.Fatalf("after un-deny GET /v1/peers = (%d, %v)", code, m)
	}
	if spawns.Load() != 0 || len(p.mirrors) != 0 {
		t.Fatalf("mirrors spawned during deny/un-deny test: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
	}
}

func TestMCPAttachAdversarialConcurrentReloadsAndStaleMissingDirs(t *testing.T) {
	t.Run("concurrent_reloads_and_updates_no_race_no_mirror", func(t *testing.T) {
		dir := t.TempDir()
		flowsPath := filepath.Join(dir, "flows.json")
		writeFlowsJSON(t, flowsPath, []map[string]any{
			{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		}, nil)

		f, spawns := newFullMCPFixture(t, "codex-desktop", flowsPath)
		p := f.p
		attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
		attachMCPPeerRoute(p, "p-carol", "carol", nmCarolAid)

		var wg sync.WaitGroup
		const workers = 6
		const iters = 30
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < iters; i++ {
					switch (id + i) % 5 {
					case 0:
						p.SyncMirrors()
					case 1:
						p.CheckFlows()
					case 2:
						p.RequestSync()
						_ = p.EnsureMirror("bob")
						p.DropMirror("bob")
					case 3:
						p.mu.Lock()
						if i%2 == 0 {
							p.byName["carol"] = nmCarolAid
						} else {
							delete(p.byName, "carol")
						}
						p.mu.Unlock()
						p.SyncMirrors()
					case 4:
						_ = f.ep.peers()
						p.flows.Poll(false)
					}
				}
			}(w)
		}
		// Concurrently flip flows.json between allow and deny while workers hammer sync/check/peers.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				var denies []map[string]any
				if i%2 == 1 {
					denies = []map[string]any{{"from_aid": nmSelfAid, "to_aid": nmBobAid}}
				}
				writeFlowsJSON(t, flowsPath, []map[string]any{
					{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
					{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
				}, denies)
				p.CheckFlows()
				time.Sleep(time.Millisecond)
			}
		}()
		wg.Wait()

		p.mu.Lock()
		mLen := len(p.mirrors)
		p.mu.Unlock()
		if spawns.Load() != 0 || mLen != 0 {
			t.Fatalf("concurrent reloads spawned stray mirror: spawns=%d len=%d", spawns.Load(), mLen)
		}
	})

	t.Run("stale_mirror_dir_and_missing_runtime_dir", func(t *testing.T) {
		// Use a short base dir so GuardIsolation's 107-byte unix socket path check passes on Windows & Linux.
		base, err := os.MkdirTemp("", "mnm-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		cfgDir := filepath.Join(base, "c")
		rtDir := filepath.Join(base, "r")
		stateDir := filepath.Join(base, "s")
		attachDir := filepath.Join(base, "a")
		flowsPath := filepath.Join(base, "flows.json")
		for _, d := range []string{cfgDir, rtDir, stateDir, attachDir} {
			if err := pf.MkdirAllPrivate(d); err != nil {
				t.Fatal(err)
			}
		}
		identPath := filepath.Join(stateDir, "identity.json")
		identDoc := map[string]any{"v": 1, "aid": nmSelfAid, "name": "mcp-cell", "island": "isl"}
		ib, _ := json.Marshal(identDoc)
		if err := os.WriteFile(identPath, ib, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, OverlayMarker), []byte(nmSelfAid+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rtDir, HrunMarker), []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeFlowsJSON(t, flowsPath, []map[string]any{
			{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
		}, nil)

		// Adversarial condition A: stale regular file occupying rt/cc-socks (would fail MkdirAll if mirrors enabled!)
		// plus stale junk inside cfg/sessions.
		staleSockFile := filepath.Join(rtDir, "cc-socks")
		if err := os.WriteFile(staleSockFile, []byte("stale-not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		staleSessDir := filepath.Join(cfgDir, "sessions")
		if err := pf.MkdirAllPrivate(staleSessDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staleSessDir, "999999.json"), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}

		conf := map[string]any{
			"agent":           "mcp-cell",
			"island":          "isl",
			"proxy_id":        "p-mcp-adv",
			"state_dir":       stateDir,
			"identity_file":   identPath,
			"config_dir":      cfgDir,
			"runtime_dir":     rtDir,
			"link_listen":     filepath.Join(rtDir, "l.sock"),
			"flows_file":      flowsPath,
			"harness":         MCPAttachHarness,
			"attach_dir":      attachDir,
			"attach_cell":     mcpTestIID,
			"harness_display": "claude-desktop",
		}
		p := New(conf)
		var spawns atomic.Int64
		p.sup = newSupervisor()
		p.testSpawnMirror = func(name, aid string) *Mirror {
			spawns.Add(1)
			t.Errorf("unexpected mirror spawn %q", name)
			return nil
		}
		p.StartMCPAttach()
		t.Cleanup(func() {
			if ep := p.mcpAttachEndpoint(); ep != nil {
				ep.stop()
			}
		})
		p.harnessOn.Store(true)
		p.bindNoteSock()
		p.CheckFlows()
		p.SyncMirrors()

		// Confirm stale cc-socks file was never touched and still intact.
		if b, err := os.ReadFile(staleSockFile); err != nil || string(b) != "stale-not-a-dir" {
			t.Fatalf("stale cc-socks file altered: %q %v", string(b), err)
		}

		// Adversarial condition B: runtime dir completely removed/missing on mcp-attach!
		if err := os.RemoveAll(rtDir); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(staleSessDir); err != nil {
			t.Fatal(err)
		}
		bobLink := attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
		p.bindNoteSock()
		p.CheckFlows()
		p.SyncMirrors()
		if got := p.EnsureMirror("bob"); got != nil {
			t.Fatalf("EnsureMirror with missing runtime dir = %v, want nil", got)
		}
		p.DropMirror("bob")

		// Inbound message + local notice still work with missing runtime dir and empty noteSock!
		p.onMsg(bobLink, map[string]any{
			"v": V, "op": "msg", "msg_id": "01MISSINGRT1.L1", "origin_proxy": "p-bob", "rcpt": true,
			"hop":  map[string]any{"count": 1, "path": []any{"p-bob"}},
			"from": map[string]any{"aid": nmBobAid, "name": "bob"},
			"to":   map[string]any{"aid": nmSelfAid},
			"body": "delivered with missing runtime dir",
		}, &msgMarks{})
		if frs := drainWireFrames(bobLink); len(frs) != 1 || frs[0]["op"] != "rcpt" || frs[0]["status"] != "inbox" {
			t.Fatalf("inbound with missing runtime dir frames = %v, want rcpt inbox", frs)
		}
		p.meshLocalNotice("missing-rt-k", "mesh notice without noteSock", "", ProxyNoticeLabel, false)
		ep := p.mcpAttachEndpoint()
		if ep == nil {
			t.Fatalf("mcpAttachEndpoint is nil")
		}
		if len(ep.snapshotNotices()) == 0 {
			t.Fatalf("expected meshLocalNotice delivered even without noteSock")
		}
		sums, unread, err := ep.inbox.List(false, 10)
		if err != nil || len(sums) != 1 || unread != 1 || sums[0].MsgID != "01MISSINGRT1.L1" {
			t.Fatalf("inbox after missing runtime dir: sums=%+v unread=%d err=%v", sums, unread, err)
		}
		if spawns.Load() != 0 || len(p.mirrors) != 0 {
			t.Fatalf("stray mirrors spawned: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
		}
	})
}

func TestMCPAttachNoticesWithoutNoteSockAndWidenDenyGuard(t *testing.T) {
	t.Run("widenNotice_allowed_delivers_and_denied_blocked_without_noteSock", func(t *testing.T) {
		dir := t.TempDir()
		flowsPath := filepath.Join(dir, "flows.json")
		writeFlowsJSON(t, flowsPath, []map[string]any{
			{"id": "f-bob", "from_aid": nmSelfAid, "to_aid": nmBobAid, "direction": "both"},
			{"id": "f-carol", "from_aid": nmSelfAid, "to_aid": nmCarolAid, "direction": "both"},
		}, []map[string]any{
			{"from_aid": nmSelfAid, "to_aid": nmCarolAid},
		})
		f, spawns := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		attachMCPPeerRoute(p, "p-bob", "bob", nmBobAid)
		attachMCPPeerRoute(p, "p-carol", "carol", nmCarolAid)
		p.noteSock = ""

		// Denied peer MUST NOT produce a widen notice (catches removing `|| !p.WantMirror(name)`).
		if p.widenNotice(nmCarolAid, "both", "widen-01CAROLDENY") {
			t.Fatalf("widenNotice returned true for denied peer carol")
		}
		if ns := f.ep.snapshotNotices(); len(ns) != 0 {
			t.Fatalf("denied peer produced unexpected widen notice: %v", ns)
		}

		// Allowed peer MUST deliver a widen notice without noteSock or mirror.
		if !p.widenNotice(nmBobAid, "both", "widen-01BOBALLOW") {
			t.Fatalf("widenNotice returned false for allowed peer bob")
		}
		ns := f.ep.snapshotNotices()
		if len(ns) != 1 {
			t.Fatalf("allowed peer widen notices = %d (%v), want 1", len(ns), ns)
		}
		if spawns.Load() != 0 || len(p.mirrors) != 0 {
			t.Fatalf("widenNotice spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
		}
	})

	t.Run("launcherNotice_delivers_without_noteSock", func(t *testing.T) {
		dir := t.TempDir()
		flowsPath := filepath.Join(dir, "flows.json")
		writeFlowsJSON(t, flowsPath, nil, nil)
		f, spawns := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.noteSock = ""
		p.harnessOn.Store(true)

		// Run in goroutine with tight deadline so removing `|| !p.usesMirrors()` fails fast instead of sleeping 30s.
		done := make(chan struct{})
		go func() {
			p.launcherNotice("boot", "launcher hello without noteSock")
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("launcherNotice blocked without noteSock on mcp-attach")
		}
		ns := f.ep.snapshotNotices()
		if len(ns) != 1 {
			t.Fatalf("launcherNotice notices = %d (%v), want 1", len(ns), ns)
		}
		if spawns.Load() != 0 || len(p.mirrors) != 0 {
			t.Fatalf("launcherNotice spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
		}
	})

	t.Run("sayFrom_delivers_without_noteSock", func(t *testing.T) {
		dir := t.TempDir()
		flowsPath := filepath.Join(dir, "flows.json")
		writeFlowsJSON(t, flowsPath, nil, nil)
		f, spawns := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.noteSock = ""

		// Refused/lost-message notice via sayFrom must deliver without mirror or noteSock (catches removing `|| !p.usesMirrors()`).
		if !p.sayFrom("bob", NoticePrefix+"message to bob could not be delivered", "say-01TEST") {
			t.Fatalf("sayFrom returned false on mcp-attach without noteSock")
		}
		ns := f.ep.snapshotNotices()
		if len(ns) != 1 {
			t.Fatalf("sayFrom notices = %d (%v), want 1", len(ns), ns)
		}
		if spawns.Load() != 0 || len(p.mirrors) != 0 {
			t.Fatalf("sayFrom spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
		}
	})

	t.Run("flowsStateNotice_delivers_without_noteSock", func(t *testing.T) {
		dir := t.TempDir()
		flowsPath := filepath.Join(dir, "flows.json")
		if err := os.WriteFile(flowsPath, []byte("{not valid json"), 0o600); err != nil {
			t.Fatal(err)
		}
		f, spawns := newFullMCPFixture(t, "claude-desktop", flowsPath)
		p := f.p
		p.noteSock = ""
		p.harnessOn.Store(true)
		p.flows.Poll(true)
		if st := p.flows.StateNow(); st != "invalid" {
			t.Fatalf("flows.StateNow() = %q, want invalid", st)
		}

		// Rules-file notice must deliver without noteSock (catches removing `|| !p.usesMirrors()`).
		p.flowsStateNotice()
		ns := f.ep.snapshotNotices()
		if len(ns) != 1 {
			t.Fatalf("flowsStateNotice notices = %d (%v), want 1", len(ns), ns)
		}
		logBytes, err := os.ReadFile(filepath.Join(p.State, "proxy.log"))
		if err != nil {
			t.Fatalf("read proxy.log: %v", err)
		}
		if !strings.Contains(string(logBytes), `"flows_notice"`) {
			t.Fatalf("expected flows_notice event in proxy.log, got:\n%s", string(logBytes))
		}
		if spawns.Load() != 0 || len(p.mirrors) != 0 {
			t.Fatalf("flowsStateNotice spawned mirrors: spawns=%d len=%d", spawns.Load(), len(p.mirrors))
		}
	})
}
