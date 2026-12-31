package proxy

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// ---------------------------------------------------------------------------
// Point 3: Honest send refusal on relay link cap
// ---------------------------------------------------------------------------

func TestRelayLinkCapHonestSendRefusal(t *testing.T) {
	for _, capCode := range mesh.RelayLinkCapCodes {
		t.Run(capCode, func(t *testing.T) {
			srv := newTestRelayRegistry(t, "msh_caprefusal", 0) // limit = 0: every relay dial hits 429
			srv.capCode = capCode
			defer srv.close()

			p := newAttachedMeshTestCell(t, srv, "alice", 0, "drop", map[string]float64{
				"relay_lru_idle_s":      0.05,
				"relay_idle_close_s":    0.1,
				"relay_free_wait_s":     0.01,
				"relay_limit_backoff_s": 30.0,
			})
			defer func() {
				p.mesh.Stop()
				if p.mcpAttachEP != nil {
					p.mcpAttachEP.stop()
				}
			}()

			// Register a second peer "bob" in the registry with relay marker, no open link.
			bobIID := fmt.Sprintf("ins_%032x", 2)
			bobAid := "IB" + strings.Repeat("B", 42)
			srv.registerStaticPeer(bobIID, bobAid, "bob")

			// Wait for alice's Mode to discover bob and hit the relay cap on demand.
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if p.mesh.RecordAid("bob") == bobAid {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if p.mesh.RecordAid("bob") != bobAid {
				t.Fatalf("alice did not discover bob from registry (OwnOK=%q peers=%d reqs=%v)",
					p.mesh.OwnOK(), p.mesh.PeerCount(), srv.reqLog())
			}

			// Trigger a relay dial attempt so bob is marked cap-limited (without leaving a queued item behind).
			p.mesh.RelayDemand(bobAid)
			deadline = time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if p.mesh.RelayCapCodeFor(bobAid) == capCode {
					break
				}
				p.sendOut("bob", "probe", ULID()+".probe")
				time.Sleep(30 * time.Millisecond)
			}
			p.mu.Lock()
			delete(p.queues, "bob")
			p.mu.Unlock()
			if got := p.mesh.RelayCapCodeFor(bobAid); got != capCode {
				t.Fatalf("RelayCapCodeFor(bob) = %q, want %q", got, capCode)
			}

			// Now send via /v1/send: must return 200 ok:false with the honest relay cap reason,
			// NEVER 404 no_peer ("isn't a cell this cell can message now").
			code, ans := httpToolCall(t, p.mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
				"to":      "bob",
				"text":    "hello bob",
				"notices": true,
			})
			if code != 200 {
				t.Fatalf("/v1/send HTTP %d (want 200 honest refusal, not 404 no_peer): %v", code, ans)
			}
			if ans["ok"] != false {
				t.Fatalf("/v1/send ok=%v, want false: %v", ans["ok"], ans)
			}
			n, _ := ans["notice"].(map[string]any)
			if n == nil || n["failed"] != true {
				t.Fatalf("/v1/send missing failed notice: %v", ans)
			}
			txt := fmt.Sprint(n["text"])
			wantWhy := mesh.MeshTextRelayCapWhy[capCode]
			if !strings.Contains(txt, wantWhy) {
				t.Fatalf("refusal notice %q does not contain honest limit reason %q", txt, wantWhy)
			}
			if strings.Contains(txt, "isn't a cell this cell can message") {
				t.Fatalf("refusal notice leaked generic no-peer error: %q", txt)
			}

			// Also verify the fallback path when WantMirror(to) is false (e.g., senderChk=true with no flow)
			// while RelayCapCodeForName(to) is active: relayCapRefusal still returns the honest limit reason.
			p.senderChk = true
			code2, ans2 := p.mcpAttachEP.send("bob", "hello bob 2", 0, "", true)
			if code2 != 200 {
				t.Fatalf("fallback send HTTP %d (want 200 honest refusal): %v", code2, ans2)
			}
			if ok2, _ := ans2.Get("ok"); ok2 != false {
				t.Fatalf("fallback send ok=%v, want false", ok2)
			}
			raw2 := fmt.Sprint(ans2)
			if !strings.Contains(raw2, wantWhy) {
				t.Fatalf("fallback refusal %q missing %q", raw2, wantWhy)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Point 4 (MANDATORY): 10 attached Go cells on one Free account, relay limit=16,
// every pair (45 pairs, 90 directional messages) exchanges 1 message each way
// within 3 minutes.
// ---------------------------------------------------------------------------

func TestRelayLinkCap10CellsLimit16AllPairs(t *testing.T) {
	const (
		numCells  = 10
		linkLimit = 16
		numPairs  = numCells * (numCells - 1) / 2 // 45
		totalMsgs = numPairs * 2                  // 90
	)
	start := time.Now()

	srv := newTestRelayRegistry(t, "msh_free10cap16", linkLimit)
	defer srv.close()

	// Fast test timings exercising the exact production #2318 code paths (on-demand dialing,
	// 429 relay_link_limit, longest-idle eviction, idle reaping, cap backoff + demand retry).
	timing := map[string]float64{
		"peers_wait_s":          1.0,
		"revocations_wait_s":    1.0,
		"poll_floor_s":          0.08,
		"publish_gap_s":         0.1,
		"relay_first_s":         1.0,
		"relay_lru_idle_s":      0.08,
		"relay_idle_close_s":    0.20,
		"relay_free_wait_s":     0.01,
		"relay_demand_every_s":  0.05,
		"relay_limit_backoff_s": 0.15,
		"backoff_start_s":       0.05,
		"backoff_max_s":         0.5,
	}

	cells := make([]*Proxy, numCells)
	names := make([]string, numCells)
	for i := 0; i < numCells; i++ {
		names[i] = fmt.Sprintf("cell-%02d", i)
		cells[i] = newAttachedMeshTestCell(t, srv, names[i], i, "queue", timing)
	}
	defer func() {
		for _, c := range cells {
			c.mesh.Stop()
			if c.mcpAttachEP != nil {
				c.mcpAttachEP.stop()
			}
		}
	}()

	// Wait until all 10 cells have relay listen ready and have discovered all 9 peers.
	readyDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(readyDeadline) {
		allReady := srv.listenCount() == numCells
		if allReady {
			for i, c := range cells {
				if c.mesh.PeerCount() < numCells-1 {
					allReady = false
					break
				}
				_ = i
			}
		}
		if allReady {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if srv.listenCount() != numCells {
		t.Fatalf("only %d/%d cells established relay listen", srv.listenCount(), numCells)
	}
	for i, c := range cells {
		if got := c.mesh.PeerCount(); got < numCells-1 {
			t.Fatalf("cell %d saw only %d/%d peers", i, got, numCells-1)
		}
	}

	// Before any message the cells open links by themselves (an older cell may wait for one, mesh keptOpen): never more
	// than the account may have, and below every message still finds room.
	time.Sleep(150 * time.Millisecond)
	if active0 := srv.activeCount(); active0 == 0 || active0 > linkLimit {
		t.Fatalf("%d links before any message, want 1 to %d", active0, linkLimit)
	}

	// Send 1 message each way for all 45 unordered pairs (90 directional messages).
	// Run pairs concurrently in a bounded fan-out so we genuinely hit the 16-link cap
	// and exercise longest-idle eviction + idle reaping + cap backoff recovery!
	expected := make(map[string]bool, totalMsgs)
	var expMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 24) // > 16 concurrent pairs to guarantee hitting limit=16
	for i := 0; i < numCells; i++ {
		for j := i + 1; j < numCells; j++ {
			i, j := i, j
			msgIJ := fmt.Sprintf("pair-%02d-to-%02d", i, j)
			msgJI := fmt.Sprintf("pair-%02d-to-%02d", j, i)
			expMu.Lock()
			expected[fmt.Sprintf("%d:%s", j, msgIJ)] = false
			expected[fmt.Sprintf("%d:%s", i, msgJI)] = false
			expMu.Unlock()

			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				code1, body1 := httpToolCall(t, cells[i].mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
					"to":      names[j],
					"text":    msgIJ,
					"notices": false,
				})
				if code1 != 200 || body1["ok"] != true {
					t.Errorf("send %s -> %s failed: HTTP %d %v", names[i], names[j], code1, body1)
				}
				code2, body2 := httpToolCall(t, cells[j].mcpAttachEP, http.MethodPost, "/v1/send", map[string]any{
					"to":      names[i],
					"text":    msgJI,
					"notices": false,
				})
				if code2 != 200 || body2["ok"] != true {
					t.Errorf("send %s -> %s failed: HTTP %d %v", names[j], names[i], code2, body2)
				}
			}()
		}
	}
	wg.Wait()

	// Wait up to 3 minutes (typically finishes in a few seconds!) for all 90 messages
	// to land in their target cell's durable inbox.
	deadline := start.Add(3 * time.Minute)
	delivered := 0
	for time.Now().Before(deadline) {
		delivered = 0
		for dst := 0; dst < numCells; dst++ {
			sums, _, err := cells[dst].mcpAttachEP.inbox.List(false, 256)
			if err != nil {
				t.Fatalf("inbox list cell %d: %v", dst, err)
			}
			for _, s := range sums {
				rec, err := cells[dst].mcpAttachEP.inbox.Read(s.MsgID)
				if err != nil {
					continue
				}
				body := strings.TrimSpace(strings.TrimPrefix(rec.Body, "> "))
				key := fmt.Sprintf("%d:%s", dst, body)
				if _, ok := expected[key]; ok {
					expected[key] = true
				}
			}
		}
		for _, ok := range expected {
			if ok {
				delivered++
			}
		}
		if delivered == totalMsgs {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	elapsed := time.Since(start)
	maxActive, cap429, totalOpened := srv.stats()
	if delivered != totalMsgs {
		var missing []string
		for k, ok := range expected {
			if !ok {
				missing = append(missing, k)
			}
		}
		t.Fatalf("delivered %d/%d messages in %v (maxActive=%d cap429=%d opened=%d); sample missing: %v",
			delivered, totalMsgs, elapsed, maxActive, cap429, totalOpened, missing[:min(10, len(missing))])
	}
	if maxActive > linkLimit {
		t.Fatalf("relay link limit violated: maxActive=%d > %d", maxActive, linkLimit)
	}
	if elapsed >= 3*time.Minute {
		t.Fatalf("exceeded 3-minute budget: %v", elapsed)
	}
	t.Logf("PASS: 10 cells / 45 pairs / 90 directional messages delivered in %v (limit=%d, maxActive=%d, cap429=%d, totalOpened=%d)",
		elapsed.Round(time.Millisecond), linkLimit, maxActive, cap429, totalOpened)
}

// ---------------------------------------------------------------------------
// Test helper: attached Proxy + real mesh.Mode wired to local test relay/registry
// ---------------------------------------------------------------------------

func newAttachedMeshTestCell(t *testing.T, srv *testRelayRegistry, name string, idx int, offlinePolicy string, timing map[string]float64) *Proxy {
	t.Helper()
	srv.setOfflinePolicy(offlinePolicy)
	iid := fmt.Sprintf("ins_%032x", idx+1)
	keyRoot := filepath.Join(t.TempDir(), "keys")
	p := newPullOnlyTestProxy(t, name, "I"+strings.Repeat("A", 43), fmt.Sprintf("p-%s", name), true)
	p.senderChk = false
	p.meshAids = map[string]bool{}
	p.meshLinks = map[*mesh.MeshLink]*Link{}
	p.queues = map[string][]*queueItem{}
	p.draining = map[string]bool{}
	if p.syncWanted == nil {
		p.syncWanted = make(chan struct{}, 1)
	}
	if p.flows == nil {
		p.flows = NewFlowSource(p, "", nil)
	}

	m, err := mesh.NewMode(p, mesh.Config{
		MeshID:        srv.meshID,
		Tier:          "reduced",
		Registry:      srv.origin,
		Issuer:        srv.origin,
		KeyRoot:       keyRoot,
		Key:           "a4sx_test_join_key",
		Agent:         name,
		Cell:          iid,
		ListenHost:    "",
		ListenPort:    0, // relay-only: no direct TCP listener
		AllowLoopback: true,
		Timing:        timing,
	})
	if err != nil {
		t.Fatalf("mesh.NewMode(%s): %v", name, err)
	}
	p.Aid = m.Ident.Aid
	p.mesh = m
	p.harnessOn.Store(true)
	m.Start()
	// Run queueTick periodically (as Proxy.Run does in production) so queued messages drain once links come up.
	stopTick := make(chan struct{})
	t.Cleanup(func() { close(stopTick) })
	go func() {
		tk := time.NewTicker(100 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopTick:
				return
			case <-tk.C:
				p.queueTick()
			}
		}
	}()
	return p
}

// ---------------------------------------------------------------------------
// Local HTTP + RFC 6455 WebSocket Registry & Relay enforcing account link limit
// ---------------------------------------------------------------------------

type testRelayCell struct {
	iid  string
	aid  string
	name string
	spki string
	seq  int64
	cand []any
}

type testRelayRegistry struct {
	meshID    string
	linkLimit int
	capCode   string
	priv      *rsa.PrivateKey
	kid       string
	srv       *httptest.Server
	origin    string

	mu             sync.Mutex
	offlinePolicy  string
	cells          map[string]*testRelayCell
	listens        map[string]*testWSConn
	pending        map[string]chan *testWSConn
	declined       map[string]chan struct{}
	activeLinks    int
	maxActiveLinks int
	cap429Count    int
	totalOpened    int
	nextLinkSeq    atomic.Int64
	reqs           []string
}

func newTestRelayRegistry(t *testing.T, meshID string, linkLimit int) *testRelayRegistry {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r := &testRelayRegistry{
		meshID:        meshID,
		linkLimit:     linkLimit,
		capCode:       "relay_link_limit",
		priv:          priv,
		kid:           "k1",
		offlinePolicy: "queue",
		cells:         map[string]*testRelayCell{},
		listens:       map[string]*testWSConn{},
		pending:       map[string]chan *testWSConn{},
		declined:      map[string]chan struct{}{},
	}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serveHTTP))
	r.origin = r.srv.URL
	return r
}

func (r *testRelayRegistry) close() {
	r.mu.Lock()
	for _, ws := range r.listens {
		_ = ws.Close()
	}
	r.mu.Unlock()
	r.srv.Close()
}

func (r *testRelayRegistry) setOfflinePolicy(pol string) {
	r.mu.Lock()
	r.offlinePolicy = pol
	r.mu.Unlock()
}

func (r *testRelayRegistry) registerStaticPeer(iid, aid, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cells[iid] = &testRelayCell{
		iid:  iid,
		aid:  aid,
		name: name,
		spki: strings.Repeat("A", 43),
		seq:  1,
		cand: []any{map[string]any{"kind": "relay"}},
	}
}

func (r *testRelayRegistry) listenCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.listens)
}

func (r *testRelayRegistry) activeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeLinks
}

func (r *testRelayRegistry) stats() (maxActive, cap429, totalOpened int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxActiveLinks, r.cap429Count, r.totalOpened
}

func (r *testRelayRegistry) signJWS(typ string, payload map[string]any) string {
	hdr := map[string]any{"alg": "RS256", "kid": r.kid}
	if typ != "" {
		hdr["typ"] = typ
	}
	hb, _ := json.Marshal(hdr)
	pb, _ := json.Marshal(payload)
	h64 := base64.RawURLEncoding.EncodeToString(hb)
	p64 := base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(h64 + "." + p64))
	sig, err := rsa.SignPKCS1v15(rand.Reader, r.priv, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return h64 + "." + p64 + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func popIID(req *http.Request) string {
	h := req.Header.Get("A4sx-Mesh-PoP")
	parts := strings.Split(h, ".")
	if len(parts) >= 2 && parts[0] == "v1" {
		return parts[1]
	}
	return ""
}

func (r *testRelayRegistry) reqLog() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]string, len(r.reqs))
	copy(cp, r.reqs)
	return cp
}

func (r *testRelayRegistry) serveHTTP(w http.ResponseWriter, req *http.Request) {
	path := req.URL.Path
	r.mu.Lock()
	if len(r.reqs) < 40 {
		r.reqs = append(r.reqs, req.Method+" "+req.URL.RequestURI())
	}
	r.mu.Unlock()
	switch {
	case path == "/.well-known/a4sx-mesh-jwks.json" || path == "/.well-known/jwks.json":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []any{map[string]any{
				"kty": "RSA",
				"alg": "RS256",
				"use": "sig",
				"kid": r.kid,
				"n":   base64.RawURLEncoding.EncodeToString(r.priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(r.priv.PublicKey.E)).Bytes()),
			}},
		})
	case path == "/meshes/"+r.meshID+"/instances/challenge":
		w.WriteHeader(404)
	case path == "/meshes/"+r.meshID+"/instances" && req.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(req.Body).Decode(&body)
		iid, _ := body["cell"].(string)
		if iid == "" {
			iid, _ = body["instance_id"].(string)
		}
		if iid == "" {
			var b [16]byte
			_, _ = rand.Read(b[:])
			iid = "ins_" + hex.EncodeToString(b[:])
		}
		aid, _ := body["aid"].(string)
		name, _ := body["name"].(string)
		spki, _ := body["pop_spki_s256"].(string)
		if spki == "" {
			if rawSpki, _ := body["pop_spki"].(string); rawSpki != "" {
				if der, err := base64.RawURLEncoding.DecodeString(rawSpki); err == nil {
					sum := sha256.Sum256(der)
					spki = base64.RawURLEncoding.EncodeToString(sum[:])
				}
			}
		}
		r.mu.Lock()
		r.cells[iid] = &testRelayCell{iid: iid, aid: aid, name: name, spki: spki}
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"instance": map[string]any{"instance_id": iid, "aid": aid},
		})
	case path == "/meshes/"+r.meshID+"/credential" && req.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(req.Body).Decode(&body)
		iid := popIID(req)
		if iid == "" {
			iid, _ = body["instance_id"].(string)
		}
		r.mu.Lock()
		c := r.cells[iid]
		r.mu.Unlock()
		if c == nil {
			w.WriteHeader(404)
			return
		}
		now := time.Now().Unix()
		tok := r.signJWS(mesh.MemberTyp, map[string]any{
			"iss":  r.origin,
			"aud":  r.meshID,
			"sub":  c.iid,
			"aid":  c.aid,
			"mbr":  "mbr_freeacct0001",
			"name": c.name,
			"iat":  now - 5,
			"exp":  now + 500,
			"cnf":  map[string]any{"spki_s256": c.spki},
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"member_token": tok})
	case path == "/meshes/"+r.meshID+"/revocations" && req.Method == http.MethodGet:
		now := time.Now().Unix()
		r.mu.Lock()
		offPol := r.offlinePolicy
		r.mu.Unlock()
		jws := r.signJWS(mesh.RevocationsTyp, map[string]any{
			"iss":          r.origin,
			"aud":          r.meshID,
			"seq":          1,
			"iat":          now - 5,
			"exp":          now + 600,
			"mesh_status":  "active",
			"traffic":      "open",
			"delivery":     map[string]any{"v": 1, "offline": offPol, "ttl_s": 900, "queue_max": 200, "overflow": "drop_newest"},
			"relay":        map[string]any{"v": 1},
			"entries":      []any{},
			"kids_revoked": []any{},
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"lists": []any{jws}})
	case path == "/meshes/"+r.meshID+"/peers/self" && req.Method == http.MethodPut:
		iid := popIID(req)
		var body map[string]any
		_ = json.NewDecoder(req.Body).Decode(&body)
		cands, _ := body["candidates"].([]any)
		r.mu.Lock()
		c := r.cells[iid]
		if c != nil {
			c.seq++
			c.cand = cands
		}
		seq := int64(1)
		if c != nil {
			seq = c.seq
		}
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "seq": seq})
	case path == "/meshes/"+r.meshID+"/peers" && req.Method == http.MethodGet:
		r.mu.Lock()
		peers := make([]any, 0, len(r.cells))
		exp := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)
		for _, c := range r.cells {
			if len(c.cand) == 0 {
				continue
			}
			peers = append(peers, map[string]any{
				"mesh_id":       r.meshID,
				"instance_id":   c.iid,
				"aid":           c.aid,
				"name":          c.name,
				"pop_spki_s256": c.spki,
				"seq":           c.seq,
				"expires_at":    exp,
				"candidates":    c.cand,
			})
		}
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"full": true, "peers": peers, "cursor": "c1"})
	case path == "/meshes/"+r.meshID+"/relay":
		r.handleRelay(w, req)
	default:
		w.WriteHeader(404)
	}
}

func (r *testRelayRegistry) handleRelay(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	op := q.Get("op")
	fromIID := popIID(req)
	switch op {
	case "listen":
		ws, err := upgradeTestWS(w, req)
		if err != nil {
			return
		}
		r.mu.Lock()
		if old := r.listens[fromIID]; old != nil {
			_ = old.Close()
		}
		r.listens[fromIID] = ws
		r.mu.Unlock()
		defer func() {
			r.mu.Lock()
			if r.listens[fromIID] == ws {
				delete(r.listens, fromIID)
			}
			r.mu.Unlock()
			_ = ws.Close()
		}()
		_ = ws.WriteText(`{"t":"ready"}`)
		for {
			opcode, payload, err := ws.ReadFrame()
			if err != nil {
				return
			}
			switch opcode {
			case mesh.WSOpPing:
				_ = ws.WriteFrame(mesh.WSOpPong, payload)
			case mesh.WSOpClose:
				return
			case mesh.WSOpText:
				var msg map[string]any
				if json.Unmarshal(payload, &msg) == nil && msg["t"] == "decline" {
					if lid, _ := msg["link"].(string); lid != "" {
						r.mu.Lock()
						if ch := r.declined[lid]; ch != nil {
							select {
							case <-ch:
							default:
								close(ch)
							}
						}
						r.mu.Unlock()
					}
				}
			}
		}

	case "dial":
		toIID := q.Get("to")
		r.mu.Lock()
		if r.activeLinks >= r.linkLimit {
			r.cap429Count++
			capCode := r.capCode
			r.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"code":    capCode,
					"message": mesh.MeshTextRelayCapWhy[capCode],
					"details": map[string]any{"limit": "account_links"},
				},
			})
			return
		}
		target := r.listens[toIID]
		if target == nil {
			r.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "relay_peer_offline"}})
			return
		}
		r.activeLinks++
		r.totalOpened++
		if r.activeLinks > r.maxActiveLinks {
			r.maxActiveLinks = r.activeLinks
		}
		lid := fmt.Sprintf("rl_%032x", r.nextLinkSeq.Add(1))
		accCh := make(chan *testWSConn, 1)
		decCh := make(chan struct{})
		r.pending[lid] = accCh
		r.declined[lid] = decCh
		r.mu.Unlock()

		released := false
		release := func() {
			r.mu.Lock()
			if !released {
				released = true
				r.activeLinks--
				delete(r.pending, lid)
				delete(r.declined, lid)
			}
			r.mu.Unlock()
		}
		defer release()

		offer, _ := json.Marshal(map[string]any{
			"t":             "incoming",
			"link":          lid,
			"from_instance": fromIID,
			"from_mesh":     r.meshID,
		})
		if err := target.WriteText(string(offer)); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "relay_peer_offline"}})
			return
		}

		var accWS *testWSConn
		select {
		case accWS = <-accCh:
		case <-decCh:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "relay_declined"}})
			return
		case <-time.After(10 * time.Second):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGatewayTimeout)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "relay_timeout"}})
			return
		}

		dialWS, err := upgradeTestWS(w, req)
		if err != nil {
			_ = accWS.Close()
			return
		}
		defer dialWS.Close()
		defer accWS.Close()
		spliceTestWS(dialWS, accWS)

	case "accept":
		lid := q.Get("link")
		r.mu.Lock()
		ch := r.pending[lid]
		r.mu.Unlock()
		if ch == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ws, err := upgradeTestWS(w, req)
		if err != nil {
			return
		}
		select {
		case ch <- ws:
			// Hold handler until the spliced connection closes.
			<-ws.done
		default:
			_ = ws.Close()
		}
	default:
		w.WriteHeader(400)
	}
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 server-side WebSocket helper for local test relay
// ---------------------------------------------------------------------------

type testWSConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
	once sync.Once
	done chan struct{}
}

func upgradeTestWS(w http.ResponseWriter, req *http.Request) (*testWSConn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", 500)
		return nil, io.EOF
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &testWSConn{conn: conn, br: rw.Reader, done: make(chan struct{})}, nil
}

func (ws *testWSConn) Close() error {
	ws.once.Do(func() {
		close(ws.done)
	})
	return ws.conn.Close()
}

func (ws *testWSConn) WriteText(s string) error {
	return ws.WriteFrame(mesh.WSOpText, []byte(s))
}

func (ws *testWSConn) WriteFrame(opcode byte, payload []byte) error {
	ws.wmu.Lock()
	defer ws.wmu.Unlock()
	n := len(payload)
	hdr := make([]byte, 0, 10)
	hdr = append(hdr, 0x80|(opcode&0x0F))
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n < 1<<16:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 127)
		var b8 [8]byte
		binary.BigEndian.PutUint64(b8[:], uint64(n))
		hdr = append(hdr, b8[:]...)
	}
	if _, err := ws.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := ws.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (ws *testWSConn) ReadFrame() (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(ws.br, h[:]); err != nil {
		return 0, nil, err
	}
	opcode := h[0] & 0x0F
	masked := (h[1] & 0x80) != 0
	length := uint64(h[1] & 0x7F)
	switch length {
	case 126:
		var b2 [2]byte
		if _, err := io.ReadFull(ws.br, b2[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(b2[:]))
	case 127:
		var b8 [8]byte
		if _, err := io.ReadFull(ws.br, b8[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(b8[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(ws.br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(ws.br, payload); err != nil {
			return 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return opcode, payload, nil
}

func spliceTestWS(a, b *testWSConn) {
	var wg sync.WaitGroup
	pipe := func(src, dst *testWSConn) {
		defer wg.Done()
		for {
			op, data, err := src.ReadFrame()
			if err != nil {
				_ = dst.Close()
				return
			}
			switch op {
			case mesh.WSOpBinary:
				if err := dst.WriteFrame(mesh.WSOpBinary, data); err != nil {
					_ = src.Close()
					return
				}
			case mesh.WSOpPing:
				_ = src.WriteFrame(mesh.WSOpPong, data)
			case mesh.WSOpPong:
			case mesh.WSOpClose:
				_ = dst.WriteFrame(mesh.WSOpClose, data)
				_ = dst.Close()
				return
			}
		}
	}
	wg.Add(2)
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
}
