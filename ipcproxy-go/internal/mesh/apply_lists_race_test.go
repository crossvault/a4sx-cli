package mesh

import (
	"crypto/rsa"
	"strings"
	"sync"
	"testing"
	"time"
)

func signTestRevList(t *testing.T, priv *rsa.PrivateKey, kid, iss string, claims map[string]any) string {
	t.Helper()
	return signJWS(t, priv, map[string]any{"alg": "RS256", "typ": RevocationsTyp, "kid": kid}, claims)
}

func makeRevClaims(iss string, seq, now, exp int64, traffic string, entries []any, kidsRevoked []any) map[string]any {
	if entries == nil {
		entries = []any{}
	}
	if kidsRevoked == nil {
		kidsRevoked = []any{}
	}
	return map[string]any{
		"iss":          iss,
		"aud":          testMesh,
		"seq":          seq,
		"iat":          now - 5,
		"exp":          exp,
		"mesh_status":  "active",
		"entries":      entries,
		"feds":         map[string]any{},
		"kids_revoked": kidsRevoked,
		"traffic":      traffic,
		"policy_mode":  "preset",
	}
}

func TestApplyListsConcurrentStaleDoesNotRollback(t *testing.T) {
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{})
	m.mu.Lock()
	m.lists = map[string]*RevocationList{}
	m.listSeq = map[string]int64{testMesh: 0}
	m.mu.Unlock()

	now := time.Now().Unix()
	peerB := &PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: now - 10, Exp: now + 300, Kid: "k1"}

	v1 := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 1, now, now+600, "open", nil, nil))
	v2 := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 2, now, now+600, "closed",
			[]any{map[string]any{"kind": "instance", "id": insB, "at": now + 10}}, nil))

	aVerified := make(chan struct{})
	bCommitted := make(chan struct{})
	m.testAfterListVerify = func(_ string, lst *RevocationList) {
		if lst.Seq == 1 {
			close(aVerified)
			<-bCommitted
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.ApplyLists([]string{v1})
	}()

	select {
	case <-aVerified:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for goroutine A to verify v1")
	}

	// Goroutine B commits v2 while goroutine A is paused before acquiring m.mu.
	m.ApplyLists([]string{v2})
	close(bCommitted)
	wg.Wait()

	m.mu.Lock()
	gotSeq := m.listSeq[testMesh]
	gotList := m.lists[testMesh]
	listsSnap := map[string]*RevocationList{testMesh: gotList}
	m.mu.Unlock()

	if gotSeq != 2 || gotList == nil || gotList.Seq != 2 {
		t.Fatalf("list rolled back: listSeq=%d list=%+v, want seq 2", gotSeq, gotList)
	}
	if code := Step8(peerB, testMesh, listsSnap, now); code != "revoked" {
		t.Fatalf("revoked peer from v2 not enforced: Step8=%q, want revoked", code)
	}
	if pol := m.TrafficPolicy(); pol != "closed" {
		t.Fatalf("TrafficPolicy rolled back: got %q, want closed", pol)
	}
	if doc := peersDoc(t, m); doc["traffic"] != "closed" {
		t.Fatalf("peers.json rolled back: traffic=%v, want closed", doc["traffic"])
	}
	if evs := h.evs("revocation_list_refused"); len(evs) == 0 {
		t.Fatalf("expected revocation_list_refused event for stale list")
	}
}

func TestApplyListsConcurrentEqualSeqAndExpRollback(t *testing.T) {
	lp := newLivePair(t)
	m, _ := liveMode(t, lp, Config{})
	m.mu.Lock()
	m.lists = map[string]*RevocationList{}
	m.listSeq = map[string]int64{testMesh: 0}
	m.mu.Unlock()

	now := time.Now().Unix()
	peerB := &PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: now - 10, Exp: now + 300, Kid: "k1"}

	expOlder := now + 300
	expNewer := now + 850
	v2Older := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 2, now, expOlder, "closed",
			[]any{map[string]any{"kind": "instance", "id": insB, "at": now + 10}}, nil))
	v2Newer := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 2, now, expNewer, "closed",
			[]any{map[string]any{"kind": "instance", "id": insB, "at": now + 10}}, nil))

	aVerified := make(chan struct{})
	bCommitted := make(chan struct{})
	m.testAfterListVerify = func(_ string, lst *RevocationList) {
		if lst.Exp == expOlder {
			close(aVerified)
			<-bCommitted
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.ApplyLists([]string{v2Older})
	}()

	select {
	case <-aVerified:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for goroutine A")
	}

	m.ApplyLists([]string{v2Newer})
	close(bCommitted)
	wg.Wait()

	m.mu.Lock()
	gotSeq := m.listSeq[testMesh]
	gotList := m.lists[testMesh]
	m.mu.Unlock()
	if gotSeq != 2 || gotList == nil || gotList.Exp != expNewer {
		t.Fatalf("equal-seq exp rolled back: seq=%d list=%+v, want exp=%d", gotSeq, gotList, expNewer)
	}

	// Concurrent identical v2 delivery synchronized at a 2-goroutine barrier.
	var readyWG sync.WaitGroup
	readyWG.Add(2)
	release := make(chan struct{})
	m.testAfterListVerify = func(_ string, _ *RevocationList) {
		readyWG.Done()
		<-release
	}

	var runWG sync.WaitGroup
	runWG.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer runWG.Done()
			m.ApplyLists([]string{v2Newer})
		}()
	}
	readyWG.Wait()
	close(release)
	runWG.Wait()

	m.mu.Lock()
	gotSeq = m.listSeq[testMesh]
	gotList = m.lists[testMesh]
	listsSnap := map[string]*RevocationList{testMesh: gotList}
	m.mu.Unlock()
	if gotSeq != 2 || gotList == nil || gotList.Exp != expNewer {
		t.Fatalf("concurrent equal-seq failed: seq=%d list=%+v", gotSeq, gotList)
	}
	if code := Step8(peerB, testMesh, listsSnap, now); code != "revoked" {
		t.Fatalf("Step8=%q, want revoked", code)
	}
}

func TestApplyListsConcurrentKidRevocationRefusesStaleKey(t *testing.T) {
	lp := newLivePair(t)
	priv2, jwk2 := makeRSAJWK(t, "k2", 2048)
	lp.jwks["keys"] = append(lp.jwks["keys"].([]any), jwk2)

	m, _ := liveMode(t, lp, Config{})
	m.mu.Lock()
	m.lists = map[string]*RevocationList{}
	m.listSeq = map[string]int64{testMesh: 0}
	m.mu.Unlock()

	now := time.Now().Unix()
	vK1 := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 2, now, now+600, "closed", nil, nil))
	vK2 := signTestRevList(t, priv2, "k2", lp.iss,
		makeRevClaims(lp.iss, 2, now, now+600, "closed", nil, []any{"k1"}))

	aVerified := make(chan struct{})
	bCommitted := make(chan struct{})
	m.testAfterListVerify = func(_ string, lst *RevocationList) {
		if len(lst.KidsRevoked) == 0 {
			close(aVerified)
			<-bCommitted
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.ApplyLists([]string{vK1})
	}()

	select {
	case <-aVerified:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for goroutine A")
	}

	m.ApplyLists([]string{vK2})
	close(bCommitted)
	wg.Wait()

	m.mu.Lock()
	gotList := m.lists[testMesh]
	m.mu.Unlock()
	if gotList == nil || len(gotList.KidsRevoked) != 1 || gotList.KidsRevoked[0] != "k1" {
		t.Fatalf("revoked kid k1 lost after concurrent apply: %+v", gotList)
	}
}

func TestApplyListsForwardProgressionAndGrantsMonotonic(t *testing.T) {
	lp := newLivePair(t)
	m, _ := liveMode(t, lp, Config{})
	m.mu.Lock()
	m.lists = map[string]*RevocationList{}
	m.listSeq = map[string]int64{}
	m.mu.Unlock()

	now := time.Now().Unix()
	peerB := &PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: now - 10, Exp: now + 300, Kid: "k1"}

	v1 := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 1, now, now+600, "open", nil, nil))
	v2 := signTestRevList(t, lp.priv, "k1", lp.iss,
		makeRevClaims(lp.iss, 2, now, now+600, "closed",
			[]any{map[string]any{"kind": "instance", "id": insB, "at": now + 10}}, nil))

	m.ApplyLists([]string{v1})
	if m.TrafficPolicy() != "open" || peersDoc(t, m)["traffic"] != "open" {
		t.Fatalf("after v1: pol=%q doc=%v", m.TrafficPolicy(), peersDoc(t, m))
	}
	if code := Step8(peerB, testMesh, map[string]*RevocationList{testMesh: m.ownList()}, now); code != "" {
		t.Fatalf("after v1: Step8=%q, want empty", code)
	}

	m.ApplyLists([]string{v2})
	if m.TrafficPolicy() != "closed" || peersDoc(t, m)["traffic"] != "closed" {
		t.Fatalf("after v2: pol=%q doc=%v", m.TrafficPolicy(), peersDoc(t, m))
	}
	if code := Step8(peerB, testMesh, map[string]*RevocationList{testMesh: m.ownList()}, now); code != "revoked" {
		t.Fatalf("after v2: Step8=%q, want revoked", code)
	}

	// Grants progression v3 (policy_rev=1 granting insB) -> v4 (policy_rev=2 revoking insB).
	c3 := makeRevClaims(lp.iss, 3, now, now+600, "closed", nil, nil)
	c3["policy_mode"] = "grants"
	c3["rules"] = map[string]any{
		"v": 1, "sub": insA, "policy_rev": 1, "attended": true,
		"peers": map[string]any{strings.Repeat("b", 32): 3},
	}
	c4 := makeRevClaims(lp.iss, 4, now, now+600, "closed", nil, nil)
	c4["policy_mode"] = "grants"
	c4["rules"] = map[string]any{
		"v": 1, "sub": insA, "policy_rev": 2, "attended": true,
		"peers": map[string]any{},
	}
	m.ApplyLists([]string{signTestRevList(t, lp.priv, "k1", lp.iss, c3)})
	if !m.LinkAllowed(testMesh, insB) {
		t.Fatalf("after v3 grants: insB should be allowed")
	}
	m.ApplyLists([]string{signTestRevList(t, lp.priv, "k1", lp.iss, c4)})
	if m.LinkAllowed(testMesh, insB) {
		t.Fatalf("after v4 grants: insB should be denied")
	}
	if rules := m.RulesNow(); rules == nil || rules.Rev.Int64() != 2 {
		t.Fatalf("after v4 grants: RulesNow=%+v, want rev 2", rules)
	}
	if doc := peersDoc(t, m); doc["policy_mode"] != "grants" || doc["rules"] != "ok" {
		t.Fatalf("after v4 grants: peers.json=%v", doc)
	}
}
