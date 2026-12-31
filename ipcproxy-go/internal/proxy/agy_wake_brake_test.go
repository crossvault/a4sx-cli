package proxy

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func agyWakeRelayText(from, body string) string {
	return harness.RelayFirst + from + " (mesh)]\n" + body + "\n" + harness.RelayLast + "m1]"
}

func initAgySendableProxy(p *Proxy) {
	p.flows = NewFlowSource(p, "", nil)
	p.routes = map[string]*Route{}
	p.outbox = NewOMap[string, outboxEnt]()
	p.windows = map[winKey]*window{}
	p.dstate = NewOMap[string, *dstate]()
	p.unconfGone = NewOMap[string, float64]()
	p.nativeOut = NewOMap[string, string]()
	p.senderPend = NewOMap[string, senderPending]()
	p.swept = NewOMap[string, sweptEnt]()
	p.queues = map[string][]*queueItem{}
	p.draining = map[string]bool{}
	p.sentCopy = NewOMap[string, *sentCopyEnt]()
}

func agySendFromBound(t *testing.T, f *agyFixture, to, text string) {
	t.Helper()
	h := f.auth(map[string]string{"X-A4sx-Host": f.host, "Content-Type": "application/json"})
	code, m := f.req(t, http.MethodPost, "/v1/send", h, fmt.Sprintf(`{"to":%q,"text":%q}`, to, text))
	if code != 200 || m["ok"] != true {
		t.Fatalf("POST /v1/send to %q failed: code=%d body=%v", to, code, m)
	}
}

func agyReadFromBound(t *testing.T, f *agyFixture, msgID string) {
	t.Helper()
	h := f.auth(map[string]string{"X-A4sx-Host": f.host})
	code, m := f.req(t, http.MethodGet, "/v1/messages/"+agyattach.ShortRef(msgID), h, "")
	if code != 200 {
		t.Fatalf("GET /v1/messages/%s failed: code=%d body=%v", agyattach.ShortRef(msgID), code, m)
	}
}

func TestAgyAttachWakeBrakeNormalWork20In10MinNeverSlowed(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	for i := 1; i <= 20; i++ {
		agySendFromBound(t, f, "bob", fmt.Sprintf("reply %d", i))
		msgID := fmt.Sprintf("01AGYNORM%02d.L1", i)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("msg %d", i)), msgID, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d returned false", i)
		}
		agyReadFromBound(t, f, msgID)
	}
	if f.runner.startCalls != 20 {
		t.Fatalf("expected all 20 normal-work messages to push, got startCalls=%d", f.runner.startCalls)
	}

	code, st := f.req(t, http.MethodGet, "/v1/status", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if code != 200 {
		t.Fatalf("status code=%d body=%v", code, st)
	}
	wb, ok := st["wake_brake"].(map[string]any)
	if !ok {
		t.Fatalf("GET /v1/status missing wake_brake object: %v", st)
	}
	if wb["enabled"] != true {
		t.Fatalf("expected wake_brake.enabled=true, got %v", wb)
	}
	if slowed, _ := wb["slowed_peers"].([]any); len(slowed) != 0 {
		t.Fatalf("expected 0 slowed peers during normal 20/10m work, got %v", slowed)
	}
}

func TestAgyAttachWakeBrakePairPingPongSlowsAfter30AndDeliverNowAndLivePolicy(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	// 30 alternating exchanges push normally; 31st triggers the shared per-pair WakeBrake.
	for i := 1; i <= 30; i++ {
		agySendFromBound(t, f, "bob", fmt.Sprintf("pong %d", i))
		msgID := fmt.Sprintf("01AGYPP%03d.L1", i)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("ping %d", i)), msgID, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d returned false", i)
		}
		agyReadFromBound(t, f, msgID)
	}
	if f.runner.startCalls != 30 {
		t.Fatalf("expected 30 pushes before limit, got %d", f.runner.startCalls)
	}

	// 31st alternating message from bob: stored safely (never dropped), deliver returns true, NO push wake.
	agySendFromBound(t, f, "bob", "pong 31")
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ping 31"), "01AGYPP031.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("31st deliver should still store and return true")
	}
	if f.runner.startCalls != 30 {
		t.Fatalf("expected 31st ping-pong message to be slowed by WakeBrake (startCalls=30), got %d", f.runner.startCalls)
	}

	// Other peer (carol) is isolated and still pushes immediately.
	if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "hi from carol"), "01AGYCAR01.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("carol deliver should succeed")
	}
	if f.runner.startCalls != 31 {
		t.Fatalf("expected carol to be isolated and push immediately (startCalls=31), got %d", f.runner.startCalls)
	}

	// GET /v1/status reports bob as slowed.
	h := f.auth(map[string]string{"X-A4sx-Host": f.host})
	code, st := f.req(t, http.MethodGet, "/v1/status", h, "")
	if code != 200 {
		t.Fatalf("status code=%d", code)
	}
	wb, ok := st["wake_brake"].(map[string]any)
	if !ok {
		t.Fatalf("GET /v1/status missing wake_brake: %v", st)
	}
	slowed, _ := wb["slowed_peers"].([]any)
	if len(slowed) != 1 {
		t.Fatalf("expected 1 slowed peer (bob), got %v", slowed)
	}

	// Auth & Origin checks on POST /v1/wake/deliver-now.
	if code, _ := f.req(t, http.MethodPost, "/v1/wake/deliver-now", map[string]string{"Origin": "https://evil.example"}, `{}`); code != 403 {
		t.Fatalf("deliver-now Origin check = %d; want 403", code)
	}
	if code, _ := f.req(t, http.MethodPost, "/v1/wake/deliver-now", map[string]string{"Authorization": "Bearer wrong"}, `{}`); code != 401 {
		t.Fatalf("deliver-now Auth check = %d; want 401", code)
	}

	// POST /v1/wake/deliver-now triggers ONE immediate coalesced push for bob while keeping brake active.
	code, dn := f.req(t, http.MethodPost, "/v1/wake/deliver-now", f.auth(map[string]string{"Content-Type": "application/json"}), `{"peer":"bob"}`)
	if code != 200 || dn["ok"] != true {
		t.Fatalf("deliver-now failed: code=%d body=%v", code, dn)
	}
	delivN, _ := pyjson.Int(dn["delivered"])
	if delivN != 1 {
		t.Fatalf("expected deliver-now delivered=1, got %v", dn)
	}
	if f.runner.startCalls != 32 {
		t.Fatalf("expected deliver-now to push once (startCalls=32), got %d", f.runner.startCalls)
	}

	// Live cells.json slow_down_replies_off disables brake without restart.
	cellsPath := filepath.Join(t.TempDir(), "cells.json")
	f.ep.cellsPath = cellsPath
	if err := os.WriteFile(cellsPath, []byte(`{"v":1,"cells":[],"slow_down_replies_off":["`+agyTestIID+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, st = f.req(t, http.MethodGet, "/v1/status", h, "")
	if code != 200 {
		t.Fatalf("status after slow_down_replies_off: %d", code)
	}
	wb, _ = st["wake_brake"].(map[string]any)
	if wb["enabled"] != false {
		t.Fatalf("expected slow_down_replies_off to disable wake_brake live, got %v", wb)
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ping 32"), "01AGYPP032.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("32nd deliver should succeed")
	}
	if f.runner.startCalls != 33 {
		t.Fatalf("expected push after slow_down_replies_off (startCalls=33), got %d", f.runner.startCalls)
	}
}

func TestAgyAttachWakeBrakeUnattendedCircleSlowsAfter120(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	clk := newBrakeClock(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC))
	f.ep.wakeBrake = newTestWakeBrake(t, WakeBrakeStatePath(f.dir, agyTestIID), clk, nil)

	// Advance past the 15-minute human-silence threshold so unattended reply-chain rule applies.
	clk.Advance(16 * time.Minute)

	// 3-cell circle: outbound to bob, inbound from carol (dodges per-pair rule for carol).
	for i := 1; i <= 120; i++ {
		agySendFromBound(t, f, "bob", fmt.Sprintf("fwd %d", i))
		msgID := fmt.Sprintf("01AGYCIR%03d.L1", i)
		if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", fmt.Sprintf("hop %d", i)), msgID, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d returned false", i)
		}
		agyReadFromBound(t, f, msgID)
		clk.Advance(20 * time.Second)
	}
	if f.runner.startCalls != 120 {
		t.Fatalf("expected 120 pushes before unattended limit, got %d", f.runner.startCalls)
	}

	// 121st message from carol is slowed by unattended rule (stored, not pushed).
	agySendFromBound(t, f, "bob", "fwd 121")
	if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "hop 121"), "01AGYCIR121.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("121st deliver should store and return true")
	}
	if f.runner.startCalls != 120 {
		t.Fatalf("expected 121st unattended circle message to be slowed (startCalls=120), got %d", f.runner.startCalls)
	}
}

func TestAgyAttachWakeBrakePreStartFailureRollsBackAndPostStartCounts(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	// Configure a tiny limit=2 on the test brake to verify exact counting vs rollback.
	clk := newBrakeClock(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	cfg := DefaultWakeBrakeConfig()
	cfg.Limit = 2
	cfg.StatePath = WakeBrakeStatePath(f.dir, agyTestIID)
	cfg.Clock = clk.Now
	b, err := NewWakeBrake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.ep.wakeBrake = b
	f.ep.brakeBaseCfg = cfg

	// 1. Successful alternating wake #1 (count = 1/2).
	agySendFromBound(t, f, "bob", "r1")
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "m1"), "01AGYCNT01.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("m1 failed")
	}
	agyReadFromBound(t, f, "01AGYCNT01.L1")

	// 2. Pre-start failure (started=false, runErr!=nil): MUST roll back and not consume slot #2.
	agySendFromBound(t, f, "bob", "r2")
	f.runner.setRun(false, fmt.Errorf("exec spawn failed"))
	if f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "m2-prestart"), "01AGYCNT02.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected pre-start failure to return false")
	}
	f.ep.drainWG.Wait()

	// 3. Post-start failure (started=true, runErr!=nil): MUST count as slot #2 (count = 2/2).
	f.runner.setRun(true, fmt.Errorf("timeout after start"))
	if f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "m3-poststart"), "01AGYCNT03.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected post-start uncertain error to return false")
	}
	f.ep.drainWG.Wait()
	agyReadFromBound(t, f, "01AGYCNT03.L1")

	// 4. Next alternating message from bob hits limit=2 and is slowed (no 4th push attempt).
	agySendFromBound(t, f, "bob", "r4")
	f.runner.setRun(true, nil)
	callsBefore := f.runner.getStartCalls()
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "m4-slowed"), "01AGYCNT04.L1", deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("m4 should be stored and return true")
	}
	if got := f.runner.getStartCalls(); got != callsBefore {
		t.Fatalf("expected m4 to be slowed after 2 counted wakes, startCalls jumped %d -> %d", callsBefore, got)
	}
}

// agyAnnounceTestRunner is a thread-safe CommandRunner for testing store-backed announcement
// ordering, blocking in-flight wakes, and failed wake behavior.
type agyAnnounceTestRunner struct {
	mu           sync.Mutex
	helpOut      string
	pushedRefs   []string
	attemptCount map[string]int
	totalAttempt int
	failStarted  bool
	failErr      error
	failByRef    map[string]error // optional per-ref failure injection
	onPush       func(ref string) // optional hook invoked right before returning success
	blockRef     string
	enteredBlock chan struct{}
	releaseBlock chan struct{}
	enteredOnce  sync.Once
}

func newAgyAnnounceTestRunner() *agyAnnounceTestRunner {
	return &agyAnnounceTestRunner{
		helpOut: "Usage: agentapi send-message [--title=<title>] [--as-user [--model=<m>]] <recipient_id> <content>\n",
	}
}

func (r *agyAnnounceTestRunner) RunOutput(_ context.Context, _ string, _ []string) ([]byte, error) {
	return []byte(r.helpOut), nil
}

func extractRefFromSendArgs(args []string) string {
	if len(args) >= 5 {
		ptr := args[4]
		if idx := strings.Index(ptr, "ref "); idx >= 0 {
			fields := strings.Fields(ptr[idx+4:])
			if len(fields) > 0 {
				return strings.TrimRight(fields[0], ".,;:)]")
			}
		}
	}
	return ""
}

func (r *agyAnnounceTestRunner) StartAndWait(_ context.Context, _ string, args []string) (bool, error) {
	ref := extractRefFromSendArgs(args)
	r.mu.Lock()
	blockRef := r.blockRef
	entered := r.enteredBlock
	release := r.releaseBlock
	failStarted := r.failStarted
	failErr := r.failErr
	if failErr == nil && r.failByRef != nil {
		failErr = r.failByRef[ref]
	}
	onPush := r.onPush
	r.mu.Unlock()

	if blockRef != "" && ref == blockRef {
		if entered != nil {
			r.enteredOnce.Do(func() { close(entered) })
		}
		if release != nil {
			<-release
		}
	}

	r.mu.Lock()
	if r.attemptCount == nil {
		r.attemptCount = map[string]int{}
	}
	r.attemptCount[ref]++
	r.totalAttempt++
	if failErr == nil && r.failByRef != nil {
		failErr = r.failByRef[ref]
	}
	if failErr != nil {
		r.mu.Unlock()
		return failStarted, failErr
	}
	r.pushedRefs = append(r.pushedRefs, ref)
	r.mu.Unlock()
	if onPush != nil {
		onPush(ref)
	}
	return true, nil
}

func (r *agyAnnounceTestRunner) refs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.pushedRefs))
	copy(out, r.pushedRefs)
	return out
}

func (r *agyAnnounceTestRunner) waitRefs(t *testing.T, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		got := r.refs()
		if len(got) >= want {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := r.refs()
	t.Fatalf("timed out waiting for %d announced refs, got %d: %v", want, len(got), got)
	return nil
}

func TestAgyAttachAnnounceM1M2M3OneSenderDuringWake(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	rr := newAgyAnnounceTestRunner()
	m1, m2, m3 := "01AGYONE001.L1", "01AGYONE002.L1", "01AGYONE003.L1"
	r1, r2, r3 := agyattach.ShortRef(m1), agyattach.ShortRef(m2), agyattach.ShortRef(m3)
	rr.blockRef = r1
	rr.enteredBlock = make(chan struct{})
	rr.releaseBlock = make(chan struct{})
	f.ep.runner = rr

	// Start M1 delivery; it blocks inside DeliverPointer (in-flight).
	m1Done := make(chan bool, 1)
	go func() {
		m1Done <- f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 1"), m1, deliverOpts{info: &deliverInfo{}})
	}()
	select {
	case <-rr.enteredBlock:
	case <-time.After(3 * time.Second):
		t.Fatal("M1 never entered DeliverPointer")
	}

	// M2 and M3 arrive from the SAME sender while M1 is in flight -> both coalesce into store.
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 2"), m2, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M2 deliver failed")
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 3"), m3, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M3 deliver failed")
	}

	// Reading M1 via GET /v1/messages/<ref1> returns other_unread_refs [r2, r3] oldest-first
	// and MUST NOT mark M2 or M3 as announced.
	h := f.auth(map[string]string{"X-A4sx-Host": f.host})
	code, body := f.req(t, http.MethodGet, "/v1/messages/"+r1, h, "")
	if code != 200 {
		t.Fatalf("GET /v1/messages/%s code=%d body=%v", r1, code, body)
	}
	rawOther, ok := body["other_unread_refs"].([]any)
	if !ok || len(rawOther) != 2 || rawOther[0] != r2 || rawOther[1] != r3 {
		t.Fatalf("other_unread_refs = %v, want [%s %s]", body["other_unread_refs"], r2, r3)
	}
	for _, id := range []string{m2, m3} {
		sm, err := f.ep.store.ReadMessage(id)
		if err != nil {
			t.Fatalf("ReadMessage(%s): %v", id, err)
		}
		if sm.IsAnnounced() || sm.Read {
			t.Fatalf("listing %s in other_unread_refs must not mark it announced or read: %+v", id, sm)
		}
	}

	// Release M1 -> M1 finishes, then M2 and M3 are both announced in oldest-first order.
	close(rr.releaseBlock)
	if !<-m1Done {
		t.Fatal("M1 deliver returned false")
	}

	got := rr.waitRefs(t, 3, 3*time.Second)
	if len(got) != 3 || got[0] != r1 || got[1] != r2 || got[2] != r3 {
		t.Fatalf("announced refs = %v, want [%s %s %s]", got, r1, r2, r3)
	}
	for _, id := range []string{m1, m2, m3} {
		sm, err := f.ep.store.ReadMessage(id)
		if err != nil {
			t.Fatalf("ReadMessage(%s): %v", id, err)
		}
		if !sm.IsAnnounced() {
			t.Fatalf("message %s should be marked announced in store", id)
		}
	}
}

func TestAgyAttachAnnounceTwoSendersDuringWake(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	rr := newAgyAnnounceTestRunner()
	m1, m2, m3, m4, m5 := "01AGYTWO001.L1", "01AGYTWO002.L1", "01AGYTWO003.L1", "01AGYTWO004.L1", "01AGYTWO005.L1"
	r1, r2, r3, r4, r5 := agyattach.ShortRef(m1), agyattach.ShortRef(m2), agyattach.ShortRef(m3), agyattach.ShortRef(m4), agyattach.ShortRef(m5)
	rr.blockRef = r1
	rr.enteredBlock = make(chan struct{})
	rr.releaseBlock = make(chan struct{})
	f.ep.runner = rr

	m1Done := make(chan bool, 1)
	go func() {
		m1Done <- f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "b1"), m1, deliverOpts{info: &deliverInfo{}})
	}()
	select {
	case <-rr.enteredBlock:
	case <-time.After(3 * time.Second):
		t.Fatal("M1 never entered DeliverPointer")
	}

	// Interleaved messages from bob and carol while M1 is in flight.
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "b2"), m2, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M2 failed")
	}
	if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "c1"), m3, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M3 failed")
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "b3"), m4, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M4 failed")
	}
	if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "c2"), m5, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M5 failed")
	}

	close(rr.releaseBlock)
	if !<-m1Done {
		t.Fatal("M1 deliver returned false")
	}

	got := rr.waitRefs(t, 5, 3*time.Second)
	want := []string{r1, r2, r3, r4, r5}
	if len(got) != len(want) {
		t.Fatalf("announced refs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("announced refs[%d] = %s, want %s (full: %v)", i, got[i], want[i], got)
		}
	}
}

func TestAgyAttachAnnounceSurvivesRestart(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	// Stop the first endpoint before seeding unannounced messages (simulating crash between store.Put and wake).
	f.ep.stop()

	m1, m2 := "01AGYRST001.L1", "01AGYRST002.L1"
	r1, r2 := agyattach.ShortRef(m1), agyattach.ShortRef(m2)
	if _, err := f.ep.store.Put(agyattach.StoredMessage{MsgID: m1, From: "bob", To: "cella", Body: "before restart 1", Announced: agyattach.BoolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ep.store.Put(agyattach.StoredMessage{MsgID: m2, From: "carol", To: "cella", Body: "before restart 2", Announced: agyattach.BoolPtr(false)}); err != nil {
		t.Fatal(err)
	}

	rr := newAgyAnnounceTestRunner()
	ep2 := newAgyEndpoint(f.p, f.dir, agyTestIID, []string{
		"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242",
		"ANTIGRAVITY_CSRF_TOKEN=test-csrf-token",
	})
	ep2.runner = rr
	ep2.binPath = f.ep.binPath
	ep2.verifyFn = f.ep.verifyFn
	if err := ep2.start(); err != nil {
		t.Fatalf("ep2.start: %v", err)
	}
	t.Cleanup(ep2.stop)

	got := rr.waitRefs(t, 2, 3*time.Second)
	if len(got) != 2 || got[0] != r1 || got[1] != r2 {
		t.Fatalf("post-restart announced refs = %v, want [%s %s]", got, r1, r2)
	}
	for _, id := range []string{m1, m2} {
		waitAgyAnnounced(t, ep2.store, id, 2*time.Second)
	}
}

func waitAgyAnnounced(t *testing.T, st *agyattach.Store, msgID string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		sm, err := st.ReadMessage(msgID)
		if err == nil && sm.IsAnnounced() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	sm, err := st.ReadMessage(msgID)
	t.Fatalf("message %s not marked announced within %v (err=%v, announced=%v)", msgID, timeout, err, sm.IsAnnounced())
}

func TestAgyAttachFailedWakeNotMarkedAnnounced(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	rr := newAgyAnnounceTestRunner()
	f.ep.runner = rr

	m1, m2, m3, m4 := "01AGYFLW001.L1", "01AGYFLW002.L1", "01AGYFLW003.L1", "01AGYFLW004.L1"
	r1, r2, r3, r4 := agyattach.ShortRef(m1), agyattach.ShortRef(m2), agyattach.ShortRef(m3), agyattach.ShortRef(m4)

	// 1. Pre-start failure on M1: must NOT be marked announced, then recovers when M3 succeeds.
	rr.mu.Lock()
	rr.failStarted = false
	rr.failErr = fmt.Errorf("spawn failed")
	rr.mu.Unlock()
	if f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "fail1"), m1, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected M1 pre-start failure to return false")
	}
	sm1, err := f.ep.store.ReadMessage(m1)
	if err != nil {
		t.Fatal(err)
	}
	if sm1.IsAnnounced() {
		t.Fatal("M1 must NOT be marked announced after failed wake")
	}

	rr.mu.Lock()
	rr.failErr = nil
	rr.mu.Unlock()
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ok3"), m3, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected M3 deliver to succeed")
	}
	got := rr.waitRefs(t, 2, 3*time.Second)
	seen := map[string]bool{}
	for _, r := range got {
		seen[r] = true
	}
	if !seen[r1] || !seen[r3] {
		t.Fatalf("after pre-start recovery, announced refs = %v, want both %s and %s", got, r1, r3)
	}

	// 2. Post-start uncertain failure on M2: must NOT be marked announced either, then recovers when M4 succeeds.
	rr.mu.Lock()
	rr.failStarted = true
	rr.failErr = fmt.Errorf("timeout after start")
	rr.mu.Unlock()
	if f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "fail2"), m2, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected M2 post-start failure to return false")
	}
	sm2, err := f.ep.store.ReadMessage(m2)
	if err != nil {
		t.Fatal(err)
	}
	if sm2.IsAnnounced() {
		t.Fatal("M2 must NOT be marked announced after failed wake")
	}

	rr.mu.Lock()
	rr.failErr = nil
	rr.mu.Unlock()
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ok4"), m4, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected M4 deliver to succeed")
	}
	got = rr.waitRefs(t, 4, 3*time.Second)
	f.ep.drainWG.Wait()
	seen = map[string]bool{}
	for _, r := range got {
		seen[r] = true
	}
	if len(got) != 4 || !seen[r1] || !seen[r2] || !seen[r3] || !seen[r4] {
		t.Fatalf("announced refs = %v, want all 4 of {%s, %s, %s, %s}", got, r1, r2, r3, r4)
	}
	for _, id := range []string{m1, m2, m3, m4} {
		waitAgyAnnounced(t, f.ep.store, id, 2*time.Second)
	}
}

func TestAgyAttachSlowedBrakeAnnouncesAfterWaitEnds(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	rr := newAgyAnnounceTestRunner()
	f.ep.runner = rr

	// Small-limit / short-slow-interval brake (never raising production limits) to test timer firing end-to-end.
	cfg := DefaultWakeBrakeConfig()
	cfg.Limit = 2
	cfg.SlowInterval = 150 * time.Millisecond
	cfg.StatePath = WakeBrakeStatePath(f.dir, agyTestIID)
	b, err := NewWakeBrake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.ep.wakeBrake = b
	f.ep.brakeBaseCfg = cfg

	// 2 alternating exchanges -> reach limit=2.
	for i := 1; i <= 2; i++ {
		agySendFromBound(t, f, "bob", fmt.Sprintf("reply %d", i))
		mid := fmt.Sprintf("01AGYSLW%03d.L1", i)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("msg %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d failed", i)
		}
		agyReadFromBound(t, f, mid)
	}
	if len(rr.refs()) != 2 {
		t.Fatalf("expected 2 initial pushes, got %v", rr.refs())
	}

	// 3rd and 4th messages from bob arrive while slowed -> stored unread & unannounced, NOT pushed immediately.
	m3, m4 := "01AGYSLW003.L1", "01AGYSLW004.L1"
	r3, r4 := agyattach.ShortRef(m3), agyattach.ShortRef(m4)
	agySendFromBound(t, f, "bob", "reply 3")
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 3"), m3, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("m3 deliver failed")
	}
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "msg 4"), m4, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("m4 deliver failed")
	}
	if len(rr.refs()) != 2 {
		t.Fatalf("expected m3 and m4 to be delayed by slowed brake, got pushes=%v", rr.refs())
	}

	// Wait for slowed timer ticks: oldest unannounced (m3) is announced first, then m4 on the next tick!
	got := rr.waitRefs(t, 4, 3*time.Second)
	if got[2] != r3 || got[3] != r4 {
		t.Fatalf("slowed announcements = %v, want m3=%s then m4=%s", got[2:], r3, r4)
	}
	for _, id := range []string{m3, m4} {
		waitAgyAnnounced(t, f.ep.store, id, 2*time.Second)
	}
}

func TestAgyAttachFullStoreRecoveryAfterRead(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	rr := newAgyAnnounceTestRunner()
	f.ep.runner = rr

	// Fill per-sender unread quota (MaxStoredPerSender = 16) without reading.
	var mids []string
	for i := 1; i <= agyattach.MaxStoredPerSender; i++ {
		mid := fmt.Sprintf("01AGYFUL%03d.L1", i)
		mids = append(mids, mid)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("fill %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d/%d failed", i, agyattach.MaxStoredPerSender)
		}
	}

	// 17th message from bob must be refused with queue_full (quota unchanged!).
	info := &deliverInfo{}
	if f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "overflow 17"), "01AGYFUL017.L1", deliverOpts{info: info}) {
		t.Fatal("expected 17th unread message from bob to be refused")
	}
	if info.Drop != "queue_full" {
		t.Fatalf("overflow drop reason = %q, want queue_full", info.Drop)
	}

	// Cell reads all 16 messages via GET /v1/messages/<ref>, emptying the unread quota.
	for _, mid := range mids {
		agyReadFromBound(t, f, mid)
	}
	_, unread, err := f.ep.store.Stats()
	if err != nil || unread != 0 {
		t.Fatalf("after reading all 16, unread=%d err=%v, want 0", unread, err)
	}

	// Subsequent send from bob succeeds and is announced!
	recoverMid := "01AGYFUL018.L1"
	recoverRef := agyattach.ShortRef(recoverMid)
	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "recovered 18"), recoverMid, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected post-read send to succeed")
	}
	got := rr.waitRefs(t, agyattach.MaxStoredPerSender+1, 3*time.Second)
	if got[len(got)-1] != recoverRef {
		t.Fatalf("last announced ref = %s, want %s", got[len(got)-1], recoverRef)
	}
	sm, err := f.ep.store.ReadMessage(recoverMid)
	if err != nil || !sm.IsAnnounced() {
		t.Fatalf("recovered message %s announced=%v err=%v, want true", recoverMid, sm.IsAnnounced(), err)
	}
}

// Blocker #1 test (agy-attach): when MarkAnnounced fails to write disk (read-only store dir),
// the message is recorded in announcedMem and drain stops -> EXACTLY 1 wake, no endless loop!
func TestAgyAttachMarkAnnouncedWriteErrorSingleWake(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("chmod read-only test requires non-root")
	}
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	rr := newAgyAnnounceTestRunner()
	f.ep.runner = rr

	m1 := "01AGYRO0001.L1"
	r1 := agyattach.ShortRef(m1)
	storePath := f.ep.store.Path()
	storeDir := filepath.Dir(storePath)
	t.Cleanup(func() {
		_ = os.Chmod(storeDir, 0o700)
		_ = os.Chmod(storePath, 0o600)
	})

	// Make store dir read-only DURING the push so Put succeeds, push succeeds, and MarkAnnounced fails to write!
	rr.onPush = func(ref string) {
		if ref == r1 {
			_ = os.Chmod(storePath, 0o400)
			_ = os.Chmod(storeDir, 0o500)
		}
	}

	if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "ro msg"), m1, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("M1 deliver should succeed (push succeeded)")
	}
	// Give any stray drain loop plenty of time to fire if broken.
	time.Sleep(150 * time.Millisecond)

	got := rr.refs()
	if len(got) != 1 || got[0] != r1 {
		t.Fatalf("expected exactly 1 wake on MarkAnnounced write error, got %d: %v", len(got), got)
	}
	// announcedMem must treat M1 as already announced so subsequent drainNextUnannounced also does 0 wakes.
	f.ep.drainNextUnannounced("")
	time.Sleep(50 * time.Millisecond)
	if len(rr.refs()) != 1 {
		t.Fatalf("expected announcedMem to prevent re-wake, got %d wakes", len(rr.refs()))
	}
}

// Blocker #2 test (a): Bob's wake fails after starting while Carol's message arrived during it -> Carol IS announced!
func TestAgyAttachFailedWakeStillAnnouncesWaitingSecondSender(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	rr := newAgyAnnounceTestRunner()
	mBob, mCarol := "01AGYFBOB01.L1", "01AGYFCAR01.L1"
	rBob, rCarol := agyattach.ShortRef(mBob), agyattach.ShortRef(mCarol)
	rr.blockRef = rBob
	rr.enteredBlock = make(chan struct{})
	rr.releaseBlock = make(chan struct{})
	rr.failStarted = true
	rr.failByRef = map[string]error{rBob: fmt.Errorf("bob wake failed after start")}
	f.ep.runner = rr

	bobDone := make(chan bool, 1)
	go func() {
		bobDone <- f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "from bob"), mBob, deliverOpts{info: &deliverInfo{}})
	}()
	select {
	case <-rr.enteredBlock:
	case <-time.After(3 * time.Second):
		t.Fatal("Bob never entered DeliverPointer")
	}

	// Carol's message arrives while Bob's wake is in-flight -> coalesced into store.
	if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "from carol"), mCarol, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("Carol deliver failed")
	}

	// Release Bob -> Bob's wake fails, drain continues and announces Carol!
	close(rr.releaseBlock)
	if <-bobDone {
		t.Fatal("expected Bob deliver to return false on wake failure")
	}

	got := rr.waitRefs(t, 1, 3*time.Second)
	f.ep.drainWG.Wait()
	if len(got) != 1 || got[0] != rCarol {
		t.Fatalf("expected Carol (%s) to be announced after Bob failed, got %v", rCarol, got)
	}
	smBob, _ := f.ep.store.ReadMessage(mBob)
	if smBob.IsAnnounced() {
		t.Fatal("failed Bob message must NOT be marked announced")
	}
	waitAgyAnnounced(t, f.ep.store, mCarol, 2*time.Second)
}

// Blocker #2 test (b): a message that ALWAYS fails with other messages behind it ->
// failing message tried once, other messages behind it ARE announced, no loop!
func TestAgyAttachAlwaysFailingMessageDoesNotBlockOthersOrLoop(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	mBad, mGood1, mGood2 := "01AGYBAD001.L1", "01AGYGOD001.L1", "01AGYGOD002.L1"
	rBad, rGood1, rGood2 := agyattach.ShortRef(mBad), agyattach.ShortRef(mGood1), agyattach.ShortRef(mGood2)

	// Seed 3 unannounced messages in store (bad one is oldest!), then trigger drain.
	for _, m := range []agyattach.StoredMessage{
		{MsgID: mBad, From: "bob", To: "cella", Body: "always fails", Announced: agyattach.BoolPtr(false)},
		{MsgID: mGood1, From: "carol", To: "cella", Body: "good 1", Announced: agyattach.BoolPtr(false)},
		{MsgID: mGood2, From: "bob", To: "cella", Body: "good 2", Announced: agyattach.BoolPtr(false)},
	} {
		if _, err := f.ep.store.Put(m); err != nil {
			t.Fatal(err)
		}
	}

	rr := newAgyAnnounceTestRunner()
	rr.failStarted = false
	rr.failByRef = map[string]error{rBad: fmt.Errorf("permanent failure for mBad")}
	f.ep.runner = rr

	f.ep.drainNextUnannounced("")
	got := rr.waitRefs(t, 2, 3*time.Second)
	time.Sleep(100 * time.Millisecond)
	got = rr.refs()
	if len(got) != 2 || got[0] != rGood1 || got[1] != rGood2 {
		t.Fatalf("expected [rGood1 rGood2] = [%s %s], got %v", rGood1, rGood2, got)
	}
	smBad, _ := f.ep.store.ReadMessage(mBad)
	if smBad.IsAnnounced() {
		t.Fatal("mBad must remain unannounced")
	}
}

// Blocker #3 test (agy-attach): old pre-1.0.8 store (missing "announced" field) with 24 unread
// messages produces EXACTLY 1 bulk wake naming the oldest, marks all 24 announced, and
// GET /v1/messages/<oldest> returns other_unread_refs!
func TestAgyAttachLegacyStoreMissingAnnouncedSingleBulkWake(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.ep.stop()

	// Seed 24 unread messages across 2 senders (12 each, within MaxStoredPerSender=16) with Announced == nil
	// (simulating a pre-1.0.8 store JSON without the "announced" field).
	var mids []string
	for i := 1; i <= 24; i++ {
		sender := "bob"
		if i%2 == 0 {
			sender = "carol"
		}
		mid := fmt.Sprintf("01AGYLEG%03d.L1", i)
		mids = append(mids, mid)
		if _, err := f.ep.store.Put(agyattach.StoredMessage{
			MsgID: mid, From: sender, To: "cella", Body: fmt.Sprintf("legacy %d", i),
			Announced: nil,
		}); err != nil {
			t.Fatalf("seed legacy %d: %v", i, err)
		}
	}

	rr := newAgyAnnounceTestRunner()
	ep2 := newAgyEndpoint(f.p, f.dir, agyTestIID, []string{
		"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:4242",
		"ANTIGRAVITY_CSRF_TOKEN=test-csrf-token",
	})
	ep2.runner = rr
	ep2.binPath = f.ep.binPath
	ep2.verifyFn = f.ep.verifyFn
	if err := ep2.start(); err != nil {
		t.Fatalf("ep2.start: %v", err)
	}
	t.Cleanup(ep2.stop)

	got := rr.waitRefs(t, 1, 3*time.Second)
	time.Sleep(150 * time.Millisecond)
	got = rr.refs()
	wantOldest := agyattach.ShortRef(mids[0])
	if len(got) != 1 || got[0] != wantOldest {
		t.Fatalf("legacy 24 unread messages must produce exactly 1 wake naming oldest (%s), got %d: %v", wantOldest, len(got), got)
	}
	// All 24 must now be marked announced in the store.
	rem, err := ep2.store.UnannouncedUnread()
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 unannounced unread after bulk wake, got %d (err=%v)", len(rem), err)
	}
	// Reading the oldest message via GET /v1/messages/<ref> surfaces other_unread_refs.
	other := ep2.store.OtherUnreadRefs(mids[0], agyattach.DefaultStatusLimit)
	if len(other) != agyattach.DefaultStatusLimit || other[0] != agyattach.ShortRef(mids[1]) {
		t.Fatalf("expected %d other_unread_refs starting with %s, got len=%d", agyattach.DefaultStatusLimit, agyattach.ShortRef(mids[1]), len(other))
	}
}

// r3 cap test (agy-attach): 16 messages where every wake fails = at most 32 started wakes!
func TestAgyAttachSixteenFailingMessagesAtMost32Wakes(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)

	rr := newAgyAnnounceTestRunner()
	rr.failStarted = true
	rr.failErr = fmt.Errorf("always fails after start")
	f.ep.runner = rr

	for i := 1; i <= 16; i++ {
		mid := fmt.Sprintf("01AGYCAP%03d.L1", i)
		// Deliver may return false (direct failed wake) or true (pull_coalesced while background drain is in flight).
		_ = f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("fail %d", i)), mid, deliverOpts{info: &deliverInfo{}})
	}
	time.Sleep(250 * time.Millisecond)

	rr.mu.Lock()
	total := rr.totalAttempt
	maxPerMsg := 0
	for _, n := range rr.attemptCount {
		if n > maxPerMsg {
			maxPerMsg = n
		}
	}
	rr.mu.Unlock()
	if total > 32 {
		t.Fatalf("16 failing messages fired %d wakes, want <= 32", total)
	}
	if maxPerMsg > maxWakeTriesPerMsg {
		t.Fatalf("max wakes per msg_id = %d, want <= %d", maxPerMsg, maxWakeTriesPerMsg)
	}
}

// r3 cap test: 1 always-failing message with 10 good messages behind it =
// at most 2 tries for the failing message, and all 10 good messages announced!
func TestAgyAttachOneAlwaysFailingWithTenGoodBehindIt(t *testing.T) {
	f := newAgyFixture(t, true)
	initAgySendableProxy(f.p)
	f.p.byName["carol"] = "Icarol"

	mBad := "01AGYBADTEN.L1"
	rBad := agyattach.ShortRef(mBad)

	rr := newAgyAnnounceTestRunner()
	rr.failStarted = true
	rr.failByRef = map[string]error{rBad: fmt.Errorf("permanent failure")}
	f.ep.runner = rr

	// Deliver the always-failing message first.
	if f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "always bad"), mBad, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("expected mBad to fail")
	}

	// Deliver 10 good messages behind it (across both senders).
	var goodRefs []string
	for i := 1; i <= 10; i++ {
		sender := "carol"
		if i%2 == 0 {
			sender = "bob"
		}
		mid := fmt.Sprintf("01AGYGD%03d.L1", i)
		goodRefs = append(goodRefs, agyattach.ShortRef(mid))
		if !f.p.Deliver(sender+" (in Team)", "", "direct", agyWakeRelayText(sender, fmt.Sprintf("good %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("good deliver %d failed", i)
		}
	}

	got := rr.waitRefs(t, 10, 3*time.Second)
	time.Sleep(150 * time.Millisecond)

	seen := map[string]bool{}
	for _, r := range got {
		seen[r] = true
	}
	for _, gr := range goodRefs {
		if !seen[gr] {
			t.Fatalf("good ref %s was not announced (got %v)", gr, got)
		}
	}
	rr.mu.Lock()
	badTries := rr.attemptCount[rBad]
	rr.mu.Unlock()
	if badTries > maxWakeTriesPerMsg {
		t.Fatalf("always-failing message tried %d times, want <= %d", badTries, maxWakeTriesPerMsg)
	}
}
