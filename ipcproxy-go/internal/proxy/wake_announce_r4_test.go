package proxy

import (
	"context"
	"encoding/json"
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
)

type r4CursorRunner struct {
	fn func(ctx context.Context, bin string, args []string) error
}

func (r *r4CursorRunner) Run(ctx context.Context, bin string, args []string) error {
	return r.fn(ctx, bin, args)
}

func extractRefFromPointer(text string) string {
	if idx := strings.Index(text, "ref "); idx >= 0 {
		fields := strings.Fields(text[idx+4:])
		if len(fields) > 0 {
			return strings.TrimRight(fields[0], ".,;:)]")
		}
	}
	return ""
}

// TestAllFourControllersDeliverNowWhileRunningWakeFails exercises the per-wake completion
// contract across ALL 4 MCP auto-wake controllers (grok, codex, cursor, opencode):
//   - Carol is slowed with a message waiting in the inbox.
//   - Bob's wake A is running in-flight.
//   - deliver-now is pressed for Carol while A is still running.
//   - A fails on its first try, Carol runs and succeeds, A is retried once more and succeeds,
//     and later Dora writes and is woken cleanly with nothing stuck in inFlightMsgs.
func TestAllFourControllersDeliverNowWhileRunningWakeFails(t *testing.T) {
	for _, kind := range []string{"grok", "codex", "cursor", "opencode"} {
		kind := kind
		t.Run(kind, func(t *testing.T) {
			if kind == "cursor" {
				t.Setenv(harness.CursorAutoWakeEnv, "1")
			}
			f := newMCPFixture(t, kind)
			cellsFile := filepath.Join(t.TempDir(), "cells.json")
			writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q]}`+"\n", mcpTestIID, mcpTestIID))
			f.ep.mcpMu.Lock()
			f.ep.cellsPath = cellsFile
			f.ep.mcpMu.Unlock()

			// Small-limit brake (Limit=1) so Carol can be slowed cleanly in 1 exchange.
			cfg := DefaultWakeBrakeConfig()
			cfg.Limit = 1
			cfg.SlowInterval = 10 * time.Minute
			cfg.StatePath = WakeBrakeStatePath(f.attachDir, mcpTestIID)
			b, err := NewWakeBrake(cfg)
			if err != nil {
				t.Fatal(err)
			}
			f.ep.wakeBrake = b
			f.ep.setBrakeBaseConfig(cfg)

			mCarolWarm := "01R4CWRM01.L1"
			mCarol := "01R4CAROL1.L1"
			mBob := "01R4BOB001.L1"
			mDora := "01R4DORA01.L1"
			rCarolWarm := agyattach.ShortRef(mCarolWarm)
			rCarol := agyattach.ShortRef(mCarol)
			rBob := agyattach.ShortRef(mBob)
			rDora := agyattach.ShortRef(mDora)

			bobEntered := make(chan struct{})
			bobRelease := make(chan struct{})
			var bobEnteredOnce sync.Once

			var mu sync.Mutex
			attempts := map[string]int{}
			succeeded := map[string]int{}

			handleWake := func(ref string) (fail bool) {
				mu.Lock()
				attempts[ref]++
				n := attempts[ref]
				mu.Unlock()

				if ref == rBob && n == 1 {
					bobEnteredOnce.Do(func() { close(bobEntered) })
					<-bobRelease
					return true // A fails on its first try!
				}
				// Simulate the cell reading the message on success (required by Grok read confirmation).
				_, _ = f.ep.inbox.Read(ref)
				mu.Lock()
				succeeded[ref]++
				mu.Unlock()
				return false
			}

			switch kind {
			case "grok":
				const grokSID = "11111111-2222-3333-4444-555555555555"
				f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
					Enabled:   true,
					SessionID: grokSID,
					Bin:       "/fake/grok",
					Timeout:   5 * time.Second,
					ExecResume: func(_ context.Context, _ string, args []string, _ string, _ []string) ([]byte, error) {
						ref := extractRefFromPointer(strings.Join(args, " "))
						if handleWake(ref) {
							return nil, &harness.UncertainErr{Err: fmt.Errorf("grok wake A failed")}
						}
						return []byte(`{"type":"result","session_id":"` + grokSID + `","result":"ok"}`), nil
					},
				})
			case "codex":
				bindPath := filepath.Join(f.attachDir, "bindings.json")
				bindJSON := `{"sessions":{"thr_0123456789abcdef":{"instance_id":"` + mcpTestIID + `","harness":"codex","proxy_kind":"mcp-attach"}}}`
				if err := os.WriteFile(bindPath, []byte(bindJSON), 0o600); err != nil {
					t.Fatal(err)
				}
				f.ep.setCodexWakeConfig(codexWakeConfig{
					enabled: true,
					execBin: "/fake/codex",
					wakeFn: func(_ context.Context, _ string, pointer string) (string, string, error) {
						ref := extractRefFromPointer(pointer)
						if handleWake(ref) {
							return "exec", "resume", fmt.Errorf("codex wake A failed")
						}
						return "exec", "resume", nil
					},
				})
			case "cursor":
				f.ep.setCursorWakerForTest(&harness.CursorWaker{
					ChatID:   "chat_r4_cursor_01",
					LookPath: func(string) (string, error) { return "/bin/cursor-agent", nil },
					Runner: &r4CursorRunner{
						fn: func(_ context.Context, _ string, args []string) error {
							ref := extractRefFromPointer(strings.Join(args, " "))
							if handleWake(ref) {
								return &harness.UncertainErr{Err: fmt.Errorf("cursor wake A failed")}
							}
							return nil
						},
					},
				})
			case "opencode":
				m := newMockOpenCodeForkServer(t, "ses_r4_oc_01", `C:\work\proj`)
				m.replyText = ""
				m.mu.Lock()
				m.onPrompt = func(_ string, ref, _ string) {
					if handleWake(ref) {
						m.mu.Lock()
						m.waitStatus = 500
						m.mu.Unlock()
					} else {
						m.mu.Lock()
						m.waitStatus = 0
						m.mu.Unlock()
					}
				}
				m.mu.Unlock()
				w, _ := newTestForkWaker(t, m.srv.URL, "ses_r4_oc_01")
				f.ep.setOpenCodeWaker(w)
			}

			waitSucc := func(ref string, want int) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					mu.Lock()
					got := succeeded[ref]
					mu.Unlock()
					if got >= want {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
				mu.Lock()
				t.Fatalf("[%s] timed out waiting for %s succeeded>=%d (attempts=%v succeeded=%v)", kind, ref, want, attempts, succeeded)
				mu.Unlock()
			}

			// 1. Slow Carol: 1 ping-pong wake hits Limit=1, then mCarol is delayed by brake.
			f.ep.wakeBrake.RecordSend("carol")
			if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "warm"), mCarolWarm, deliverOpts{info: &deliverInfo{}}) {
				t.Fatal("carol warm deliver failed")
			}
			waitSucc(rCarolWarm, 1)

			f.ep.wakeBrake.RecordSend("carol")
			if !f.p.Deliver("carol (in Team)", "", "direct", agyWakeRelayText("carol", "slowed carol"), mCarol, deliverOpts{info: &deliverInfo{}}) {
				t.Fatal("carol slowed deliver failed")
			}
			// Confirm Carol is slowed and mCarol is unannounced.
			if st := f.ep.wakeBrake.Status(); len(st.SlowedPeers) != 1 {
				t.Fatalf("[%s] expected carol slowed, got %+v", kind, st)
			}

			// 2. Bob sends wake A; wait until A is actively running inside the wake driver.
			if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", "bob wake A"), mBob, deliverOpts{info: &deliverInfo{}}) {
				t.Fatal("bob deliver failed")
			}
			select {
			case <-bobEntered:
			case <-time.After(3 * time.Second):
				t.Fatalf("[%s] bob wake A never started", kind)
			}

			// 3. While Bob's wake A is running, press POST /v1/wake/deliver-now for Carol!
			code, dn, _ := f.req(t, http.MethodPost, "/v1/wake/deliver-now", f.ep.token, "", map[string]any{"peer": "carol"})
			if code != 200 || dn["ok"] != true {
				t.Fatalf("[%s] deliver-now failed: code=%d body=%v", kind, code, dn)
			}

			// 4. Release Bob's wake A to FAIL!
			close(bobRelease)

			// Carol MUST be announced, and Bob's wake A MUST be tried once more (2nd try) and succeed!
			waitSucc(rCarol, 1)
			waitSucc(rBob, 1)

			// 5. Later Dora writes -> Dora MUST be woken and announced!
			if !f.p.Deliver("dora (in Team)", "", "direct", agyWakeRelayText("dora", "hi from dora"), mDora, deliverOpts{info: &deliverInfo{}}) {
				t.Fatal("dora deliver failed")
			}
			waitSucc(rDora, 1)

			// Wait briefly for final makeWakeDone cleanup, then assert all 3 announced and 0 stuck in inFlightMsgs.
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				f.ep.mcpMu.Lock()
				inFlight := len(f.ep.inFlightMsgs)
				f.ep.mcpMu.Unlock()
				annBob, _, _ := f.ep.inbox.IsAnnounced(mBob)
				annCarol, _, _ := f.ep.inbox.IsAnnounced(mCarol)
				annDora, _, _ := f.ep.inbox.IsAnnounced(mDora)
				if inFlight == 0 && annBob && annCarol && annDora {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}

			f.ep.mcpMu.Lock()
			stuck := len(f.ep.inFlightMsgs)
			f.ep.mcpMu.Unlock()
			if stuck != 0 {
				t.Fatalf("[%s] leaked %d entries in inFlightMsgs", kind, stuck)
			}
			mu.Lock()
			bobTries := attempts[rBob]
			mu.Unlock()
			if bobTries != 2 {
				t.Fatalf("[%s] expected Bob wake A to fail once and succeed on 2nd try (attempts=2), got %d", kind, bobTries)
			}
		})
	}
}

// TestMCPAttachRestartWhileWakeOffThenOnSingleBulkWake verifies that if messages are stored
// while waking is OFF, the proxy restarts (while waking is still OFF), and waking is later
// switched ON + GET /v1/status polled, exactly ONE bulk wake fires naming the oldest message.
func TestMCPAttachRestartWhileWakeOffThenOnSingleBulkWake(t *testing.T) {
	f, m, cellsFile := setupOpenCodeAnnounceFixture(t, "ses_r4_rstoff_01")

	// 1. Switch wake OFF and store 3 messages -> 0 wakes, stored with Announced == nil.
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake_off":["`+mcpTestIID+`"]}`)
	var mids []string
	for i := 1; i <= 3; i++ {
		mid := fmt.Sprintf("01R4OFF%03d.L1", i)
		mids = append(mids, mid)
		if !f.p.Deliver("bob (in Team)", "", "direct", agyWakeRelayText("bob", fmt.Sprintf("off %d", i)), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d while off failed", i)
		}
	}

	// 2. Restart proxy (fresh mcpAttachEndpoint on same attachDir + inboxDir) while wake is STILL OFF!
	f.ep.stop()

	var mu sync.Mutex
	var promptedRefs []string
	m.mu.Lock()
	m.onPrompt = func(_ string, r, _ string) {
		mu.Lock()
		promptedRefs = append(promptedRefs, r)
		mu.Unlock()
	}
	m.mu.Unlock()

	ep2, err := newMCPAttachEndpoint(f.p, f.attachDir, f.inboxDir, mcpTestIID, openCodeHarnessName)
	if err != nil {
		t.Fatalf("newMCPAttachEndpoint: %v", err)
	}
	ep2.mcpMu.Lock()
	ep2.cellsPath = cellsFile
	ep2.mcpMu.Unlock()
	w2, _ := newTestForkWaker(t, m.srv.URL, "ses_r4_rstoff_01")
	ep2.setOpenCodeWaker(w2)
	if err := ep2.start(); err != nil {
		t.Fatalf("ep2.start: %v", err)
	}
	t.Cleanup(ep2.stop)
	f.ep = ep2

	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	if len(promptedRefs) != 0 {
		t.Fatalf("expected 0 wakes while still off after restart, got %v", promptedRefs)
	}
	mu.Unlock()

	// 3. Switch wake ON and poll GET /v1/status -> EXACTLY 1 bulk wake naming the oldest!
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	code, _, _ := f.req(t, http.MethodGet, "/v1/status", ep2.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/status code=%d", code)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(promptedRefs)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := append([]string(nil), promptedRefs...)
	mu.Unlock()
	wantOldest := agyattach.ShortRef(mids[0])
	if len(got) != 1 || got[0] != wantOldest {
		t.Fatalf("restart-while-off then wake-on with 3 stored messages must produce exactly 1 wake (%s), got %d: %v", wantOldest, len(got), got)
	}
	rem, err := ep2.inbox.UnannouncedUnread()
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 unannounced unread after bulk wake, got %d (err=%v)", len(rem), err)
	}
}

func countProxyLogEvents(stateDir, evName, key, val string) int {
	raw, err := os.ReadFile(filepath.Join(stateDir, "proxy.log"))
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev["ev"] != evName {
			continue
		}
		if key != "" && ev[key] != val {
			continue
		}
		n++
	}
	return n
}

// r5 test (a): untried program version with 3 messages from 3 senders ->
// at most 3 dispatches, 0 dispatches during a quiet 0.5s window, and all 3 announced once allowed!
func TestMCPAttachUntriedVersionStopsDrainAndRecoversAfterConsent(t *testing.T) {
	f, m, cellsFile := setupOpenCodeAnnounceFixture(t, "ses_r5_untried_01")
	m.version = "2.6.8" // untried version

	var mu sync.Mutex
	prompted := map[string]int{}
	m.mu.Lock()
	m.onPrompt = func(_ string, ref, _ string) {
		mu.Lock()
		prompted[ref]++
		mu.Unlock()
	}
	m.mu.Unlock()

	mids := []string{"01R5UNT001.L1", "01R5UNT002.L1", "01R5UNT003.L1"}
	senders := []string{"alice", "bob", "carol"}
	for i, mid := range mids {
		if !f.p.Deliver(senders[i]+" (in Team)", "", "direct", agyWakeRelayText(senders[i], "hi"), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d failed", i)
		}
		f.ep.openCodeWakeCtrl.waitIdle()
	}

	beforeQuiet := countProxyLogEvents(f.p.State, "delivered", "delivery", "inbox+opencode_fork_wake")
	if beforeQuiet > 3 {
		t.Fatalf("expected at most 3 dispatches before quiet window, got %d", beforeQuiet)
	}
	time.Sleep(500 * time.Millisecond)
	afterQuiet := countProxyLogEvents(f.p.State, "delivered", "delivery", "inbox+opencode_fork_wake")
	if afterQuiet != beforeQuiet {
		t.Fatalf("expected 0 dispatches during 0.5s quiet window, jumped %d -> %d", beforeQuiet, afterQuiet)
	}

	// Allow version 2.6.8 and call POST /v1/wake/retry-untried -> all 3 messages announced!
	writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"wake_allowed_untried_version":{%q:"2.6.8"}}`+"\n", mcpTestIID, mcpTestIID))
	code, body, _ := f.req(t, http.MethodPost, "/v1/wake/retry-untried", f.ep.token, "", map[string]any{})
	if code != 200 || body["triggered"] != true {
		t.Fatalf("retry-untried = (%d, %v), want 200 triggered=true", code, body)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rem, _ := f.ep.inbox.UnannouncedUnread()
		if len(rem) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, mid := range mids {
		ann, found, err := f.ep.inbox.IsAnnounced(mid)
		if err != nil || !found || !ann {
			t.Fatalf("message %s not announced after version consent: ann=%v found=%v err=%v", mid, ann, found, err)
		}
	}
}

// r5 test (b): drafts full (32 pending drafts) with 3 messages from 3 senders ->
// at most 3 dispatches, 0 dispatches during a quiet 0.5s window; after discarding 1 draft + new msg -> all announced!
func TestMCPAttachDraftsFullStopsDrainAndRecoversAfterDiscard(t *testing.T) {
	f, m, _ := setupOpenCodeAnnounceFixture(t, "ses_r5_drafts_01")

	var mu sync.Mutex
	prompted := map[string]int{}
	m.mu.Lock()
	m.onPrompt = func(_ string, ref, _ string) {
		mu.Lock()
		prompted[ref]++
		mu.Unlock()
	}
	m.mu.Unlock()

	// Fill all 32 pending draft slots.
	for i := 1; i <= maxPendingWakeDrafts; i++ {
		if !f.ep.recordPendingWakeDraft(fmt.Sprintf("01R5DRF%03d.L1", i), "peer", openCodeHarnessName, "draft text", false) {
			t.Fatalf("failed to seed draft %d", i)
		}
	}

	mids := []string{"01R5DFM001.L1", "01R5DFM002.L1", "01R5DFM003.L1"}
	senders := []string{"alice", "bob", "carol"}
	for i, mid := range mids {
		if !f.p.Deliver(senders[i]+" (in Team)", "", "direct", agyWakeRelayText(senders[i], "hi"), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d failed", i)
		}
		f.ep.openCodeWakeCtrl.waitIdle()
	}

	beforeQuiet := countProxyLogEvents(f.p.State, "delivered", "delivery", "inbox+opencode_fork_wake")
	if beforeQuiet > 3 {
		t.Fatalf("expected at most 3 dispatches when drafts full, got %d", beforeQuiet)
	}
	time.Sleep(500 * time.Millisecond)
	afterQuiet := countProxyLogEvents(f.p.State, "delivered", "delivery", "inbox+opencode_fork_wake")
	if afterQuiet != beforeQuiet {
		t.Fatalf("expected 0 dispatches during 0.5s quiet window when drafts full, jumped %d -> %d", beforeQuiet, afterQuiet)
	}

	// Discard 1 draft and deliver a new message -> all 4 messages are announced!
	f.ep.mcpMu.Lock()
	f.ep.deletePendingDraftLocked("01R5DRF001.L1")
	f.ep.mcpMu.Unlock()

	m4 := "01R5DFM004.L1"
	if !f.p.Deliver("dora (in Team)", "", "direct", agyWakeRelayText("dora", "hi dora"), m4, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("dora deliver failed")
	}

	allMids := append(mids, m4)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rem, _ := f.ep.inbox.UnannouncedUnread()
		if len(rem) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, mid := range allMids {
		ann, found, err := f.ep.inbox.IsAnnounced(mid)
		if err != nil || !found || !ann {
			t.Fatalf("message %s not announced after draft discard: ann=%v found=%v err=%v", mid, ann, found, err)
		}
	}
}

// r5 test (c): brake OFF (slow_down_replies_off), wake A blocked, 4 messages arriving ->
// at most 1 dispatch per message while A runs (zero spin), and all 5 announced after A ends!
func TestMCPAttachBrakeOffBlockedWakeFourArrivalsNoSpin(t *testing.T) {
	f, m, cellsFile := setupOpenCodeAnnounceFixture(t, "ses_r5_brkoff_01")
	writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"slow_down_replies_off":[%q]}`+"\n", mcpTestIID, mcpTestIID))

	mA := "01R5BKA000.L1"
	rA := agyattach.ShortRef(mA)
	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	var enteredOnce sync.Once

	m.mu.Lock()
	m.onPrompt = func(_ string, ref, _ string) {
		if ref == rA {
			enteredOnce.Do(func() { close(enteredA) })
			<-releaseA
		}
	}
	m.mu.Unlock()

	if !f.p.Deliver("alice (in Team)", "", "direct", agyWakeRelayText("alice", "wake A"), mA, deliverOpts{info: &deliverInfo{}}) {
		t.Fatal("mA deliver failed")
	}
	select {
	case <-enteredA:
	case <-time.After(3 * time.Second):
		t.Fatal("wake A never started")
	}

	// While A is blocked and brake is OFF, deliver 4 more messages.
	others := []string{"01R5BKM001.L1", "01R5BKM002.L1", "01R5BKM003.L1", "01R5BKM004.L1"}
	senders := []string{"bob", "carol", "dora", "erin"}
	for i, mid := range others {
		if !f.p.Deliver(senders[i]+" (in Team)", "", "direct", agyWakeRelayText(senders[i], "hi"), mid, deliverOpts{info: &deliverInfo{}}) {
			t.Fatalf("deliver %d failed", i)
		}
	}

	// Confirm zero spin while A is still blocked: at most 1 dispatch per message (<= 5 total) and 0 growth over 250ms.
	dispatches1 := countProxyLogEvents(f.p.State, "delivered", "delivery", "inbox+opencode_fork_wake")
	if dispatches1 > 5 {
		t.Fatalf("expected at most 5 dispatches (1 per message) while A blocked, got %d", dispatches1)
	}
	time.Sleep(250 * time.Millisecond)
	dispatches2 := countProxyLogEvents(f.p.State, "delivered", "delivery", "inbox+opencode_fork_wake")
	if dispatches2 != dispatches1 {
		t.Fatalf("spin detected while A blocked with brake OFF: dispatches grew %d -> %d", dispatches1, dispatches2)
	}

	// Release A -> all 5 messages are announced!
	close(releaseA)
	allMids := append([]string{mA}, others...)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rem, _ := f.ep.inbox.UnannouncedUnread()
		if len(rem) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, mid := range allMids {
		ann, found, err := f.ep.inbox.IsAnnounced(mid)
		if err != nil || !found || !ann {
			t.Fatalf("message %s not announced after A finished: ann=%v found=%v err=%v", mid, ann, found, err)
		}
	}
}
