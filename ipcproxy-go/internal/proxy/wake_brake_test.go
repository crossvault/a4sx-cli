package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

type brakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newBrakeClock(t time.Time) *brakeClock { return &brakeClock{t: t.UTC()} }
func (c *brakeClock) Now() time.Time        { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *brakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestWakeBrake(t *testing.T, statePath string, clk *brakeClock, events *[]string) *WakeBrake {
	t.Helper()
	cfg := DefaultWakeBrakeConfig()
	cfg.StatePath = statePath
	cfg.Clock = clk.Now
	if events != nil {
		cfg.OnEvent = func(ev string, kv ...any) {
			*events = append(*events, ev)
		}
	}
	b, err := NewWakeBrake(cfg)
	if err != nil {
		t.Fatalf("NewWakeBrake: %v", err)
	}
	return b
}

func TestWakeBrakePairPingPongSlowsAfter30AndIsolatesOtherPeers(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	var events []string
	b := newTestWakeBrake(t, "", clk, &events)

	// 30 ping-pong turns within 10 minutes are allowed.
	for i := 1; i <= 30; i++ {
		b.RecordSend("cell-b")
		dec := b.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("0000000000%02d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("turn %d: got Allow=%v Slowed=%v; want Allow=true Slowed=false", i, dec.Allow, dec.Slowed)
		}
		b.FinishWake(true)
		clk.Advance(5 * time.Second)
	}

	// 31st ping-pong wake exceeds 30 in 10m -> slows cell-b only!
	b.RecordSend("cell-b")
	dec31 := b.DecideWake("cell-b", "m-31", "000000000031")
	if dec31.Allow || !dec31.Slowed || !dec31.JustSlowed {
		t.Fatalf("turn 31: got Allow=%v Slowed=%v JustSlowed=%v; want false/true/true", dec31.Allow, dec31.Slowed, dec31.JustSlowed)
	}
	wantReason := "This chat and \u00abcell-b\u00bb keep answering each other. Messages from \u00abcell-b\u00bb now arrive every 10 minutes."
	if dec31.Reason != wantReason {
		t.Fatalf("reason = %q; want verbatim %q", dec31.Reason, wantReason)
	}
	if dec31.WaitDuration != 10*time.Minute {
		t.Fatalf("WaitDuration = %v; want 10m", dec31.WaitDuration)
	}

	// A second message from cell-b while slowed does NOT emit a second JustSlowed event.
	dec32 := b.DecideWake("cell-b", "m-32", "000000000032")
	if dec32.Allow || !dec32.Slowed || dec32.JustSlowed {
		t.Fatalf("turn 32: got Allow=%v Slowed=%v JustSlowed=%v; want false/true/false", dec32.Allow, dec32.Slowed, dec32.JustSlowed)
	}
	slowCount := 0
	for _, ev := range events {
		if ev == "wake_brake_slowed" {
			slowCount++
		}
	}
	if slowCount != 1 {
		t.Fatalf("wake_brake_slowed emitted %d times; want 1", slowCount)
	}

	// Another sender (cell-c) wakes IMMEDIATELY as always!
	b.RecordSend("cell-c")
	decC := b.DecideWake("cell-c", "mc-1", "ccccccccccc1")
	if !decC.Allow || decC.Slowed {
		t.Fatalf("cell-c while cell-b slowed: got Allow=%v Slowed=%v; want true/false", decC.Allow, decC.Slowed)
	}
	b.FinishWake(true)

	// After 10m, ONE coalesced wake fires for cell-b.
	clk.Advance(10 * time.Minute)
	decDue := b.DecideWake("cell-b", "m-33", "000000000033")
	if !decDue.Allow || !decDue.Slowed {
		t.Fatalf("at +10m: got Allow=%v Slowed=%v; want true/true", decDue.Allow, decDue.Slowed)
	}
	b.FinishWake(true)

	// Immediately after that wake, cell-b waits another 10m.
	b.RecordSend("cell-b")
	decAfter := b.DecideWake("cell-b", "m-34", "000000000034")
	if decAfter.Allow || !decAfter.Slowed {
		t.Fatalf("immediately after +10m wake: got Allow=%v Slowed=%v; want false/true", decAfter.Allow, decAfter.Slowed)
	}

	// Status exposes exact verbatim strings and labels.
	st := b.Status()
	if st.State != "slowed" || st.Peer != "cell-b" || st.Reason != wantReason {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.DeliverNowLabel != "Deliver now" || st.SwitchLabel != "Slow down endless replies" {
		t.Fatalf("unexpected labels: deliver=%q switch=%q", st.DeliverNowLabel, st.SwitchLabel)
	}
}

func TestWakeBrakeOneWayMessagesDoNotCount(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)

	// 100 messages from cell-b WITHOUT this chat ever replying -> NEVER counted or slowed!
	for i := 1; i <= 100; i++ {
		dec := b.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed || dec.WakesInWin != 0 {
			t.Fatalf("one-way msg %d: Allow=%v Slowed=%v WakesInWin=%d; want true/false/0", i, dec.Allow, dec.Slowed, dec.WakesInWin)
		}
		b.FinishWake(true)
		clk.Advance(time.Second)
	}
}

func TestWakeBrakeNormalWork20In10MinNeverSlowed(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)

	for i := 1; i <= 20; i++ {
		b.RecordSend("cell-b")
		dec := b.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("ordinary msg %d/20: Allow=%v Slowed=%v; want true/false", i, dec.Allow, dec.Slowed)
		}
		b.FinishWake(true)
		clk.Advance(30 * time.Second)
	}
	if st := b.Status(); st.State != "normal" {
		t.Fatalf("status after 20 msgs in 10m = %q; want normal", st.State)
	}
}

func TestWakeBrakeBusyCell5Partners200InHourNeverSlowed(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)
	partners := []string{"p1", "p2", "p3", "p4", "p5"}

	// 200 back-and-forth messages across 5 partners in 1 hour (18s apart = 40/partner/hour = ~6.7/partner/10m).
	for i := 0; i < 200; i++ {
		p := partners[i%len(partners)]
		b.RecordSend(p)
		dec := b.DecideWake(p, fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("busy msg %d (%s): Allow=%v Slowed=%v; want true/false", i, p, dec.Allow, dec.Slowed)
		}
		b.FinishWake(true)
		clk.Advance(18 * time.Second)
	}
	if st := b.Status(); st.State != "normal" || len(st.SlowedPeers) != 0 {
		t.Fatalf("busy cell status = %+v; want normal with 0 slowed peers", st)
	}
}

func TestWakeBrakeThreeCellsCircleNotCaughtByPairRule(t *testing.T) {
	// A -> B -> C -> A is NOT caught by the pair rule.
	// This test documents that exact honest behavior.
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	a := newTestWakeBrake(t, "", clk, nil)
	b := newTestWakeBrake(t, "", clk, nil)
	c := newTestWakeBrake(t, "", clk, nil)

	for lap := 1; lap <= 50; lap++ {
		a.RecordSend("cell-b")
		if dec := b.DecideWake("cell-a", fmt.Sprintf("ab-%d", lap), "aaaaaaaaaaa1"); !dec.Allow || dec.Slowed {
			t.Fatalf("lap %d: B unexpectedly slowed by A: %+v", lap, dec)
		}
		b.FinishWake(true)

		b.RecordSend("cell-c")
		if dec := c.DecideWake("cell-b", fmt.Sprintf("bc-%d", lap), "bbbbbbbbbbb1"); !dec.Allow || dec.Slowed {
			t.Fatalf("lap %d: C unexpectedly slowed by B: %+v", lap, dec)
		}
		c.FinishWake(true)

		c.RecordSend("cell-a")
		if dec := a.DecideWake("cell-c", fmt.Sprintf("ca-%d", lap), "ccccccccccc1"); !dec.Allow || dec.Slowed {
			t.Fatalf("lap %d: A unexpectedly slowed by C: %+v", lap, dec)
		}
		a.FinishWake(true)

		clk.Advance(time.Second)
	}
	if a.Status().State != "normal" || b.Status().State != "normal" || c.Status().State != "normal" {
		t.Fatalf("expected all 3 circle cells normal under pair rule, got A=%s B=%s C=%s",
			a.Status().State, b.Status().State, c.Status().State)
	}
}

func TestWakeBrakeRestartMidCountAndMidSlowedState(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "wake_brake", "ins_Restart01.json")
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))

	b1 := newTestWakeBrake(t, statePath, clk, nil)
	for i := 1; i <= 20; i++ {
		b1.RecordSend("cell-b")
		dec := b1.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow {
			t.Fatalf("pre-restart turn %d blocked", i)
		}
		b1.FinishWake(true)
		clk.Advance(time.Second)
	}
	// Send #21 before restart so sent_since_last_wake must also survive restart!
	b1.RecordSend("cell-b")

	// Restart proxy #1 -> reload from disk.
	b2 := newTestWakeBrake(t, statePath, clk, nil)
	dec21 := b2.DecideWake("cell-b", "m-21", "000000000021")
	if !dec21.Allow || dec21.WakesInWin != 21 {
		t.Fatalf("post-restart turn 21: Allow=%v WakesInWin=%d; want true/21", dec21.Allow, dec21.WakesInWin)
	}
	b2.FinishWake(true)

	// Reach 30 and trip slowed on 31.
	for i := 22; i <= 30; i++ {
		b2.RecordSend("cell-b")
		dec := b2.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow {
			t.Fatalf("turn %d unexpectedly blocked", i)
		}
		b2.FinishWake(true)
		clk.Advance(time.Second)
	}
	b2.RecordSend("cell-b")
	dec31 := b2.DecideWake("cell-b", "m-31", "000000000031")
	if dec31.Allow || !dec31.Slowed || !dec31.JustSlowed {
		t.Fatalf("turn 31: want slowed, got %+v", dec31)
	}

	// Restart proxy #2 in the middle of slowed state!
	b3 := newTestWakeBrake(t, statePath, clk, nil)
	st := b3.Status()
	if st.State != "slowed" || st.Peer != "cell-b" || st.WakesInWindow != 30 {
		t.Fatalf("restarted slowed status = %+v; want slowed cell-b count=30", st)
	}
	pt := b3.PendingTimers()
	if wait, ok := pt["cell-b"]; !ok || wait != 10*time.Minute {
		t.Fatalf("restarted pending timers = %v; want cell-b=10m", pt)
	}
	// Still blocked right after restart.
	clk.Advance(2 * time.Minute)
	decBlocked := b3.DecideWake("cell-b", "m-32", "000000000032")
	if decBlocked.Allow || !decBlocked.Slowed || decBlocked.WaitDuration != 8*time.Minute {
		t.Fatalf("at +2m after restart: Allow=%v Slowed=%v Wait=%v; want false/true/8m",
			decBlocked.Allow, decBlocked.Slowed, decBlocked.WaitDuration)
	}
}

func TestWakeBrakeAutoRecoveryQuiet30mAndNo24HourEscalation(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	var events []string
	b := newTestWakeBrake(t, "", clk, &events)

	// Trip slowed state at t=0.
	for i := 1; i <= 30; i++ {
		b.RecordSend("cell-b")
		b.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		b.FinishWake(true)
		clk.Advance(time.Second)
	}
	b.RecordSend("cell-b")
	if dec := b.DecideWake("cell-b", "m-31", "000000000031"); !dec.Slowed {
		t.Fatalf("expected slowed")
	}

	// Simulate 25 HOURS of continuous ping-pong (1 coalesced wake every 10m = 3 wakes / 30m).
	// Verify: (a) stays slowed (3 is NOT < 3), (b) NO 24-hour escalation (stays 10m, exact verbatim sentence!).
	wantReason := "This chat and \u00abcell-b\u00bb keep answering each other. Messages from \u00abcell-b\u00bb now arrive every 10 minutes."
	for step := 1; step <= 25*6; step++ {
		clk.Advance(10 * time.Minute)
		b.RecordSend("cell-b")
		dec := b.DecideWake("cell-b", fmt.Sprintf("s-%d", step), "aaaaaaaaaaa1")
		if !dec.Allow || !dec.Slowed {
			t.Fatalf("step %d (t=%dm): Allow=%v Slowed=%v; want true/true", step, step*10, dec.Allow, dec.Slowed)
		}
		if dec.Reason != wantReason {
			t.Fatalf("step %d: reason changed to %q; no 24h rule allowed!", step, dec.Reason)
		}
		b.FinishWake(true)
	}

	// Now go quiet for 30 minutes (0 ping-pong wakes) -> auto-recovers to normal!
	clk.Advance(30*time.Minute + time.Second)
	st := b.Status()
	if st.State != "normal" {
		t.Fatalf("after 30m quiet: status = %+v; want normal", st)
	}
	recovered := false
	for _, ev := range events {
		if ev == "wake_brake_recovered" {
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("expected wake_brake_recovered event")
	}
}

func TestWakeBrakeHumanActivityAndDeliverNowAndCoalescing(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)

	// Coalescing while in flight: 1 wake in flight coalesces 3 arriving messages into 1 pending wake.
	dec1 := b.DecideWake("peer-x", "c-1", "ccccccccccc1")
	if !dec1.Allow {
		t.Fatalf("first wake blocked")
	}
	for i := 2; i <= 4; i++ {
		dc := b.DecideWake("peer-x", fmt.Sprintf("c-%d", i), fmt.Sprintf("ccccccccccc%d", i))
		if dc.Allow || !dc.Coalesced {
			t.Fatalf("in-flight msg %d: Allow=%v Coalesced=%v; want false/true", i, dc.Allow, dc.Coalesced)
		}
	}
	next, hasNext := b.FinishWake(true)
	if !hasNext || next.MsgID != "c-4" || next.Ref != "ccccccccccc4" {
		t.Fatalf("FinishWake coalesced = (%+v, %v); want (c-4, true)", next, hasNext)
	}

	// Trip slowed for cell-b.
	for i := 1; i <= 30; i++ {
		b.RecordSend("cell-b")
		b.DecideWake("cell-b", fmt.Sprintf("m-%d", i), fmt.Sprintf("00000000%04d", i))
		b.FinishWake(true)
		clk.Advance(time.Second)
	}
	b.RecordSend("cell-b")
	b.DecideWake("cell-b", "m-31", "000000000031")

	// DeliverNow fires ONE immediate wake while KEEPING brake active and NOT resetting count.
	items := b.DeliverNow("cell-b")
	if len(items) != 1 || items[0].MsgID != "m-31" {
		t.Fatalf("DeliverNow = %+v; want [m-31]", items)
	}
	st := b.Status()
	if st.State != "slowed" || st.WakesInWindow != 30 {
		t.Fatalf("after DeliverNow: state=%s count=%d; want slowed/30", st.State, st.WakesInWindow)
	}

	// RecordHumanMessageID ignores a4sx wake IDs and recovers on genuine newer human message.
	if b.RecordHumanMessageID("msg_a4sx_deadbeef1234", clk.Now().UnixMilli()+5000) {
		t.Fatalf("msg_a4sx_* must NEVER count as human activity")
	}
	if b.Status().State != "slowed" {
		t.Fatalf("brake must remain slowed after msg_a4sx_*")
	}
	if !b.RecordHumanMessageID("msg_human_real_1", clk.Now().UnixMilli()+5000) {
		t.Fatalf("genuine human message should recover")
	}
	if b.Status().State != "normal" {
		t.Fatalf("expected normal after genuine human message, got %+v", b.Status())
	}

	// Failed wake rolls back optimistic count.
	b.RecordSend("cell-b")
	decFail := b.DecideWake("cell-b", "f-1", "fffffffffff1")
	if !decFail.Allow || decFail.WakesInWin != 1 {
		t.Fatalf("expected WakesInWin=1, got %+v", decFail)
	}
	b.FinishWake(false)
	b.RecordSend("cell-b")
	decRetry := b.DecideWake("cell-b", "f-2", "fffffffffff2")
	if !decRetry.Allow || decRetry.WakesInWin != 1 {
		t.Fatalf("after failed wake rollback expected WakesInWin=1, got %+v", decRetry)
	}
	b.FinishWake(true)
}

func TestWakeBrakeCanonicalPeerAndZeroConfigAndSymlink(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)

	// Varying casing / mesh suffix / whitespace cannot dodge the pair counter!
	variants := []string{"Cell-B", "cell-b (mesh)", " CELL-B ", "cell-b"}
	for i := 1; i <= 30; i++ {
		b.RecordSend(variants[i%len(variants)])
		dec := b.DecideWake(variants[(i+1)%len(variants)], fmt.Sprintf("v-%d", i), "vvvvvvvvvvv1")
		if !dec.Allow {
			t.Fatalf("variant turn %d blocked unexpectedly", i)
		}
		b.FinishWake(true)
		clk.Advance(time.Second)
	}
	b.RecordSend("cell-b")
	if dec := b.DecideWake("CELL-B (other)", "v-31", "vvvvvvvvvvv2"); dec.Allow || !dec.Slowed {
		t.Fatalf("variant turn 31 should be slowed; got %+v", dec)
	}

	// Zero config disables brake cleanly.
	cfgZero := WakeBrakeConfigFromEnvMap(map[string]string{WakeBrakeLimitEnv: "0"}, "", nil)
	bz, err := NewWakeBrake(cfgZero)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 50; i++ {
		bz.RecordSend("cell-b")
		if dec := bz.DecideWake("cell-b", fmt.Sprintf("z-%d", i), "zzzzzzzzzzz1"); !dec.Allow || dec.Slowed {
			t.Fatalf("limit=0 turn %d should never slow", i)
		}
		bz.FinishWake(true)
	}

	// cells.json slow_down_replies_off disables brake for this cell without restart (unified via cli.ReadCellAutoWakePolicy).
	dir := t.TempDir()
	cellsFile := filepath.Join(dir, "cells.json")
	if err := os.WriteFile(cellsFile, []byte(`{"cells":[],"slow_down_replies_off":["ins_CellOff01"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// On Windows WriteFile inherits dir ACL; check override only when private check passes.
	if runtime.GOOS != "windows" {
		got := readCellsJSONBrakeOverride(cellsFile, "ins_CellOff01", DefaultWakeBrakeConfig())
		if got.Enabled {
			t.Fatalf("expected slow_down_replies_off to disable brake")
		}
	}

	// Symlink state file must be refused on Unix (Windows symlinks often need privilege).
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "target.json")
		link := filepath.Join(dir, "link.json")
		_ = os.WriteFile(target, []byte("{}"), 0o600)
		if err := os.Symlink(target, link); err == nil {
			cfg := DefaultWakeBrakeConfig()
			cfg.StatePath = link
			if _, err := NewWakeBrake(cfg); !errors.Is(err, ErrWakeBrakeSymlink) {
				t.Fatalf("expected ErrWakeBrakeSymlink, got %v", err)
			}
		}
	}
}

func TestMCPAttachWakeBrakeHTTPStatusAndDeliverNow(t *testing.T) {
	var mu sync.Mutex
	var prompts []string
	var forkMeta map[string]any
	var forkPerms []openCodePermissionRule
	var humanMsgs []map[string]any
	var onWakePrompt func(id string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/info":
			_, _ = w.Write([]byte(`{"version":"2.6.7","pid":123}`))
		case r.Method == http.MethodGet && r.URL.Path == "/openapi.json":
			_, _ = w.Write([]byte(`{"openapi":"3.1.0","paths":{"/api/config":{"get":{}},"/api/session/{sessionID}":{"get":{},"patch":{},"delete":{}},"/api/session/{sessionID}/fork":{"post":{}},"/api/session/{sessionID}/prompt":{"post":{}},"/api/session/{sessionID}/message":{"get":{}},"/api/experimental/session/{sessionID}/wait":{"post":{}}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/config":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/session/ses_test1":
			_, _ = w.Write([]byte(`{"data":{"id":"ses_test1","location":{"directory":"/tmp"},"time":{"created":1,"updated":1}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/session/ses_test1/fork":
			_, _ = w.Write([]byte(`{"data":{"id":"ses_fork_b1","fork":{"sessionID":"ses_test1","boundary":{"type":"before","messageID":"msg_0"}},"location":{"directory":"/tmp"},"time":{"created":1,"updated":1}}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/session/ses_fork_b1":
			var req openCodeSessionPatchReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			forkMeta = req.Metadata
			forkPerms = req.Permissions
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/session/ses_fork_b1":
			mu.Lock()
			meta, perms := forkMeta, forkPerms
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"id": "ses_fork_b1", "fork": map[string]any{"sessionID": "ses_test1", "boundary": map[string]any{"type": "before", "messageID": "msg_0"}},
				"metadata": meta, "permissions": perms, "time": map[string]any{"created": 1, "updated": 1},
			}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/session/ses_fork_b1":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/session/ses_test1/message":
			mu.Lock()
			b, _ := json.Marshal(map[string]any{"data": humanMsgs})
			mu.Unlock()
			_, _ = w.Write(b)
		case r.Method == http.MethodPost && r.URL.Path == "/api/session/ses_fork_b1/prompt":
			var req openCodePromptReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			prompts = append(prompts, req.Text)
			cb := onWakePrompt
			mu.Unlock()
			if cb != nil {
				cb(strings.TrimPrefix(req.ID, openCodeWakeIDPrefix))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"id":        req.ID,
					"sessionID": "ses_fork_b1",
					"type":      "user",
					"delivery":  "queue",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/experimental/session/ses_fork_b1/wait":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/api/session/ses_fork_b1/message":
			_, _ = w.Write([]byte(`{"data":[],"cursor":{}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	f := newMCPFixture(t, "opencode")
	waker, err := NewOpenCodeWaker(OpenCodeWakeConfig{ServerURL: srv.URL, SessionID: "ses_test1"})
	if err != nil {
		t.Fatal(err)
	}
	f.ep.setOpenCodeWaker(waker)
	optInTestCellAutoWake(t, f.ep)
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	f.ep.wakeBrake = newTestWakeBrake(t, WakeBrakeStatePath(f.attachDir, mcpTestIID), clk, nil)
	mu.Lock()
	onWakePrompt = func(ref string) { _, _ = f.ep.inbox.Read(ref) }
	mu.Unlock()

	// Auth checks on POST /v1/wake/deliver-now (normal cell token ep.token + Host/Origin checks).
	if code, _, _ := f.req(t, http.MethodPost, "/v1/wake/deliver-now", "", "https://evil.example", nil); code != 403 {
		t.Fatalf("Origin check = %d; want 403", code)
	}
	if code, _, _ := f.req(t, http.MethodPost, "/v1/wake/deliver-now", "bad", "", nil); code != 401 {
		t.Fatalf("Auth check = %d; want 401", code)
	}
	// Host header check on deliver-now.
	{
		hreq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/wake/deliver-now", f.ep.port), strings.NewReader(`{}`))
		hreq.Host = "evil.example:1234"
		hreq.Header.Set("Authorization", "Bearer "+f.ep.token)
		hresp, herr := http.DefaultClient.Do(hreq)
		if herr != nil {
			t.Fatal(herr)
		}
		hresp.Body.Close()
		if hresp.StatusCode != 403 {
			t.Fatalf("Host check on deliver-now = %d; want 403", hresp.StatusCode)
		}
	}

	relay := func(body string) string {
		return harness.RelayFirst + "\n" + body + "\n" + harness.RelayLast
	}

	// Simulate 30 ping-pong wakes with cell-b.
	for i := 1; i <= 30; i++ {
		f.ep.wakeBrake.RecordSend("cell-b")
		msgID := fmt.Sprintf("msg_pp_%02d", i)
		if !f.p.deliverMCPAttach(nil, "cell-b (mesh)", "prompting", relay("ping"), msgID, deliverOpts{}) {
			t.Fatalf("deliverMCPAttach(%d) returned false", i)
		}
		f.ep.openCodeWakeCtrl.waitIdle()
		_ = f.ep.inbox.Ack(msgID)
		clk.Advance(time.Second)
	}
	mu.Lock()
	got30 := len(prompts)
	mu.Unlock()
	if got30 != 30 {
		t.Fatalf("prompts after 30 turns = %d; want 30", got30)
	}

	// 31st ping-pong wake slows cell-b; message MUST stay in inbox, NO 31st prompt, NO brake message into chat!
	f.ep.wakeBrake.RecordSend("cell-b")
	if !f.p.deliverMCPAttach(nil, "cell-b (mesh)", "prompting", relay("ping 31"), "msg_pp_31", deliverOpts{}) {
		t.Fatalf("deliverMCPAttach(31) returned false")
	}
	mu.Lock()
	got31 := len(prompts)
	mu.Unlock()
	if got31 != 30 {
		t.Fatalf("prompts after 31st turn = %d; want 30 (slowed, no chat message!)", got31)
	}
	if _, unread, _ := f.ep.inbox.Stats(); unread != 1 {
		t.Fatalf("unread after slowed msg 31 = %d; want 1 (nothing dropped!)", unread)
	}

	// Check GET /v1/status verbatim fields.
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/status = %d", code)
	}
	wb, ok := st["wake_brake"].(map[string]any)
	if !ok {
		t.Fatalf("missing wake_brake in status: %v", st)
	}
	wantReason := "This chat and \u00abcell-b\u00bb keep answering each other. Messages from \u00abcell-b\u00bb now arrive every 10 minutes."
	if wb["state"] != "slowed" || wb["reason"] != wantReason || wb["deliver_now_label"] != "Deliver now" || wb["switch_label"] != "Slow down endless replies" {
		t.Fatalf("unexpected wake_brake status: %v", wb)
	}

	// cell-c wakes IMMEDIATELY while cell-b is slowed!
	if !f.p.deliverMCPAttach(nil, "cell-c (mesh)", "prompting", relay("hi from c"), "msg_c_1", deliverOpts{}) {
		t.Fatalf("deliverMCPAttach(cell-c) failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	mu.Lock()
	gotAfterC := len(prompts)
	mu.Unlock()
	if gotAfterC != 31 {
		t.Fatalf("prompts after cell-c = %d; want 31", gotAfterC)
	}

	// Capture brake wake count before Deliver now so we assert counts are preserved!
	spBefore, _ := wb["slowed_peers"].([]any)
	wakesBefore := spBefore[0].(map[string]any)["wakes_in_window"].(float64)

	// POST /v1/wake/deliver-now works with normal cell token ep.token, fires ONE immediate pointer wake, and preserves brake state + counts!
	code, dn, _ := f.req(t, http.MethodPost, "/v1/wake/deliver-now", f.ep.token, "", map[string]any{"peer": "cell-b"})
	if code != 200 || dn["ok"] != true || dn["delivered"] != float64(1) {
		t.Fatalf("POST /v1/wake/deliver-now = (%d, %v); want (200, ok=true, delivered=1)", code, dn)
	}
	if wbCheck, ok := dn["wake_brake"].(map[string]any); ok {
		spAfter, _ := wbCheck["slowed_peers"].([]any)
		if len(spAfter) != 1 || spAfter[0].(map[string]any)["wakes_in_window"].(float64) < wakesBefore {
			t.Fatalf("Deliver now MUST preserve brake wakes_in_window count (before=%v after=%v)", wakesBefore, spAfter)
		}
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	mu.Lock()
	gotAfterDN := len(prompts)
	lastPrompt := prompts[len(prompts)-1]
	mu.Unlock()
	if gotAfterDN != 32 {
		t.Fatalf("prompts after Deliver now = %d; want 32", gotAfterDN)
	}
	if !strings.HasPrefix(lastPrompt, "a4sx: a message from another mesh cell is waiting.") {
		t.Fatalf("Deliver now prompt must be pointer-only, got %q", lastPrompt)
	}
	wbAfter, _ := dn["wake_brake"].(map[string]any)
	if wbAfter["state"] != "slowed" {
		t.Fatalf("Deliver now MUST keep brake active (slowed), got %v", wbAfter)
	}

	// Verify genuine new human message in OpenCode recovers the brake automatically!
	futureMs := float64(clk.Now().Add(time.Minute).UnixMilli())
	mu.Lock()
	humanMsgs = []map[string]any{
		{"id": "msg_a4sx_ignoreme", "type": "user", "text": "a4sx: a message from another mesh cell is waiting.", "time": map[string]any{"created": futureMs}},
		{"id": "msg_user_typed_1", "type": "user", "text": "hello human", "time": map[string]any{"created": futureMs}},
	}
	mu.Unlock()
	if !f.p.deliverMCPAttach(nil, "cell-b (mesh)", "prompting", relay("after human"), "msg_pp_after_human", deliverOpts{}) {
		t.Fatalf("deliverMCPAttach after human failed")
	}
	code, st2, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("status2 = %d", code)
	}
	wb2, _ := st2["wake_brake"].(map[string]any)
	if wb2["state"] != "normal" {
		t.Fatalf("expected brake recovered to normal after human message, got %v", wb2)
	}
	// Ensure pyjson import stays cleanly referenced.
	_ = pyjson.Obj{}
}

func TestE7ThreeCellCircleUnattendedSlowsAfter120(t *testing.T) {
	dir := t.TempDir()
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	var events []string
	stateB := filepath.Join(dir, "wake_brake", "ins_CircleB1.json")
	a := newTestWakeBrake(t, "", clk, nil)
	b := newTestWakeBrake(t, stateB, clk, &events)
	c := newTestWakeBrake(t, "", clk, nil)

	// While human has been silent < 15m, unattended counter must NOT increment.
	for lap := 1; lap <= 10; lap++ {
		a.RecordSend("cell-b")
		decB := b.DecideWake("cell-a", fmt.Sprintf("pre-ab-%d", lap), "aaaaaaaaaaa1")
		if !decB.Allow || decB.Slowed || decB.UnattendedWakesInWin != 0 {
			t.Fatalf("pre-15m lap %d: unexpected B decision: %+v", lap, decB)
		}
		b.FinishWake(true)
		b.RecordSend("cell-c")
		c.DecideWake("cell-b", fmt.Sprintf("pre-bc-%d", lap), "bbbbbbbbbbb1")
		c.FinishWake(true)
		c.RecordSend("cell-a")
		a.DecideWake("cell-c", fmt.Sprintf("pre-ca-%d", lap), "ccccccccccc1")
		a.FinishWake(true)
		clk.Advance(time.Second)
	}

	// Advance past 15m human silence.
	clk.Advance(15 * time.Minute)

	// Run 120 unattended circle laps (A -> B -> C -> A): each cell sends to a DIFFERENT peer than it receives from!
	// Persists across restart mid-count as well (restart B after lap 60).
	for lap := 1; lap <= 120; lap++ {
		a.RecordSend("cell-b")
		decB := b.DecideWake("cell-a", fmt.Sprintf("ab-%d", lap), "aaaaaaaaaaa1")
		if !decB.Allow || decB.Slowed {
			t.Fatalf("lap %d: B unexpectedly slowed before 120: %+v", lap, decB)
		}
		b.FinishWake(true)

		b.RecordSend("cell-c")
		if lap == 60 {
			// Restart B mid-count: sent_any_since_wake and unattended_wakes must survive!
			b = newTestWakeBrake(t, stateB, clk, &events)
		}
		decC := c.DecideWake("cell-b", fmt.Sprintf("bc-%d", lap), "bbbbbbbbbbb1")
		if !decC.Allow || decC.Slowed {
			t.Fatalf("lap %d: C unexpectedly slowed before 120: %+v", lap, decC)
		}
		c.FinishWake(true)

		c.RecordSend("cell-a")
		decA := a.DecideWake("cell-c", fmt.Sprintf("ca-%d", lap), "ccccccccccc1")
		if !decA.Allow || decA.Slowed {
			t.Fatalf("lap %d: A unexpectedly slowed before 120: %+v", lap, decA)
		}
		a.FinishWake(true)

		clk.Advance(10 * time.Second)
	}

	// Lap 121: B has >120 unattended wakes from cell-a in 1h -> slows ONLY cell-a!
	a.RecordSend("cell-b")
	dec121 := b.DecideWake("cell-a", "ab-121", "aaaaaaaaa121")
	if dec121.Allow || !dec121.Slowed || !dec121.JustSlowed {
		t.Fatalf("lap 121: want Allow=false Slowed=true JustSlowed=true, got %+v", dec121)
	}
	wantReason := "Messages from \u00abcell-a\u00bb started this chat more than 120 times in an hour while nobody was here. They now arrive every 10 minutes. Nothing is lost."
	if dec121.Reason != wantReason {
		t.Fatalf("lap 121 reason = %q; want %q", dec121.Reason, wantReason)
	}
	if dec121.WaitDuration != 10*time.Minute {
		t.Fatalf("lap 121 WaitDuration = %v; want 10m", dec121.WaitDuration)
	}

	// Other partner (cell-d) still wakes immediately on B!
	decD := b.DecideWake("cell-d", "d-1", "ddddddddddd1")
	if !decD.Allow || decD.Slowed {
		t.Fatalf("cell-d should not be slowed while cell-a is slowed: %+v", decD)
	}
	b.FinishWake(true)

	// Status exposes exact approved reason in slowed_peers alongside "Deliver now".
	st := b.Status()
	if st.State != "slowed" || len(st.SlowedPeers) != 1 || st.SlowedPeers[0].Peer != "cell-a" || st.SlowedPeers[0].Reason != wantReason {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.DeliverNowLabel != "Deliver now" {
		t.Fatalf("DeliverNowLabel = %q; want Deliver now", st.DeliverNowLabel)
	}

	// Deliver now works and keeps brake active.
	items := b.DeliverNow("cell-a")
	if len(items) != 1 || items[0].MsgID != "ab-121" {
		t.Fatalf("DeliverNow = %+v; want [ab-121]", items)
	}
	if b.Status().State != "slowed" {
		t.Fatalf("DeliverNow must keep brake active")
	}

	// Respects slow-down-replies off!
	b.Configure(false, WakeBrakeDefaultLimit, WakeBrakeDefaultWindow)
	decOff := b.DecideWake("cell-a", "ab-122", "aaaaaaaaa122")
	if !decOff.Allow || decOff.Slowed {
		t.Fatalf("with slow-down-replies off, want Allow=true Slowed=false, got %+v", decOff)
	}
}

func TestE7SlowDrip29In10MinPingPongSlowsAfter120(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)
	clk.Advance(15 * time.Minute)

	// 29 messages per 10 minutes = 174/hr (~20.7s spacing): always under the 30/10m pair limit!
	step := 20700 * time.Millisecond
	for i := 1; i <= 120; i++ {
		b.RecordSend("cell-b")
		dec := b.DecideWake("cell-b", fmt.Sprintf("sd-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("slow-drip %d: unexpectedly slowed early: %+v", i, dec)
		}
		b.FinishWake(true)
		clk.Advance(step)
	}
	b.RecordSend("cell-b")
	dec121 := b.DecideWake("cell-b", "sd-121", "000000000121")
	if dec121.Allow || !dec121.Slowed || !dec121.JustSlowed || dec121.SlowedReason != wakeBrakeReasonUnattended {
		t.Fatalf("slow-drip 121: want unattended slow-down, got %+v", dec121)
	}
	wantReason := "Messages from \u00abcell-b\u00bb started this chat more than 120 times in an hour while nobody was here. They now arrive every 10 minutes. Nothing is lost."
	if dec121.Reason != wantReason {
		t.Fatalf("reason = %q; want %q", dec121.Reason, wantReason)
	}
}

func TestE7Case9ExternalPeerEvery21sSlowsAfter120(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)
	clk.Advance(15 * time.Minute)

	// Case 9: external peer messages every 21s (~171/hr, ~28.5/10m) and cell answers (to peer or another cell).
	for i := 1; i <= 120; i++ {
		b.RecordSend("downstream-worker")
		dec := b.DecideWake("external-peer", fmt.Sprintf("c9-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("case 9 turn %d: unexpectedly slowed early: %+v", i, dec)
		}
		b.FinishWake(true)
		clk.Advance(21 * time.Second)
	}
	b.RecordSend("downstream-worker")
	dec121 := b.DecideWake("external-peer", "c9-121", "000000000121")
	if dec121.Allow || !dec121.Slowed || !dec121.JustSlowed || dec121.SlowedReason != wakeBrakeReasonUnattended {
		t.Fatalf("case 9 turn 121: want unattended slow-down, got %+v", dec121)
	}
}

func TestE7Hub10Partners200MsgsPerHourNotSlowed(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)
	clk.Advance(15 * time.Minute)

	// Hub with 10 partners and 200 messages/hr (20/partner/hr) -> NEVER slowed!
	for i := 0; i < 200; i++ {
		partner := fmt.Sprintf("partner-%02d", i%10)
		b.RecordSend(partner)
		dec := b.DecideWake(partner, fmt.Sprintf("hub-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("hub msg %d (%s): unexpectedly slowed: %+v", i, partner, dec)
		}
		b.FinishWake(true)
		clk.Advance(18 * time.Second)
	}
	if st := b.Status(); st.State != "normal" || len(st.SlowedPeers) != 0 {
		t.Fatalf("hub status = %+v; want normal with 0 slowed peers", st)
	}
}

func TestE7UnattendedTwoWay1Partner90PerHourNotSlowed(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)
	clk.Advance(15 * time.Minute)

	// Unattended two-way work with 1 partner at 90/hr (every 40s) for 2 hours -> NEVER slowed!
	for i := 1; i <= 180; i++ {
		b.RecordSend("partner-1")
		dec := b.DecideWake("partner-1", fmt.Sprintf("w90-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("90/hr turn %d: unexpectedly slowed: %+v", i, dec)
		}
		b.FinishWake(true)
		clk.Advance(40 * time.Second)
	}
	if st := b.Status(); st.State != "normal" || len(st.SlowedPeers) != 0 {
		t.Fatalf("90/hr status = %+v; want normal with 0 slowed peers", st)
	}
}

func TestE7ClaudeCodeCountOnlyNeverSlowed(t *testing.T) {
	for _, h := range []string{"claude", "claude-code", "claude-attach", "claude-stream"} {
		if !isClaudeCodeHarness(h) {
			t.Fatalf("isClaudeCodeHarness(%q) = false; want true", h)
		}
	}
	for _, h := range []string{"opencode", "codex", "grok", "cursor"} {
		if isClaudeCodeHarness(h) {
			t.Fatalf("isClaudeCodeHarness(%q) = true; want false", h)
		}
	}

	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	cfg := DefaultWakeBrakeConfig()
	cfg.CountOnly = true
	cfg.Clock = clk.Now
	b, err := NewWakeBrake(cfg)
	if err != nil {
		t.Fatalf("NewWakeBrake: %v", err)
	}
	clk.Advance(15 * time.Minute)

	// 150 unattended wakes in 1h: MUST be counted, MUST NOT be slowed!
	var lastDec WakeDecision
	for i := 1; i <= 150; i++ {
		b.RecordSend("cell-b")
		dec := b.DecideWake("cell-b", fmt.Sprintf("cc-%d", i), fmt.Sprintf("00000000%04d", i))
		if !dec.Allow || dec.Slowed {
			t.Fatalf("Claude Code turn %d: Allow=%v Slowed=%v; want true/false (count-only)", i, dec.Allow, dec.Slowed)
		}
		lastDec = dec
		b.FinishWake(true)
		clk.Advance(20 * time.Second)
	}
	if lastDec.UnattendedWakesInWin != 150 {
		t.Fatalf("Claude Code UnattendedWakesInWin = %d; want 150 (counted!)", lastDec.UnattendedWakesInWin)
	}
	if st := b.Status(); st.State != "normal" || len(st.SlowedPeers) != 0 {
		t.Fatalf("Claude Code status = %+v; want normal with 0 slowed peers", st)
	}
}

func TestE7QuietRecoverySteady1Per10MinDoesNotPrematurelyUnslow(t *testing.T) {
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	b := newTestWakeBrake(t, "", clk, nil)
	clk.Advance(15 * time.Minute)

	// Trip unattended slow-down via 3-cell style send-to-other-peer pattern.
	for i := 1; i <= 120; i++ {
		b.RecordSend("cell-c")
		b.DecideWake("cell-a", fmt.Sprintf("init-%d", i), fmt.Sprintf("00000000%04d", i))
		b.FinishWake(true)
		clk.Advance(10 * time.Second)
	}
	b.RecordSend("cell-c")
	decTrip := b.DecideWake("cell-a", "init-121", "000000000121")
	if decTrip.Allow || !decTrip.Slowed || decTrip.SlowedReason != wakeBrakeReasonUnattended {
		t.Fatalf("expected unattended slow-down, got %+v", decTrip)
	}

	// Steady 1/10m loop with realistic 15s turn/reply jitter (wakes every 10m15s) across 2 hours (12 cycles):
	// MUST NOT prematurely un-slow at 30m, 60m, 90m, or 120m!
	for step := 1; step <= 12; step++ {
		clk.Advance(10*time.Minute + 15*time.Second)
		if st := b.Status(); st.State != "slowed" {
			t.Fatalf("step %d pre-wake status = %q; prematurely un-slowed!", step, st.State)
		}
		b.RecordSend("cell-c")
		dec := b.DecideWake("cell-a", fmt.Sprintf("steady-%d", step), "aaaaaaaaaaa1")
		if !dec.Allow || !dec.Slowed {
			t.Fatalf("step %d: Allow=%v Slowed=%v; want true/true (must stay slowed!)", step, dec.Allow, dec.Slowed)
		}
		b.FinishWake(true)
	}

	// Now go truly quiet for 30m + 1s -> recovers to normal!
	clk.Advance(30*time.Minute + time.Second)
	if st := b.Status(); st.State != "normal" {
		t.Fatalf("after 30m quiet: status = %+v; want normal", st)
	}
}

func TestE7NoticeAutoWakeFilter(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := newMockOpenCodeForkServer(t, "ses_notice1", "/tmp")
	srv.onPrompt = func(forkID, ref, text string) {
		mu.Lock()
		hits++
		mu.Unlock()
	}

	f := newMCPFixture(t, "opencode")
	waker, err := NewOpenCodeWaker(OpenCodeWakeConfig{ServerURL: srv.srv.URL, SessionID: "ses_notice1"})
	if err != nil {
		t.Fatal(err)
	}
	f.ep.setOpenCodeWaker(waker)
	optInTestCellAutoWake(t, f.ep)
	clk := newBrakeClock(time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC))
	f.ep.noticeClock = clk.Now

	promptCount := func() int {
		f.ep.openCodeWakeCtrl.waitIdle()
		mu.Lock()
		defer mu.Unlock()
		return hits
	}

	// 1. "Queued" notice -> 0 wakes, stored cleanly in /v1/status notices.
	queuedText := "[a4sx ipc-proxy notice] queued: a4sx can't reach \u00abcell-b\u00bb right now. Your message waits until 11:30 UTC."
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", queuedText, "notice-q1", deliverOpts{notice: true, short: "Your message to \u00abcell-b\u00bb waits until 25 Dec 11:30 UTC."}) {
		t.Fatalf("queued notice deliverMCPAttach returned false")
	}
	if got := promptCount(); got != 0 {
		t.Fatalf("queued notice woke %d times; want 0", got)
	}

	// 2. "rate limited" notices (both direct refusal and requeued_rate_limited) -> 0 wakes, stored cleanly.
	rlText1 := "[a4sx ipc-proxy notice] your message to cell-b was NOT delivered: rate limited. Nothing reached cell-b."
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", rlText1, "notice-rl1", deliverOpts{notice: true}) {
		t.Fatalf("rate_limited notice 1 returned false")
	}
	rlText2 := "[a4sx ipc-proxy notice] \u00abcell-b\u00bb isn't taking messages right now (rate limited), so this cell's a4sx keeps your message."
	if !f.p.deliverMCPAttach(nil, "a4sx mesh (proxy notice about cell-b)", "prompting", rlText2, "notice-rl2", deliverOpts{notice: true}) {
		t.Fatalf("rate_limited notice 2 returned false")
	}
	if got := promptCount(); got != 0 {
		t.Fatalf("rate_limited notices woke %d times; want 0", got)
	}

	// 3. "Refused, will never arrive" notice -> 1 wake in 10m; 2nd within 10m -> 0 wakes!
	refusedText := "[a4sx ipc-proxy notice] your message to cell-b was NOT delivered: not allowed by the flow policy. Nothing reached cell-b."
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", refusedText, "notice-ref1", deliverOpts{notice: true, short: "Not delivered to \u00abcell-b\u00bb."}) {
		t.Fatalf("refused notice 1 returned false")
	}
	if got := promptCount(); got != 1 {
		t.Fatalf("1st refused notice woke %d times; want 1", got)
	}

	// 2nd refused notice for same partner cell-b within 10m -> 0 wakes!
	clk.Advance(3 * time.Minute)
	if !f.p.deliverMCPAttach(nil, "a4sx mesh (proxy notice about cell-b)", "prompting", refusedText, "notice-ref2", deliverOpts{notice: true}) {
		t.Fatalf("refused notice 2 returned false")
	}
	if got := promptCount(); got != 1 {
		t.Fatalf("2nd refused notice within 10m woke (total=%d); want still 1", got)
	}

	// Different partner cell-c within those 10m -> allowed 1 wake!
	refusedC := "[a4sx ipc-proxy notice] your message to cell-c was NOT delivered: not allowed by the flow policy. Nothing reached cell-c."
	if !f.p.deliverMCPAttach(nil, "cell-c (proxy notice)", "prompting", refusedC, "notice-refc1", deliverOpts{notice: true}) {
		t.Fatalf("refused notice for cell-c returned false")
	}
	if got := promptCount(); got != 2 {
		t.Fatalf("refused notice for different partner cell-c total wakes=%d; want 2", got)
	}

	// After 10m elapse for cell-b -> next refused notice for cell-b may wake again!
	clk.Advance(7*time.Minute + time.Second)
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", refusedText, "notice-ref3", deliverOpts{notice: true}) {
		t.Fatalf("refused notice 3 after 10m returned false")
	}
	if got := promptCount(); got != 3 {
		t.Fatalf("refused notice after 10m total wakes=%d; want 3", got)
	}

	// Verify all notices were stored cleanly in /v1/status.
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("GET /v1/status = %d", code)
	}
	notices, ok := st["notices"].([]any)
	if !ok || len(notices) != 7 {
		t.Fatalf("expected 7 stored notices in status, got %d (%v)", len(notices), st["notices"])
	}
}

func TestE7RefusedNoticeWakeFailureAndCoalescing(t *testing.T) {
	t.Setenv(harness.CursorAutoWakeEnv, "1")
	f := newMCPFixture(t, "cursor")

	spy := &spyCursorRunner{
		err:  errors.New("simulated cursor wake failure"),
		done: make(chan struct{}, 4),
	}
	f.ep.setCursorWakerForTest(&harness.CursorWaker{
		ChatID:   "chat_refused_notice_test",
		Runner:   spy,
		LookPath: func(string) (string, error) { return "/bin/cursor-agent", nil },
	})

	clk := newBrakeClock(time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC))
	f.ep.mcpMu.Lock()
	f.ep.noticeClock = clk.Now
	f.ep.mcpMu.Unlock()

	waitIdle := func() {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			f.ep.wakeBrake.mu.Lock()
			busy := f.ep.wakeBrake.inFlight
			f.ep.wakeBrake.mu.Unlock()
			if !busy {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for wakeBrake.inFlight to clear")
	}

	refusedText := "[a4sx ipc-proxy notice] your message to cell-b was NOT delivered: not allowed by the flow policy. Nothing reached cell-b."

	// 1. Failed async wake dispatch MUST NOT burn the 10-minute slot.
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", refusedText, "notice-fail1", deliverOpts{notice: true}) {
		t.Fatalf("refused notice 1 returned false")
	}
	select {
	case <-spy.done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for failed refused-notice wake attempt")
	}
	waitIdle()
	if !f.ep.canRefusedNoticeWake("cell-b") {
		t.Fatalf("failed refused-notice wake burned the 10-minute slot")
	}

	// 2. While another wake is inFlight, refused notice MUST coalesce (no concurrent wake, no 10m slot burned).
	if !f.ep.wakeBrake.TryStartNoticeWake() {
		t.Fatalf("expected TryStartNoticeWake to succeed when idle")
	}
	beforeCoalesce := spy.count()
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", refusedText, "notice-coal1", deliverOpts{notice: true}) {
		t.Fatalf("coalesced refused notice returned false")
	}
	if got := spy.count(); got != beforeCoalesce {
		t.Fatalf("refused notice fired concurrent wake while inFlight (calls %d -> %d)", beforeCoalesce, got)
	}
	f.ep.wakeBrake.FinishWake(true)

	// 3. Now that waker succeeds and nothing is inFlight, refused notice MUST still wake (slot was NOT burned!).
	spy.mu.Lock()
	spy.err = nil
	spy.mu.Unlock()
	clk.Advance(1 * time.Minute)
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", refusedText, "notice-ok1", deliverOpts{notice: true}) {
		t.Fatalf("refused notice after failure returned false")
	}
	select {
	case <-spy.done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for succeeding refused-notice wake")
	}
	waitIdle()
	if got := spy.count(); got != beforeCoalesce+1 {
		t.Fatalf("expected refused notice to wake after prior failure/coalesce; calls=%d want %d", got, beforeCoalesce+1)
	}

	// 4. Subsequent refused notice within 10m MUST now be throttled.
	clk.Advance(2 * time.Minute)
	if !f.p.deliverMCPAttach(nil, "cell-b (proxy notice)", "prompting", refusedText, "notice-throt1", deliverOpts{notice: true}) {
		t.Fatalf("throttled refused notice returned false")
	}
	if got := spy.count(); got != beforeCoalesce+1 {
		t.Fatalf("expected refused notice within 10m of success to be throttled; calls=%d want %d", got, beforeCoalesce+1)
	}

	// Verify proxy event log recorded coalesced, wake, and throttled outcomes.
	logBytes, err := os.ReadFile(filepath.Join(f.p.State, "proxy.log"))
	if err != nil {
		t.Fatalf("read proxy log: %v", err)
	}
	logText := string(logBytes)
	for _, want := range []string{
		`"delivery": "notice_refused_coalesced"`,
		`"delivery": "notice_refused_wake"`,
		`"delivery": "notice_refused_throttled"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("expected proxy log to contain %s; log:\n%s", want, logText)
		}
	}
}

func TestWakeBrakeHumanResetClearsInFlightPrevSentAny(t *testing.T) {
	for _, viaMsgID := range []bool{false, true} {
		name := "RecordHumanActivity"
		if viaMsgID {
			name = "RecordHumanMessageID"
		}
		t.Run(name, func(t *testing.T) {
			clk := newBrakeClock(time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC))
			wb := newTestWakeBrake(t, filepath.Join(t.TempDir(), "brake.json"), clk, nil)

			// 1. Peer sends -> sets SentSinceLastWake=true and SentAnySinceWake=true.
			wb.RecordSend("peer-a")
			// 2. Wake starts -> snapshots inFlightPrevTS=true, inFlightPrevSentAny=true, clears doc flags.
			dec := wb.DecideWake("peer-a", "m1", "r1")
			if !dec.Allow {
				t.Fatalf("expected DecideWake Allow=true")
			}
			// 3. Human writes while wake is in flight.
			clk.Advance(5 * time.Second)
			if viaMsgID {
				if !wb.RecordHumanMessageID("human-msg-1", clk.Now().UnixMilli()) {
					t.Fatalf("expected RecordHumanMessageID to return true")
				}
			} else {
				wb.RecordHumanActivity()
			}
			// 4. The pre-human in-flight wake fails.
			wb.FinishWake(false)

			wb.mu.Lock()
			sentAny := wb.doc.SentAnySinceWake
			var sentPeer bool
			if ps := wb.doc.Peers["peer-a"]; ps != nil {
				sentPeer = ps.SentSinceLastWake
			}
			wb.mu.Unlock()
			if sentAny {
				t.Fatalf("failed pre-human in-flight wake resurrected SentAnySinceWake=true")
			}
			if sentPeer {
				t.Fatalf("failed pre-human in-flight wake resurrected SentSinceLastWake=true")
			}
		})
	}
}
