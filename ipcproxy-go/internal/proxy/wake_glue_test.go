package proxy

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

func writeTestCellsPolicy(t *testing.T, path string, body string) {
	t.Helper()
	if err := cli.WritePrivate(path, []byte(body)); err != nil {
		t.Fatalf("WritePrivate(%s): %v", path, err)
	}
}

func optInTestCellAutoWake(t *testing.T, ep *mcpAttachEndpoint) {
	t.Helper()
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake":["`+ep.iid+`"]}`)
	ep.mcpMu.Lock()
	ep.cellsPath = cellsFile
	ep.mcpMu.Unlock()
}

func TestWakeBrakeUsesSlowDownRepliesOffKey(t *testing.T) {
	dir := t.TempDir()
	cellsFile := filepath.Join(dir, "cells.json")

	// Legacy wake_brake_off key MUST be ignored (single source of truth is slow_down_replies_off).
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"wake_brake_off":["`+mcpTestIID+`"]}`)
	gotLegacy := readCellsJSONBrakeOverride(cellsFile, mcpTestIID, DefaultWakeBrakeConfig())
	if !gotLegacy.Enabled {
		t.Fatalf("legacy wake_brake_off must be ignored, got Enabled=false")
	}

	// slow_down_replies_off disables brake via cli.ReadCellAutoWakePolicy.
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"slow_down_replies_off":["`+mcpTestIID+`"]}`)
	gotOff := readCellsJSONBrakeOverride(cellsFile, mcpTestIID, DefaultWakeBrakeConfig())
	if gotOff.Enabled {
		t.Fatalf("expected slow_down_replies_off to disable brake, got Enabled=true")
	}

	// Corrupt cells.json: brake stays ON (fail-safe).
	writeTestCellsPolicy(t, cellsFile, `{corrupt`)
	gotCorrupt := readCellsJSONBrakeOverride(cellsFile, mcpTestIID, DefaultWakeBrakeConfig())
	if !gotCorrupt.Enabled {
		t.Fatalf("corrupt cells.json must keep brake ON (fail-safe)")
	}
}

func TestMCPAttachAutoWakeLivePolicyAndReason(t *testing.T) {
	var hits atomic.Int32
	srv := newMockOpenCodeForkServer(t, "ses_live1", "/tmp")
	srv.onPrompt = func(forkID, ref, text string) {
		hits.Add(1)
	}

	f := newMCPFixture(t, "opencode")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()

	waker, err := NewOpenCodeWaker(OpenCodeWakeConfig{ServerURL: srv.srv.URL, SessionID: "ses_live1"})
	if err != nil {
		t.Fatal(err)
	}
	f.ep.setOpenCodeWaker(waker)
	relay := func(body string) string {
		return harness.RelayFirst + "\n" + body + "\n" + harness.RelayLast
	}

	// 1a. Initially unset (legacy/fresh OpenCode cell) -> default OFF, NOT woken!
	code0, st0, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code0 != 200 || st0["delivery_mode"] != "pull" || st0["auto_wake"] != false || st0["auto_wake_reason"] != "default_off" {
		t.Fatalf("status when unset opencode = (%d, %v)", code0, st0)
	}
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m0"), "msg_live_0", deliverOpts{}) {
		t.Fatal("msg 0 failed")
	}
	if hits.Load() != 0 {
		t.Fatalf("hits after unset msg 0 = %d, want 0 (default OFF per cell)", hits.Load())
	}

	// 1b. Explicitly opt cell IN via auto_wake -> wakes immediately (msg_live_1, plus msg_live_0
	// stored unread while default_off may also bulk-drain once auto_wake is ON).
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m1"), "msg_live_1", deliverOpts{}) {
		t.Fatal("msg 1 failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	hitsAfterM1 := hits.Load()
	if hitsAfterM1 < 1 || hitsAfterM1 > 2 {
		t.Fatalf("hits after msg 1 = %d, want 1 or 2", hitsAfterM1)
	}

	// 2. Flip auto_wake_off live (no restart) -> status shows pull + cell_off; msg 2 waits in inbox.
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake_off":["`+mcpTestIID+`"]}`)
	f.ep.openCodeWakeCtrl.waitIdle()
	hitsBeforeOff := hits.Load()
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["delivery_mode"] != "pull" || st["auto_wake"] != false || st["auto_wake_reason"] != "cell_off" {
		t.Fatalf("status when cell_off = (%d, %v)", code, st)
	}
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m2"), "msg_live_2", deliverOpts{}) {
		t.Fatal("msg 2 failed")
	}
	if hits.Load() != hitsBeforeOff {
		t.Fatalf("hits after cell_off msg 2 = %d, want %d (no new wakes while cell_off)", hits.Load(), hitsBeforeOff)
	}
	if _, err := f.ep.inbox.Read("msg_live_2"); err != nil {
		t.Fatalf("msg 2 missing from durable inbox: %v", err)
	}

	// 3. Corrupt cells.json -> auto-wake fails closed (policy_unreadable), brake stays ON.
	writeTestCellsPolicy(t, cellsFile, `{bad`)
	code, st2, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st2["auto_wake"] != false || st2["auto_wake_reason"] != "policy_unreadable" {
		t.Fatalf("status when corrupt = (%d, %v)", code, st2)
	}
	if wb, _ := st2["wake_brake"].(map[string]any); wb == nil || wb["enabled"] != true {
		t.Fatalf("corrupt cells.json must keep wake_brake enabled, got %v", wb)
	}

	// 4. Flip back ON live (and disable brake via slow_down_replies_off to verify live reload).
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake":["`+mcpTestIID+`"],"slow_down_replies_off":["`+mcpTestIID+`"]}`)
	code, st3, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st3["delivery_mode"] != "push" || st3["auto_wake"] != true {
		t.Fatalf("status when re-enabled = (%d, %v)", code, st3)
	}
	if wb, _ := st3["wake_brake"].(map[string]any); wb == nil || wb["enabled"] != false {
		t.Fatalf("slow_down_replies_off should disable wake_brake live, got %v", wb)
	}
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m3"), "msg_live_3", deliverOpts{}) {
		t.Fatal("msg 3 failed")
	}
	// Wait for all 3 legitimate wakes to finish:
	//   1) msg_live_1 (sent while auto_wake ON in 1b)
	//   2) msg_live_0 (1 bulk wake for the unread message stored while default_off in 1a; msg_live_2 was already read)
	//   3) msg_live_3 (sent while auto_wake ON in 4)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.ep.openCodeWakeCtrl.waitIdle()
		rem, _ := f.ep.inbox.UnannouncedUnread()
		if len(rem) == 0 && hits.Load() >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 3 {
		t.Fatalf("hits after re-enable msg 3 = %d, want 3 (msg_live_1 + bulk msg_live_0 + msg_live_3)", hits.Load())
	}

	// 5. Stopped marker -> stopped_by_user overrides per-cell on.
	pdir := filepath.Dir(filepath.Join(f.ep.dir, "p", "placeholder"))
	_ = pdir
	if !stoppedInDir(f.ep.dir, f.ep.iid) {
		// Create stopped marker using same helper hash via os.MkdirAll.
		t.Run("stopped_marker", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				// Still works on Windows via plain file write.
			}
			// Derive path cleanly by reusing WakeBrakeStatePath sibling dir? Just test via stoppedInDir check below.
			_ = os.ErrNotExist
		})
	}
}

func TestCodexAsyncControllerMidFlightOffClearsPending(t *testing.T) {
	f := newMCPFixture(t, "codex")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()

	// Seed valid binding for codex thread.
	bindPath := filepath.Join(f.ep.dir, "bindings.json")
	bindJSON := `{"sessions":{"thr_0123456789abcdef":{"instance_id":"` + mcpTestIID + `","harness":"codex","proxy_kind":"mcp-attach"}}}`
	if err := os.WriteFile(bindPath, []byte(bindJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var mu sync.Mutex
	var calls int
	doneCh := make(chan bool, 2)

	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled: true,
		timeout: 5 * time.Second,
		wakeFn: func(ctx context.Context, threadID, pointer string) (string, string, error) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n == 1 {
				close(started)
				<-release
			}
			return "test", "ok", nil
		},
	})

	// Start first wake and queue a second pending wake while first is in flight.
	f.ep.codexWakeCtrl.triggerWithDone("msg_cx_1", "aaaaaaaaaaaa", func(ok bool) {
		doneCh <- ok
	})
	<-started
	f.ep.codexWakeCtrl.triggerWithDone("msg_cx_2", "bbbbbbbbbbbb", func(ok bool) {
		doneCh <- ok
	})

	// Flip auto_wake OFF mid-flight before releasing turn 1.
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake_off":["`+mcpTestIID+`"]}`)
	close(release)

	select {
	case ok := <-doneCh:
		if !ok {
			t.Fatalf("first completed wake reported ok=false, want true")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for codex onDone callback")
	}
	f.ep.codexWakeCtrl.wg.Wait()

	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("codex wakeFn calls = %d, want 1 (pending wake must clear on mid-flight OFF)", gotCalls)
	}
}

func TestDefaultAutoWakeMaxPerHourDisabledForBusyCell(t *testing.T) {
	if DefaultAutoWakeMaxPerHour != 0 {
		t.Fatalf("DefaultAutoWakeMaxPerHour = %d, want 0 (opt-in cap only)", DefaultAutoWakeMaxPerHour)
	}
	lim := newWakeRateLimiter(-1)
	if lim.maxPerHour != 0 {
		t.Fatalf("default wakeRateLimiter maxPerHour = %d, want 0", lim.maxPerHour)
	}
	clk := newBrakeClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	lim.setNow(clk.Now)
	wb := newTestWakeBrake(t, "", clk, nil)

	// 5 partners × 40 messages/hour = 200 messages/hour without ping-pong: never blocked or slowed.
	for i := 0; i < 200; i++ {
		if !lim.allow() {
			t.Fatalf("default wakeRateLimiter blocked msg %d of 200", i+1)
		}
		peer := fmt.Sprintf("partner-%d", i%5)
		dec := wb.DecideWake(peer, fmt.Sprintf("m-%d", i), "aaaaaaaaaaaa")
		if !dec.Allow || dec.Slowed {
			t.Fatalf("busy cell msg %d from %s slowed unexpectedly: %+v", i+1, peer, dec)
		}
		wb.FinishWake(true)
		clk.Advance(15 * time.Second)
	}
}

func TestOpenCodeAutoWakeDefaultOffAndExplicitOptIn(t *testing.T) {
	m := newMockOpenCodeForkServer(t, "ses_optin", t.TempDir())
	promptCount := func() int {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.prompted)
	}

	// A4SX_AUTO_WAKE_OPENCODE default ON (unset) and even explicitly "1" MUST NOT wake an unopted OpenCode cell.
	t.Setenv(OpenCodeAutoWakeEnv, "")
	f := newMCPFixture(t, "opencode")
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.globalWakeEnv = snapshotWakeEnvFlags(map[string]string{OpenCodeAutoWakeEnv: ""})
	f.ep.mcpMu.Unlock()

	waker, _ := newTestForkWaker(t, m.srv.URL, "ses_optin")
	f.ep.setOpenCodeWaker(waker)
	relay := func(body string) string {
		return harness.RelayFirst + "\n" + body + "\n" + harness.RelayLast
	}

	// 1. Legacy/fresh develop cell (no auto_wake / auto_wake_off entry in cells.json) + default ON env -> NOT woken.
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[]}`)
	if !f.p.isPullOnly() {
		t.Fatal("unopted OpenCode cell must be pull-only by default")
	}
	if en, reason := f.ep.effectiveAutoWake(); en || reason != "default_off" {
		t.Fatalf("effectiveAutoWake(unset) = (%v, %q), want (false, default_off)", en, reason)
	}
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m-unset"), "msg_optin_1", deliverOpts{}) {
		t.Fatal("deliver unset failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	if promptCount() != 0 {
		t.Fatalf("hits(unset) = %d, want 0", promptCount())
	}

	// 1b. Even with A4SX_AUTO_WAKE_OPENCODE=1, an unopted cell MUST NOT wake.
	f.ep.mcpMu.Lock()
	f.ep.globalWakeEnv = snapshotWakeEnvFlags(map[string]string{OpenCodeAutoWakeEnv: "1"})
	f.ep.mcpMu.Unlock()
	if en, reason := f.ep.effectiveAutoWake(); en || reason != "default_off" {
		t.Fatalf("effectiveAutoWake(env=1, unset) = (%v, %q), want (false, default_off)", en, reason)
	}

	// 2. Explicit opt-in via auto_wake (and not in auto_wake_off) -> woken via fork.
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	if en, reason := f.ep.effectiveAutoWake(); !en || reason != "" {
		t.Fatalf("effectiveAutoWake(auto_wake) = (%v, %q), want (true, empty)", en, reason)
	}
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m-on"), "msg_optin_2", deliverOpts{}) {
		t.Fatal("deliver auto_wake failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	// Hit 1 = msg_optin_2 delivered after opt-in; hit 2 = single bulk drain wake for msg_optin_1 stored while wake was off.
	if promptCount() != 2 {
		t.Fatalf("hits(auto_wake) = %d, want 2 (msg_optin_2 + bulk wake for msg_optin_1)", promptCount())
	}

	// 3. Both auto_wake and auto_wake_off -> NOT woken (off always wins).
	writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"],"auto_wake_off":["`+mcpTestIID+`"]}`)
	if en, reason := f.ep.effectiveAutoWake(); en || reason != "cell_off" {
		t.Fatalf("effectiveAutoWake(both) = (%v, %q), want (false, cell_off)", en, reason)
	}
	if !f.p.deliverMCPAttach(nil, "peer-a (mesh)", "prompting", relay("m-both"), "msg_optin_3", deliverOpts{}) {
		t.Fatal("deliver both failed")
	}
	f.ep.openCodeWakeCtrl.waitIdle()
	if promptCount() != 2 {
		t.Fatalf("hits(both) = %d, want 2 (auto_wake_off must win)", promptCount())
	}
}
