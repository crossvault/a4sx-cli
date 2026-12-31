package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

// TestAutoWakeLongTurn90sAndNoConcurrentSecondRun proves FIX #1 across Codex `exec resume`,
// Grok `--resume -p`, and Cursor `cursor-agent -p --resume`:
//  1. A stand-in program running for a real 90s is NOT killed at 10s or 30s and writes its end marker.
//  2. deliverMCPAttach returns immediately (async background execution).
//  3. A second message arriving during the 90s turn NEVER spawns a second concurrent run; it stays
//     in the durable inbox and runs strictly serially after the first turn completes.
func TestAutoWakeLongTurn90sAndNoConcurrentSecondRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell 90s stand-in")
	}
	t.Setenv(harness.CursorAutoWakeEnv, "1")

	writeStandIn := func(t *testing.T, dir, name, version, extraOut string) (bin, startedFile, markerFile, secondDoneFile, concurrentFail string) {
		t.Helper()
		bin = filepath.Join(dir, name)
		startedFile = filepath.Join(dir, "started.flag")
		markerFile = filepath.Join(dir, "done.marker")
		secondDoneFile = filepath.Join(dir, "second.done")
		concurrentFail = filepath.Join(dir, "concurrent.fail")
		lockDir := filepath.Join(dir, "active.lock")
		countFile := filepath.Join(dir, "runs.count")

		script := fmt.Sprintf(`#!/usr/bin/env sh
set -eu
if [ "${1:-}" = "--version" ]; then
  printf '%%s
' '%s'
  exit 0
fi
if ! mkdir '%s' 2>/dev/null; then
  printf 'CONCURRENT_RUN_DETECTED\n' > '%s'
  exit 99
fi
trap "rmdir '%s' 2>/dev/null || true" EXIT
n=0
if [ -f '%s' ]; then
  n=$(cat '%s')
fi
n=$((n + 1))
printf '%%s' "$n" > '%s'
if [ "$n" -eq 1 ]; then
  printf 'started' > '%s.tmp' && mv '%s.tmp' '%s'
  sleep 90
  %s
  printf 'completed_90s' > '%s.tmp' && mv '%s.tmp' '%s'
else
  %s
  printf 'second_serial' > '%s.tmp' && mv '%s.tmp' '%s'
fi
`, version, lockDir, concurrentFail, lockDir, countFile, countFile, countFile, startedFile, startedFile, startedFile, extraOut, markerFile, markerFile, markerFile, extraOut, secondDoneFile, secondDoneFile, secondDoneFile)

		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return
	}

	waitFile := func(t *testing.T, path, logPath string, timeout time.Duration) string {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
				return string(b)
			}
			time.Sleep(100 * time.Millisecond)
		}
		logBytes, _ := os.ReadFile(logPath)
		t.Fatalf("timed out waiting for %s after %v\nproxy.log:\n%s", path, timeout, string(logBytes))
		return ""
	}

	t.Run("codex_exec_resume_90s", func(t *testing.T) {
		t.Parallel()
		f := newMCPFixture(t, "codex")
		writeCodexTestBindings(t, f.attachDir, map[string]any{
			"thr_codex_long_90s": map[string]any{
				"instance_id": mcpTestIID,
				"harness":     "codex",
				"proxy_kind":  MCPAttachHarness,
			},
		})
		dir := t.TempDir()
		bin, started, marker, secondDone, concurrentFail := writeStandIn(t, dir, "fake-codex-90s", "codex-cli "+harness.CodexTriedVersions[0], "")
		f.ep.setCodexWakeConfig(codexWakeConfig{
			enabled: true,
			execBin: bin,
		})

		msg1 := harness.RelayFirst + "\nfirst long turn\n" + harness.RelayLast
		t0 := time.Now()
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg1, "msg-cdx-90s-1", deliverOpts{}) {
			t.Fatal("Deliver(1) returned false")
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("Deliver(1) blocked for %v; must be async", d)
		}
		logPath := filepath.Join(f.p.State, "proxy.log")
		waitFile(t, started, logPath, 20*time.Second)

		// Second message arrives while 90s turn is running: must NOT block and must NOT spawn concurrent run.
		msg2 := harness.RelayFirst + "\nsecond during turn\n" + harness.RelayLast
		t1 := time.Now()
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg2, "msg-cdx-90s-2", deliverOpts{}) {
			t.Fatal("Deliver(2) returned false")
		}
		if d := time.Since(t1); d > 2*time.Second {
			t.Fatalf("Deliver(2) blocked for %v; must be async", d)
		}

		if got := waitFile(t, marker, logPath, 120*time.Second); got != "completed_90s" {
			t.Fatalf("marker = %q, want completed_90s", got)
		}
		if got := waitFile(t, secondDone, logPath, 30*time.Second); got != "second_serial" {
			t.Fatalf("second run = %q, want second_serial", got)
		}
		if _, err := os.Stat(concurrentFail); err == nil {
			t.Fatal("CONCURRENT SECOND RUN DETECTED for Codex!")
		}
	})

	t.Run("grok_resume_90s", func(t *testing.T) {
		t.Parallel()
		f := newMCPFixture(t, "grok-build")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q]}`+"\n", f.ep.iid, f.ep.iid))
		f.ep.mcpMu.Lock()
		f.ep.cellsPath = cellsFile
		f.ep.mcpMu.Unlock()
		dir := t.TempDir()
		extraOut := fmt.Sprintf(`printf '{"sessionId":"%s"}\n'`, mcpGrokTestSID)
		bin, started, marker, secondDone, concurrentFail := writeStandIn(t, dir, "fake-grok-90s", "grok "+harness.GrokTriedVersions[0], extraOut)
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
			Enabled:   true,
			Bin:       bin,
			SessionID: mcpGrokTestSID,
		})

		msg1 := harness.RelayFirst + "\nfirst grok long turn\n" + harness.RelayLast
		t0 := time.Now()
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg1, "msg-grk-90s-1", deliverOpts{}) {
			t.Fatal("Deliver(1) returned false")
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("Deliver(1) blocked for %v; must be async", d)
		}
		logPath := filepath.Join(f.p.State, "proxy.log")
		waitFile(t, started, logPath, 20*time.Second)
		// Simulate the woken Grok run reading its waking message via MCP read_message
		// so PR #4661 soft-deny detection does not mark the cell read_blocked_by_settings
		// and suppress the queued second serial wake.
		if _, err := f.ep.inbox.Read("msg-grk-90s-1"); err != nil {
			t.Fatalf("inbox.Read(msg-grk-90s-1): %v", err)
		}

		msg2 := harness.RelayFirst + "\nsecond grok during turn\n" + harness.RelayLast
		t1 := time.Now()
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg2, "msg-grk-90s-2", deliverOpts{}) {
			t.Fatal("Deliver(2) returned false")
		}
		if d := time.Since(t1); d > 2*time.Second {
			t.Fatalf("Deliver(2) blocked for %v; must be async", d)
		}

		if got := waitFile(t, marker, logPath, 120*time.Second); got != "completed_90s" {
			t.Fatalf("marker = %q, want completed_90s", got)
		}
		if got := waitFile(t, secondDone, logPath, 30*time.Second); got != "second_serial" {
			t.Fatalf("second run = %q, want second_serial", got)
		}
		if _, err := os.Stat(concurrentFail); err == nil {
			t.Fatal("CONCURRENT SECOND RUN DETECTED for Grok!")
		}
	})

	t.Run("cursor_agent_90s", func(t *testing.T) {
		t.Parallel()
		f := newMCPFixture(t, "cursor")
		dir := t.TempDir()
		bin, started, marker, secondDone, concurrentFail := writeStandIn(t, dir, "fake-cursor-90s", "unknown", "")
		f.ep.setCursorWakerForTest(&harness.CursorWaker{
			BinPath:   bin,
			ChatID:    "chat_long_90s",
			EnabledFn: func() bool { return true },
		})

		msg1 := harness.RelayFirst + "\nfirst cursor long turn\n" + harness.RelayLast
		t0 := time.Now()
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg1, "msg-cur-90s-1", deliverOpts{}) {
			t.Fatal("Deliver(1) returned false")
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("Deliver(1) blocked for %v; must be async", d)
		}
		logPath := filepath.Join(f.p.State, "proxy.log")
		waitFile(t, started, logPath, 20*time.Second)

		msg2 := harness.RelayFirst + "\nsecond cursor during turn\n" + harness.RelayLast
		t1 := time.Now()
		if !f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg2, "msg-cur-90s-2", deliverOpts{}) {
			t.Fatal("Deliver(2) returned false")
		}
		if d := time.Since(t1); d > 2*time.Second {
			t.Fatalf("Deliver(2) blocked for %v; must be async", d)
		}

		if got := waitFile(t, marker, logPath, 120*time.Second); got != "completed_90s" {
			t.Fatalf("marker = %q, want completed_90s", got)
		}
		if got := waitFile(t, secondDone, logPath, 30*time.Second); got != "second_serial" {
			t.Fatalf("second run = %q, want second_serial", got)
		}
		if _, err := os.Stat(concurrentFail); err == nil {
			t.Fatal("CONCURRENT SECOND RUN DETECTED for Cursor!")
		}
	})
}

// TestMCPAttachGrokWakePointerOnlyNoBodyOnArgvOrACP proves FIX #2:
// Sentinel secret/body text NEVER appears in `grok`'s argv (-p) OR in ACP leader prompts (`GrokInject`).
func TestMCPAttachGrokWakePointerOnlyNoBodyOnArgvOrACP(t *testing.T) {
	const sentinel = "SENTINEL_PEER_SECRET_BODY_9f8e7d6c5b4a"

	t.Run("headless_resume_argv", func(t *testing.T) {
		f := newMCPFixture(t, "grok-build")
		cellsPath := filepath.Join(t.TempDir(), "cells.json")
		f.ep.cellsPath = cellsPath
		seedGrokPermCellsJSON(t, cellsPath, f.ep.iid, true, false, false)
		argsCh := make(chan []string, 1)
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
			Enabled:   true,
			Bin:       filepath.Join(t.TempDir(), "grok"),
			SessionID: mcpGrokTestSID,
			ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
				argsCh <- append([]string(nil), args...)
				return []byte(`{"sessionId":"` + mcpGrokTestSID + `"}`), nil
			},
		})
		relayText := harness.RelayFirst + "\n" + sentinel + "\n" + harness.RelayLast
		if !f.p.deliverMCPAttach(nil, "alice (mesh)", "prompting", relayText, "msg-grok-ptr-argv", deliverOpts{}) {
			t.Fatal("deliverMCPAttach returned false")
		}
		var gotArgs []string
		select {
		case gotArgs = <-argsCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for grok resume wake")
		}
		for _, a := range gotArgs {
			if strings.Contains(a, sentinel) {
				t.Fatalf("untrusted peer body leaked onto grok argv: %q", gotArgs)
			}
		}
		wantPtr, _ := agyattach.FormatPointer(agyattach.ShortRef("msg-grok-ptr-argv"))
		if len(gotArgs) < 4 || gotArgs[3] != wantPtr {
			t.Fatalf("grok -p = %q, want fixed pointer %q", gotArgs, wantPtr)
		}
	})

	t.Run("live_acp_leader_prompt", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX leader.sock fixture")
		}
		home := shortTempDir(t) // a socket's path must be short
		if err := os.Chmod(home, 0o700); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", filepath.Join(home, harness.GrokLeaderSock))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		histDir := filepath.Join(home, "sessions", "proj", mcpGrokTestSID)
		if err := os.MkdirAll(histDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(histDir, "chat_history.jsonl"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		f := newMCPFixture(t, "grok")
		cellsPath := filepath.Join(t.TempDir(), "cells.json")
		f.ep.cellsPath = cellsPath
		seedGrokPermCellsJSON(t, cellsPath, f.ep.iid, true, false, false)
		argsCh := make(chan []string, 1)
		leaderCalled := false
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
			Enabled:      true,
			Bin:          filepath.Join(t.TempDir(), "grok"),
			SessionID:    mcpGrokTestSID,
			GrokHome:     home,
			PreferLeader: true,
			InjectLeader: func(exe, h, sid, cwd, text, auth string, acceptTimeout time.Duration) (string, error) {
				leaderCalled = true
				return "queued", nil
			},
			ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
				argsCh <- append([]string(nil), args...)
				return []byte(`{"sessionId":"` + mcpGrokTestSID + `"}`), nil
			},
		})

		relayText := harness.RelayFirst + "\n" + sentinel + "\n" + harness.RelayLast
		if !f.p.deliverMCPAttach(nil, "alice (mesh)", "prompting", relayText, "msg-grok-ptr-acp", deliverOpts{}) {
			t.Fatal("deliverMCPAttach returned false")
		}
		var gotArgs []string
		select {
		case gotArgs = <-argsCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for grok resume wake (PreferLeader forced false)")
		}
		if leaderCalled {
			t.Fatal("grok wake controller must force PreferLeader=false and never call InjectLeader")
		}
		for _, a := range gotArgs {
			if strings.Contains(a, sentinel) {
				t.Fatalf("untrusted peer body leaked onto grok argv: %q", gotArgs)
			}
		}
		wantPtr, _ := agyattach.FormatPointer(agyattach.ShortRef("msg-grok-ptr-acp"))
		if len(gotArgs) < 4 || gotArgs[3] != wantPtr {
			t.Fatalf("grok -p = %q, want fixed pointer %q", gotArgs, wantPtr)
		}
	})
}

// TestAutoWakeHourlyCeilingStopsWake31 proves FIX (c) across Codex, Grok, OpenCode, and Cursor:
// wake #31 is skipped while message #31 stays safely in the durable inbox; =0 means unlimited.
func TestAutoWakeHourlyCeilingStopsWake31(t *testing.T) {
	waitRateLimited := func(t *testing.T, logPath, wantEvent, wantMsgID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			b, err := os.ReadFile(logPath)
			if err == nil {
				for _, line := range strings.Split(string(b), "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					var ev map[string]any
					if json.Unmarshal([]byte(line), &ev) == nil &&
						ev["ev"] == wantEvent &&
						ev["reason"] == "rate_limited" &&
						ev["msg_id"] == wantMsgID {
						return
					}
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		b, _ := os.ReadFile(logPath)
		t.Fatalf("timed out waiting for %s(reason=rate_limited, msg_id=%s)\nproxy.log:\n%s", wantEvent, wantMsgID, string(b))
	}
	t.Run("codex_stops_at_30", func(t *testing.T) {
		t.Setenv(AutoWakeMaxPerHourEnv, "30")
		f := newMCPFixture(t, "codex")
		writeCodexTestBindings(t, f.attachDir, map[string]any{
			"thr_codex_cap_01": map[string]any{
				"instance_id": mcpTestIID,
				"harness":     "codex",
				"proxy_kind":  MCPAttachHarness,
			},
		})
		var wakes atomic.Int32
		doneCh := make(chan struct{}, 40)
		f.ep.setCodexWakeConfig(codexWakeConfig{
			enabled: true,
			wakeFn: func(ctx context.Context, threadID, pointer string) (string, string, error) {
				wakes.Add(1)
				doneCh <- struct{}{}
				return "test", "ok", nil
			},
		})

		for i := 1; i <= 31; i++ {
			msgID := fmt.Sprintf("msg-cdx-cap-%02d", i)
			body := fmt.Sprintf("%s\nmsg %d\n%s", harness.RelayFirst, i, harness.RelayLast)
			sender := fmt.Sprintf("peer%02d (ins_Peer%02d)", i, i)
			if !f.p.Deliver(sender, "", "msg", body, msgID, deliverOpts{}) {
				t.Fatalf("Deliver(%d) returned false", i)
			}
			if i <= 30 {
				select {
				case <-doneCh:
				case <-time.After(2 * time.Second):
					t.Fatalf("timed out waiting for codex wake #%d", i)
				}
			}
		}
		waitRateLimited(t, filepath.Join(f.p.State, "proxy.log"), "codex_wake_skipped", "msg-cdx-cap-31")
		if got := wakes.Load(); got != 30 {
			t.Fatalf("codex wakes = %d, want 30 (wake #31 must be stopped by ceiling)", got)
		}
		if _, err := f.ep.inbox.Read("msg-cdx-cap-31"); err != nil {
			t.Fatalf("message #31 missing from durable inbox: %v", err)
		}
	})

	t.Run("grok_stops_at_30", func(t *testing.T) {
		t.Setenv(AutoWakeMaxPerHourEnv, "30")
		f := newMCPFixture(t, "grok-build")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q]}`+"\n", f.ep.iid, f.ep.iid))
		f.ep.mcpMu.Lock()
		f.ep.cellsPath = cellsFile
		f.ep.mcpMu.Unlock()
		var wakes atomic.Int32
		doneCh := make(chan struct{}, 40)
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
			Enabled:   true,
			Bin:       filepath.Join(t.TempDir(), "grok"),
			SessionID: mcpGrokTestSID,
			ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
				n := wakes.Add(1)
				// Simulate the woken Grok run reading its inbox message so PR #4661
				// soft-deny detection does not mark the cell read_blocked_by_settings.
				_, _ = f.ep.inbox.Read(fmt.Sprintf("msg-grk-cap-%02d", n))
				doneCh <- struct{}{}
				return []byte(`{"sessionId":"` + mcpGrokTestSID + `"}`), nil
			},
		})

		for i := 1; i <= 31; i++ {
			msgID := fmt.Sprintf("msg-grk-cap-%02d", i)
			body := fmt.Sprintf("%s\nmsg %d\n%s", harness.RelayFirst, i, harness.RelayLast)
			sender := fmt.Sprintf("peer%02d (ins_Peer%02d)", i, i)
			if !f.p.Deliver(sender, "", "msg", body, msgID, deliverOpts{}) {
				t.Fatalf("Deliver(%d) returned false", i)
			}
			if i <= 30 {
				select {
				case <-doneCh:
				case <-time.After(2 * time.Second):
					t.Fatalf("timed out waiting for grok wake #%d", i)
				}
			}
		}
		waitRateLimited(t, filepath.Join(f.p.State, "proxy.log"), "grok_wake_skipped", "msg-grk-cap-31")
		if got := wakes.Load(); got != 30 {
			t.Fatalf("grok wakes = %d, want 30 (wake #31 must be stopped by ceiling)", got)
		}
		if _, err := f.ep.inbox.Read("msg-grk-cap-31"); err != nil {
			t.Fatalf("message #31 missing from durable inbox: %v", err)
		}
	})

	t.Run("cursor_stops_at_30", func(t *testing.T) {
		t.Setenv(AutoWakeMaxPerHourEnv, "30")
		t.Setenv(harness.CursorAutoWakeEnv, "1")
		f := newMCPFixture(t, "cursor")
		spy := &spyCursorRunner{done: make(chan struct{}, 40)}
		f.ep.setCursorWakerForTest(&harness.CursorWaker{
			ChatID:    "chat_cap_30",
			Runner:    spy,
			LookPath:  func(string) (string, error) { return "/bin/cursor-agent", nil },
			EnabledFn: func() bool { return true },
		})

		for i := 1; i <= 31; i++ {
			msgID := fmt.Sprintf("msg-cur-cap-%02d", i)
			body := fmt.Sprintf("%s\nmsg %d\n%s", harness.RelayFirst, i, harness.RelayLast)
			sender := fmt.Sprintf("peer%02d (ins_Peer%02d)", i, i)
			if !f.p.Deliver(sender, "", "msg", body, msgID, deliverOpts{}) {
				t.Fatalf("Deliver(%d) returned false", i)
			}
			if i <= 30 {
				select {
				case <-spy.done:
				case <-time.After(2 * time.Second):
					t.Fatalf("timed out waiting for cursor wake #%d", i)
				}
			}
		}
		waitRateLimited(t, filepath.Join(f.p.State, "proxy.log"), "cursor_wake_skipped", "msg-cur-cap-31")
		if got := spy.count(); got != 30 {
			t.Fatalf("cursor wakes = %d, want 30 (wake #31 must be stopped by ceiling)", got)
		}
		if _, err := f.ep.inbox.Read("msg-cur-cap-31"); err != nil {
			t.Fatalf("message #31 missing from durable inbox: %v", err)
		}
	})

	t.Run("opencode_stops_at_30_and_zero_unlimited", func(t *testing.T) {
		// Opt-in cap: DefaultAutoWakeMaxPerHour is 0 once WakeBrake is wired, so set 30 explicitly.
		t.Setenv(AutoWakeMaxPerHourEnv, "30")
		var hits atomic.Int32
		srv := newMockOpenCodeForkServer(t, "sess_cap_01", "/tmp")
		srv.onPrompt = func(forkID, ref, text string) {
			hits.Add(1)
		}

		f := newMCPFixture(t, "opencode")
		waker, err := NewOpenCodeWaker(OpenCodeWakeConfig{
			ServerURL: srv.srv.URL,
			SessionID: "sess_cap_01",
		})
		if err != nil {
			t.Fatal(err)
		}
		f.ep.setOpenCodeWaker(waker)
		optInTestCellAutoWake(t, f.ep)

		for i := 1; i <= 31; i++ {
			msgID := fmt.Sprintf("msg-oc-cap-%02d", i)
			body := fmt.Sprintf("%s\nmsg %d\n%s", harness.RelayFirst, i, harness.RelayLast)
			sender := fmt.Sprintf("peer%02d (ins_Peer%02d)", i, i)
			if !f.p.Deliver(sender, "", "msg", body, msgID, deliverOpts{}) {
				t.Fatalf("Deliver(%d) returned false", i)
			}
			f.ep.openCodeWakeCtrl.waitIdle()
		}
		if got := hits.Load(); got != 30 {
			t.Fatalf("opencode wakes = %d, want 30 (wake #31 must be stopped by ceiling)", got)
		}
		if _, err := f.ep.inbox.Read("msg-oc-cap-31"); err != nil {
			t.Fatalf("message #31 missing from durable inbox: %v", err)
		}

		// A4SX_AUTO_WAKE_MAX_PER_HOUR=0 disables ceiling (unlimited).
		t.Setenv(AutoWakeMaxPerHourEnv, "0")
		f2 := newMCPFixture(t, "opencode")
		f2.ep.setOpenCodeWaker(waker)
		optInTestCellAutoWake(t, f2.ep)
		hits.Store(0)
		for i := 1; i <= 35; i++ {
			msgID := fmt.Sprintf("msg-oc-unlim-%02d", i)
			body := fmt.Sprintf("%s\nmsg %d\n%s", harness.RelayFirst, i, harness.RelayLast)
			sender := fmt.Sprintf("peer%02d (ins_Peer%02d)", i, i)
			if !f2.p.Deliver(sender, "", "msg", body, msgID, deliverOpts{}) {
				t.Fatalf("Deliver(%d) returned false", i)
			}
			f2.ep.openCodeWakeCtrl.waitIdle()
		}
		if got := hits.Load(); got != 35 {
			t.Fatalf("unlimited opencode wakes = %d, want 35", got)
		}
	})
}

// TestAutoWakeBrokenRunAndTimeoutLogUnknownNeverRefused proves that post-start timeouts and
// broken runs across Codex, Grok, and Cursor record state="unknown" / reason="not_known", never "refused".
func TestAutoWakeBrokenRunAndTimeoutLogUnknownNeverRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stand-in")
	}

	readEvents := func(t *testing.T, path string) []map[string]any {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				out = append(out, m)
			}
		}
		return out
	}

	checkUnknownEvent := func(t *testing.T, logPath, wantEvent string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var evs []map[string]any
		for time.Now().Before(deadline) {
			evs = readEvents(t, logPath)
			for _, ev := range evs {
				if reason, _ := ev["reason"].(string); strings.Contains(reason, "refused") {
					t.Fatalf("broken/timed-out wake must NEVER log refused, got %v", ev)
				}
				if name, _ := ev["ev"].(string); name == wantEvent {
					if ev["state"] != "unknown" || ev["reason"] != "not_known" {
						t.Fatalf("event %s = %v; want state=unknown reason=not_known", wantEvent, ev)
					}
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("expected event %q in %v", wantEvent, evs)
	}

	dir := t.TempDir()
	// it names a tried version (without one the wake is skipped before the run), then its run breaks
	brokenAt := func(t *testing.T, name, version string) string {
		t.Helper()
		bin := filepath.Join(dir, name)
		script := "#!/usr/bin/env sh\nif [ \"$1\" = \"--version\" ]; then echo '" + version + "'; exit 0; fi\nexit 2\n"
		if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		return bin
	}

	t.Run("codex", func(t *testing.T) {
		f := newMCPFixture(t, "codex")
		writeCodexTestBindings(t, f.attachDir, map[string]any{
			"thr_codex_fail_01": map[string]any{
				"instance_id": mcpTestIID,
				"harness":     "codex",
				"proxy_kind":  MCPAttachHarness,
			},
		})
		f.ep.setCodexWakeConfig(codexWakeConfig{enabled: true, execBin: brokenAt(t, "codex", "codex-cli "+harness.CodexTriedVersions[0])})
		msg := harness.RelayFirst + "\nfail test\n" + harness.RelayLast
		f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg, "msg-unk-cdx", deliverOpts{})
		checkUnknownEvent(t, filepath.Join(f.p.State, "proxy.log"), "codex_wake_unknown")
		f.ep.codexWakeCtrl.stop()
	})

	t.Run("grok", func(t *testing.T) {
		f := newMCPFixture(t, "grok-build")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q]}`+"\n", f.ep.iid, f.ep.iid))
		f.ep.mcpMu.Lock()
		f.ep.cellsPath = cellsFile
		f.ep.mcpMu.Unlock()
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
			Enabled:   true,
			Bin:       brokenAt(t, "grok", "grok "+harness.GrokTriedVersions[0]),
			SessionID: mcpGrokTestSID,
		})
		msg := harness.RelayFirst + "\nfail test\n" + harness.RelayLast
		f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg, "msg-unk-grk", deliverOpts{})
		checkUnknownEvent(t, filepath.Join(f.p.State, "proxy.log"), "grok_wake_unknown")
		f.ep.grokWakeCtrl.stop()
	})

	t.Run("cursor", func(t *testing.T) {
		t.Setenv(harness.CursorAutoWakeEnv, "1")
		f := newMCPFixture(t, "cursor")
		f.ep.setCursorWakerForTest(&harness.CursorWaker{
			BinPath:   brokenAt(t, "cursor", "unknown"),
			ChatID:    "chat_fail_01",
			EnabledFn: func() bool { return true },
		})
		msg := harness.RelayFirst + "\nfail test\n" + harness.RelayLast
		f.p.Deliver("peer1 (ins_Peer01)", "", "msg", msg, "msg-unk-cur", deliverOpts{})
		checkUnknownEvent(t, filepath.Join(f.p.State, "proxy.log"), "cursor_wake_unknown")
		f.ep.cursorWake.stop()
	})
}

// A message that arrives while the wake for a collected message runs gets its own wake once that one ends.
func TestAutoWakeMessageDuringACollectedWakeIsNotForgotten(t *testing.T) {
	t.Setenv(AutoWakeMaxPerHourEnv, "30")
	f := newMCPFixture(t, "codex")
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_collected": map[string]any{"instance_id": mcpTestIID, "harness": "codex", "proxy_kind": MCPAttachHarness},
	})
	started, release := make(chan string, 8), make(chan struct{})
	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled: true,
		wakeFn: func(ctx context.Context, threadID, pointer string) (string, string, error) {
			started <- pointer
			<-release
			return "test", "ok", nil
		},
	})
	for i := 1; i <= 4; i++ { // each arrives while the wake for the one before it runs
		body := fmt.Sprintf("%s\nmsg %d\n%s", harness.RelayFirst, i, harness.RelayLast)
		if !f.p.Deliver(fmt.Sprintf("peer%d (ins_Peer%d)", i, i), "", "msg", body, fmt.Sprintf("msg-collected-%d", i), deliverOpts{}) {
			t.Fatalf("Deliver(%d) returned false", i)
		}
		if i > 1 {
			release <- struct{}{} // the wake for message i-1 ends
		}
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatalf("no wake for message %d", i)
		}
	}
	close(release)
}
