package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

// TestOpenCodeWakeBrakeCountsReadToolErrorIdenticallyAndSkipsPreStart proves:
//   - 40 messages from one cell where every run ends with ReadToolError slow the WakeBrake
//     at the exact same wake count (31st wake) as 40 successful runs.
//   - Pre-start failures (unreachable server, untried version, PATCH read-back mismatch)
//     return FinishWake(false) and stay uncounted (never slow).
//   - Post-prompt errors (wait failure after HTTP 200 prompt acceptance) return FinishWake(true).
func TestOpenCodeWakeBrakeCountsReadToolErrorIdenticallyAndSkipsPreStart(t *testing.T) {
	run40 := func(t *testing.T, mode string) (slowedAt int, doneTrueCount int, finalState string) {
		t.Helper()
		const origID = "ses_orig_brake_01"
		m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
		switch mode {
		case "read_tool_error":
			m.readToolErr = true
		case "success":
			m.replyText = "ok reply"
			m.onPrompt = func(forkID, r, text string) {}
		case "patch_fail":
			m.patchStatus = http.StatusInternalServerError
		case "untried_version":
			m.version = "2.9.9"
		case "wait_error_after_prompt":
			m.waitStatus = http.StatusInternalServerError
		}

		f := newMCPFixture(t, "opencode")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		writeTestCellsPolicy(t, cellsFile, `{"v":1,"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
		f.ep.mcpMu.Lock()
		f.ep.cellsPath = cellsFile
		f.ep.mcpMu.Unlock()
		f.ep.wakeLimiter = nil
		clk := newBrakeClock(time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC))
		wb := newTestWakeBrake(t, WakeBrakeStatePath(f.attachDir, mcpTestIID), clk, nil)
		f.ep.wakeBrake = wb

		w, _ := newTestForkWaker(t, m.srv.URL, origID)
		f.ep.setOpenCodeWaker(w)

		if mode == "success" {
			m.mu.Lock()
			m.onPrompt = func(forkID, r, text string) {
				_, _ = f.ep.inbox.Read(r)
			}
			m.mu.Unlock()
		}

		const peer = "cell-loop"
		for i := 1; i <= 40; i++ {
			msgID := fmt.Sprintf("msg-%s-%02d", mode, i)
			ref := appendConsentInboxMsg(t, f.ep, msgID, peer, "ping")
			// Simulate the ping-pong loop: peer sent a message after this cell replied.
			wb.RecordSend(peer)
			dec := wb.DecideWake(peer, msgID, ref)
			if !dec.Allow {
				if slowedAt == 0 && dec.JustSlowed {
					slowedAt = i
				}
				continue
			}
			done := make(chan bool, 1)
			f.ep.openCodeWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) {
				wb.FinishWake(ok)
				done <- ok
			})
			if <-done {
				doneTrueCount++
			}
			// Keep the per-sender inbox quota from filling when runs leave the message unread.
			_, _ = f.ep.inbox.Read(ref)
			clk.Advance(5 * time.Second)
		}
		return slowedAt, doneTrueCount, wb.Status().State
	}

	okSlowedAt, okTrue, okState := run40(t, "success")
	errSlowedAt, errTrue, errState := run40(t, "read_tool_error")
	if okSlowedAt == 0 || okState != "slowed" {
		t.Fatalf("success baseline did not slow: slowedAt=%d doneTrue=%d state=%q", okSlowedAt, okTrue, okState)
	}
	if errSlowedAt != okSlowedAt || errTrue != okTrue || errState != okState {
		t.Fatalf("ReadToolError must slow WakeBrake identically to success: read_tool_error=(slowedAt=%d doneTrue=%d state=%q) success=(slowedAt=%d doneTrue=%d state=%q)",
			errSlowedAt, errTrue, errState, okSlowedAt, okTrue, okState)
	}

	// Pre-start failures stay uncounted and never slow.
	for _, preMode := range []string{"patch_fail", "untried_version"} {
		slowedAt, doneTrue, state := run40(t, preMode)
		if slowedAt != 0 || doneTrue != 0 || state == "slowed" {
			t.Fatalf("pre-start failure %s must stay uncounted: slowedAt=%d doneTrue=%d state=%q", preMode, slowedAt, doneTrue, state)
		}
	}

	// Post-prompt wait error (after HTTP 200 prompt acceptance) MUST count toward WakeBrake.
	waitSlowedAt, waitTrue, waitState := run40(t, "wait_error_after_prompt")
	if waitSlowedAt != okSlowedAt || waitTrue != okTrue || waitState != "slowed" {
		t.Fatalf("post-prompt wait error must slow WakeBrake identically to success: wait=(slowedAt=%d doneTrue=%d state=%q) success=(slowedAt=%d doneTrue=%d state=%q)",
			waitSlowedAt, waitTrue, waitState, okSlowedAt, okTrue, okState)
	}
}

func TestCodexWakeFinishWakeCounting(t *testing.T) {
	const threadID = "thr_brake_count_01"
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"success", nil, true},
		{"uncertain_after_start", &harness.UncertainErr{Kind: "not_known", Err: errors.New("codex_exec_failed")}, true},
		{"codex_read_blocked_prestart", &harness.CodexSettingsBlockedErr{Reason: "config_read_failed"}, false},
		{"profile_unsupported_prestart", &harness.CodexProfileUnsupportedErr{}, false},
		{"non_git_folder_prestart", &harness.CodexNonGitDirErr{}, false},
		{"missing_env_prestart", harness.ErrCodexMissingEnv, false},
		{"refused_prestart", &harness.RefusedErr{Kind: "bad_thread"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMCPFixture(t, "codex")
			f.ep.wakeLimiter = nil
			writeCodexTestBindings(t, f.attachDir, map[string]any{
				threadID: map[string]any{
					"instance_id": f.ep.iid,
					"harness":     "codex",
					"proxy_kind":  MCPAttachHarness,
				},
			})
			f.ep.setCodexWakeConfig(codexWakeConfig{
				enabled: true,
				wakeFn: func(ctx context.Context, tid, pointer string) (string, string, error) {
					return "exec_resume", "exec", tc.err
				},
			})
			msgID := "msg-cx-brake-" + tc.name
			ref := appendConsentInboxMsg(t, f.ep, msgID, "peer-cx", "hi")
			done := make(chan bool, 1)
			f.ep.codexWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
			if got := <-done; got != tc.want {
				t.Fatalf("case=%s FinishWake got=%v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestGrokWakeFinishWakeCounting(t *testing.T) {
	const sid = "11111111-2222-3333-4444-555555555566"
	cases := []struct {
		name   string
		stdout string
		stderr string
		err    error
		want   bool
	}{
		{"success", `{"sessionId":"` + sid + `","stopReason":"end_turn","text":"ok"}`, "", nil, true},
		{"cancelled_after_start", `{"sessionId":"` + sid + `","is_error":true,"stopReason":"cancelled"}`, "permission required: " + harness.GrokReadToolName + " was not run", nil, true},
		{"soft_deny_after_start", `{"sessionId":"` + sid + `","stopReason":"end_turn","text":"no"}`, "", nil, true},
		{"uncertain_after_start", "", "", &harness.UncertainErr{Kind: "not_known", Err: errors.New("timeout")}, true},
		{"session_mismatch_after_start", `{"sessionId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","stopReason":"end_turn"}`, "", nil, true},
		{"refused_bad_bin_prestart", "", "", nil, false},
		{"refused_bad_cwd_prestart", "", "", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMCPFixture(t, "grok")
			f.ep.wakeLimiter = nil
			cellsFile := filepath.Join(t.TempDir(), "cells.json")
			f.ep.cellsPath = cellsFile
			writeTestCellsPolicy(t, cellsFile, fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q]}`+"\n", f.ep.iid, f.ep.iid))
			binPath := filepath.Join(t.TempDir(), "grok")
			cwd := ""
			switch tc.name {
			case "refused_bad_bin_prestart":
				binPath = "relative-grok-bin"
			case "refused_bad_cwd_prestart":
				cwd = "relative-not-abs"
			default:
				if err := os.WriteFile(binPath, []byte("x"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			f.ep.setGrokWakeConfig(harness.GrokWakeConfig{
				Enabled:   true,
				Bin:       binPath,
				SessionID: sid,
				Cwd:       cwd,
				Timeout:   5 * time.Second,
				ExecResumeWithStderr: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, []byte, error) {
					if tc.err != nil {
						return nil, nil, tc.err
					}
					return []byte(tc.stdout), []byte(tc.stderr), nil
				},
			})
			msgID := "msg-gk-brake-" + tc.name
			ref := appendConsentInboxMsg(t, f.ep, msgID, "peer-gk", "hi")
			if tc.name == "success" {
				_, _ = f.ep.inbox.Read(agyattach.ShortRef(msgID))
			}
			done := make(chan bool, 1)
			f.ep.grokWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
			if got := <-done; got != tc.want {
				t.Fatalf("case=%s FinishWake got=%v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestOpenCodeLedgerFailedStatusField(t *testing.T) {
	f := newMCPFixture(t, "opencode")
	m := newMockOpenCodeForkServer(t, "ses_orig_ledger_01", `C:\work\proj`)
	w, _ := newTestForkWaker(t, m.srv.URL, "ses_orig_ledger_01")
	f.ep.setOpenCodeWaker(w)
	f.ep.openCodeWakeCtrl.mu.Lock()
	f.ep.openCodeWakeCtrl.lastErrCode = "opencode_ledger_failed"
	f.ep.openCodeWakeCtrl.mu.Unlock()

	_, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if st["opencode_ledger_failed"] != true {
		t.Fatalf("expected opencode_ledger_failed=true, got %+v", st["opencode_ledger_failed"])
	}
	if st["opencode_ledger_failed_text"] != OpenCodeLedgerFailedText {
		t.Fatalf("opencode_ledger_failed_text=%q, want %q", st["opencode_ledger_failed_text"], OpenCodeLedgerFailedText)
	}
}
