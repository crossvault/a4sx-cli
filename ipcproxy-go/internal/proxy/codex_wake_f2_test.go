package proxy

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCodexWakeInFlightBlocksSendAndExposesStatus(t *testing.T) {
	t.Setenv(CodexAutoWakeEnv, "1")
	f := newMCPFixture(t, "codex")
	writeCodexTestBindings(t, f.attachDir, map[string]any{
		"thr_codex_inflight_01": map[string]any{
			"instance_id": f.ep.iid,
			"harness":     "codex",
			"proxy_kind":  MCPAttachHarness,
		},
	})
	cellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
	f.ep.mcpMu.Lock()
	f.ep.cellsPath = cellsFile
	f.ep.mcpMu.Unlock()

	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})

	f.ep.setCodexWakeConfig(codexWakeConfig{
		enabled: true,
		timeout: 5 * time.Second,
		wakeFn: func(ctx context.Context, threadID, pointer string) (string, string, error) {
			close(started)
			<-release
			return "exec_resume", "exec", nil
		},
	})

	// Before wake: codex_wake_in_flight is false.
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["codex_wake_in_flight"] != false {
		t.Fatalf("pre-wake status: code=%d codex_wake_in_flight=%v", code, st["codex_wake_in_flight"])
	}

	// Trigger wake asynchronously.
	f.ep.codexWakeCtrl.triggerWithDone("01CODEXINFLIGHT01", "aabbccddeeff", func(ok bool) {
		close(done)
	})

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Codex wake to enter wakeFn")
	}

	// While wake is in flight: status reports codex_wake_in_flight=true and POST /v1/send is refused 403 send_not_allowed.
	code, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["codex_wake_in_flight"] != true {
		t.Fatalf("in-flight status: code=%d codex_wake_in_flight=%v", code, st["codex_wake_in_flight"])
	}
	sendCode, sendBody, _ := f.req(t, http.MethodPost, "/v1/send", f.ep.token, "", map[string]any{
		"to":   "alice",
		"text": "sneaky direct send during wake",
	})
	if sendCode != http.StatusForbidden || sendBody["error"] != "send_not_allowed" {
		t.Fatalf("POST /v1/send during Codex wake: code=%d body=%v, want 403 send_not_allowed", sendCode, sendBody)
	}

	close(release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Codex wake to finish")
	}

	// After wake: codex_wake_in_flight resets to false.
	code, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 || st["codex_wake_in_flight"] != false {
		t.Fatalf("post-wake status: code=%d codex_wake_in_flight=%v", code, st["codex_wake_in_flight"])
	}
}

func TestCodexWakeStatusGlobalOffReason(t *testing.T) {
	cases := []struct {
		name       string
		envVal     string
		wantReason string
	}{
		{"env_unset", "", "global_off"},
		{"env_zero", "0", "global_off"},
		{"env_on_no_bin", "1", "not_configured"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(CodexAutoWakeEnv, tc.envVal)
			t.Setenv(CodexExecBinEnv, "")
			f := newMCPFixture(t, "codex")
			cellsFile := filepath.Join(t.TempDir(), "cells.json")
			writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake":["`+mcpTestIID+`"]}`)
			f.ep.mcpMu.Lock()
			f.ep.cellsPath = cellsFile
			f.ep.mcpMu.Unlock()

			code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
			if code != 200 {
				t.Fatalf("GET /v1/status code = %d, want 200", code)
			}
			if st["auto_wake"] != false || st["delivery_mode"] != "pull" {
				t.Fatalf("status = %v, want auto_wake=false delivery_mode=pull", st)
			}
			if got := st["auto_wake_reason"]; got != tc.wantReason {
				t.Fatalf("auto_wake_reason = %q, want %q (status=%v)", got, tc.wantReason, st)
			}
		})
	}
}

func TestCodexAnswerPendingNoticeUsesCodexEvent(t *testing.T) {
	t.Setenv(CodexAutoWakeEnv, "1")
	f := newMCPFixture(t, "codex")
	f.ep.handleWakeAnswer("01CODEXPEND01", "alice", "codex", "draft reply from codex", false, false)

	raw, err := os.ReadFile(filepath.Join(f.p.State, "proxy.log"))
	if err != nil {
		t.Fatalf("read proxy.log: %v", err)
	}
	logStr := string(raw)
	if !strings.Contains(logStr, `"codex_answer_pending_notice"`) {
		t.Fatalf("expected codex_answer_pending_notice in proxy.log, got:\n%s", logStr)
	}
	if strings.Contains(logStr, `"grok_answer_pending_notice"`) {
		t.Fatalf("Codex pending draft must NOT emit grok_answer_pending_notice, got:\n%s", logStr)
	}
}
