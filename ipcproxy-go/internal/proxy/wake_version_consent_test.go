package proxy

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

func writeWakeConsentCellsJSON(t *testing.T, path, iid, allowedVer string) {
	t.Helper()
	var body string
	if allowedVer == "" {
		body = fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q]}`+"\n", iid)
	} else {
		body = fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"wake_allowed_untried_version":{%q:%q}}`+"\n", iid, iid, allowedVer)
	}
	writeTestCellsPolicy(t, path, body)
}

func appendConsentInboxMsg(t *testing.T, ep *mcpAttachEndpoint, msgID, from, body string) string {
	t.Helper()
	ref := agyattach.ShortRef(msgID)
	if err := ep.inbox.Append(MCPInboxMessage{
		MsgID:      msgID,
		Ref:        ref,
		FullHash:   agyattach.FullHash(msgID),
		From:       from,
		Mesh:       "msh_1",
		ReceivedAt: time.Now().UTC().Format(time.RFC3339),
		Body:       body,
	}); err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestWakeVersionConsentExactBindingAllThreePrograms(t *testing.T) {
	const (
		wantOCUntriedFmt   = "OpenCode %s hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer."
		wantOCUnreadable   = "a4sx couldn't find out which version of OpenCode this is, so new messages wait and don't start this chat."
		grokSID            = "11111111-2222-3333-4444-555555555555"
		codexThreadID      = "thr_consent_01"
		openCodeOrigSessID = "ses_orig_consent_01"
	)

	t.Run("grok", func(t *testing.T) {
		f := newMCPFixture(t, "grok")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		f.ep.cellsPath = cellsFile
		writeGrokConsent := func(allowedVer string) {
			var body string
			if allowedVer == "" {
				body = fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q]}`+"\n", f.ep.iid, f.ep.iid)
			} else {
				body = fmt.Sprintf(`{"v":1,"cells":[],"auto_wake":[%q],"grok_allow_read":[%q],"wake_allowed_untried_version":{%q:%q}}`+"\n", f.ep.iid, f.ep.iid, f.ep.iid, allowedVer)
			}
			writeTestCellsPolicy(t, cellsFile, body)
		}
		// Policy "on" + grok_allow_read MUST NOT allow untried version 1.0.105.
		writeGrokConsent("")

		msgID := "msg-grok-ver-1"
		ref := appendConsentInboxMsg(t, f.ep, msgID, "alice", "hi grok")
		readURL := "http://" + f.ep.lnAddr.String() + "/v1/inbox/" + msgID
		bin105 := makeHelperWrapperScript(t, "grok", "1.0.105", grokSID, "reply-105", readURL, f.ep.token)
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{Enabled: true, SessionID: grokSID, Bin: bin105, Timeout: 10 * time.Second})

		done := make(chan bool, 1)
		f.ep.grokWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
		if <-done {
			t.Fatal("grok 1.0.105 must NOT wake just because auto_wake policy is on")
		}
		_, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["grok_untried_version"] != "1.0.105" || st["grok_version_unreadable"] != nil {
			t.Fatalf("unexpected grok status for untried 1.0.105: %+v", st)
		}

		// Store exact consent for 1.0.105 -> retry-untried wakes the waiting message!
		writeGrokConsent("1.0.105")
		rc, rbody, _ := f.req(t, http.MethodPost, "/v1/wake/retry-untried", f.ep.token, "", nil)
		if rc != 200 || rbody["triggered"] != true {
			t.Fatalf("retry-untried expected 200 triggered=true, got %d %+v", rc, rbody)
		}
		waitForPendingDraftCount(t, f.ep, 1)
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["grok_untried_version"] != nil || st["grok_version_unreadable"] != nil {
			t.Fatalf("expected grok untried fields cleared after wake, got %+v", st)
		}

		// Update to next untried version 1.0.106 -> NO wake again!
		bin106 := makeHelperWrapperScript(t, "grok", "1.0.106", grokSID, "reply-106", readURL, f.ep.token)
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{Enabled: true, SessionID: grokSID, Bin: bin106, Timeout: 10 * time.Second})
		msgID2 := "msg-grok-ver-2"
		done2 := make(chan bool, 1)
		f.ep.grokWakeCtrl.triggerWithDone(msgID2, agyattach.ShortRef(msgID2), func(ok bool) { done2 <- ok })
		if <-done2 {
			t.Fatal("grok 1.0.106 must NOT wake when only 1.0.105 is consented")
		}
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["grok_untried_version"] != "1.0.106" {
			t.Fatalf("expected grok_untried_version=1.0.106, got %+v", st)
		}

		// Unreadable version -> NO wake, unreadable status set!
		binBad := makeHelperWrapperScript(t, "grok", "garbage-no-semver", grokSID, "reply-bad", readURL, f.ep.token)
		f.ep.setGrokWakeConfig(harness.GrokWakeConfig{Enabled: true, SessionID: grokSID, Bin: binBad, Timeout: 10 * time.Second})
		done3 := make(chan bool, 1)
		f.ep.grokWakeCtrl.triggerWithDone("msg-grok-ver-3", agyattach.ShortRef("msg-grok-ver-3"), func(ok bool) { done3 <- ok })
		if <-done3 {
			t.Fatal("grok unreadable version must NOT wake")
		}
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["grok_version_unreadable"] != true || st["grok_untried_version"] != "unknown" {
			t.Fatalf("expected unreadable status for grok, got %+v", st)
		}
	})

	t.Run("codex", func(t *testing.T) {
		f := newMCPFixture(t, "codex")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		f.ep.cellsPath = cellsFile
		writeCodexTestBindings(t, f.ep.dir, map[string]any{
			codexThreadID: map[string]any{"instance_id": f.ep.iid, "harness": "codex", "proxy_kind": MCPAttachHarness},
		})
		writeWakeConsentCellsJSON(t, cellsFile, f.ep.iid, "")

		msgID := "msg-codex-ver-1"
		ref := appendConsentInboxMsg(t, f.ep, msgID, "alice", "hi codex")
		readURL := "http://" + f.ep.lnAddr.String() + "/v1/inbox/" + msgID
		homeDir := t.TempDir()
		bin181 := makeHelperWrapperScript(t, "codex", "0.181.0", "", "cx-reply-181", readURL, f.ep.token)
		f.ep.setCodexWakeConfig(codexWakeConfig{enabled: true, execBin: bin181, codexHome: homeDir, turnTimeout: 10 * time.Second})

		done := make(chan bool, 1)
		f.ep.codexWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
		if <-done {
			t.Fatal("codex 0.181.0 must NOT wake just because auto_wake policy is on")
		}
		_, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["codex_untried_version"] != "0.181.0" || st["codex_version_unreadable"] != nil {
			t.Fatalf("unexpected codex status for 0.181.0: %+v", st)
		}

		// Exact consent for 0.181.0 allows waking.
		writeWakeConsentCellsJSON(t, cellsFile, f.ep.iid, "0.181.0")
		rc, rbody, _ := f.req(t, http.MethodPost, "/v1/wake/retry-untried", f.ep.token, "", nil)
		if rc != 200 || rbody["triggered"] != true {
			t.Fatalf("codex retry-untried expected 200 triggered=true, got %d %+v", rc, rbody)
		}
		waitForPendingDraftCount(t, f.ep, 1)

		// Next untried version 0.182.0 is blocked again.
		bin182 := makeHelperWrapperScript(t, "codex", "0.182.0", "", "cx-reply-182", readURL, f.ep.token)
		f.ep.setCodexWakeConfig(codexWakeConfig{enabled: true, execBin: bin182, codexHome: homeDir, turnTimeout: 10 * time.Second})
		done2 := make(chan bool, 1)
		f.ep.codexWakeCtrl.triggerWithDone("msg-codex-ver-2", agyattach.ShortRef("msg-codex-ver-2"), func(ok bool) { done2 <- ok })
		if <-done2 {
			t.Fatal("codex 0.182.0 must NOT wake when only 0.181.0 is consented")
		}
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["codex_untried_version"] != "0.182.0" {
			t.Fatalf("expected codex_untried_version=0.182.0, got %+v", st)
		}

		// Unreadable version -> NO wake, unreadable status set.
		binBad := makeHelperWrapperScript(t, "codex", "not-a-version", "", "cx-reply-bad", readURL, f.ep.token)
		f.ep.setCodexWakeConfig(codexWakeConfig{enabled: true, execBin: binBad, codexHome: homeDir, turnTimeout: 10 * time.Second})
		done3 := make(chan bool, 1)
		f.ep.codexWakeCtrl.triggerWithDone("msg-codex-ver-3", agyattach.ShortRef("msg-codex-ver-3"), func(ok bool) { done3 <- ok })
		if <-done3 {
			t.Fatal("codex unreadable version must NOT wake")
		}
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["codex_version_unreadable"] != true || st["codex_untried_version"] != "unknown" {
			t.Fatalf("expected unreadable status for codex, got %+v", st)
		}
	})

	t.Run("opencode", func(t *testing.T) {
		f := newMCPFixture(t, "opencode")
		cellsFile := filepath.Join(t.TempDir(), "cells.json")
		f.ep.cellsPath = cellsFile
		writeWakeConsentCellsJSON(t, cellsFile, f.ep.iid, "")

		m := newMockOpenCodeForkServer(t, openCodeOrigSessID, `C:\work\proj`)
		m.version = "2.6.8"
		w, _ := newTestForkWaker(t, m.srv.URL, openCodeOrigSessID)
		f.ep.setOpenCodeWaker(w)

		msgID := "msg-oc-ver-1"
		ref := appendConsentInboxMsg(t, f.ep, msgID, "alice", "hi oc")
		done := make(chan bool, 1)
		f.ep.openCodeWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done <- ok })
		if <-done {
			t.Fatal("opencode 2.6.8 must NOT wake just because auto_wake policy is on")
		}
		_, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		wantWarn := fmt.Sprintf(wantOCUntriedFmt, "2.6.8")
		if st["opencode_untried_version"] != "2.6.8" || st["opencode_untried_warning"] != wantWarn || st["opencode_version_unreadable"] != nil {
			t.Fatalf("unexpected opencode status for 2.6.8: %+v", st)
		}

		// Exact consent for 2.6.8 allows waking.
		writeWakeConsentCellsJSON(t, cellsFile, f.ep.iid, "2.6.8")
		done2 := make(chan bool, 1)
		f.ep.openCodeWakeCtrl.triggerWithDone(msgID, ref, func(ok bool) { done2 <- ok })
		if !<-done2 {
			t.Fatal("opencode 2.6.8 should wake once exact consent is stored in cells.json")
		}

		// Update to 2.6.9 -> blocked again!
		m.version = "2.6.9"
		done3 := make(chan bool, 1)
		f.ep.openCodeWakeCtrl.triggerWithDone("msg-oc-ver-2", agyattach.ShortRef("msg-oc-ver-2"), func(ok bool) { done3 <- ok })
		if <-done3 {
			t.Fatal("opencode 2.6.9 must NOT wake when only 2.6.8 is consented")
		}
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["opencode_untried_version"] != "2.6.9" {
			t.Fatalf("expected opencode_untried_version=2.6.9, got %+v", st)
		}

		// Unreadable version (empty version in /api/info) -> NO wake, unreadable status + verbatim warning!
		m.version = ""
		done4 := make(chan bool, 1)
		f.ep.openCodeWakeCtrl.triggerWithDone("msg-oc-ver-3", agyattach.ShortRef("msg-oc-ver-3"), func(ok bool) { done4 <- ok })
		if <-done4 {
			t.Fatal("opencode unreadable version must NOT wake")
		}
		_, st, _ = f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
		if st["opencode_version_unreadable"] != true || st["opencode_untried_version"] != "unknown" || st["opencode_untried_warning"] != wantOCUnreadable {
			t.Fatalf("expected unreadable status for opencode, got %+v", st)
		}
		// Verify OpenCodeWaker.isUntriedVersionAllowed rejects empty/unknown even with func returning true.
		w.SetAllowUntriedVersionFunc(func(string) bool { return true })
		if w.isUntriedVersionAllowed("") || w.isUntriedVersionAllowed("unknown") {
			t.Fatal("unreadable versions must never pass isUntriedVersionAllowed")
		}
	})
}

func TestCodexAppServerSockDisabledCleanly(t *testing.T) {
	cfg := codexWakeConfig{
		enabled:  true,
		sockPath: filepath.Join(t.TempDir(), "codex.sock"),
	}
	if cfg.configured() {
		t.Fatal("codexWakeConfig with only sockPath must NOT be treated as configured")
	}

	f := newMCPFixture(t, "codex")
	writeCodexTestBindings(t, f.ep.dir, map[string]any{
		"thr_sock_off_01": map[string]any{"instance_id": f.ep.iid, "harness": "codex", "proxy_kind": MCPAttachHarness},
	})
	// Force invoke wakeCodexBoundThreadWithDraftCtx directly with sockPath-only config.
	f.ep.setCodexWakeConfig(cfg)
	_, _, _, reason, uncertain := f.ep.wakeCodexBoundThreadWithDraftCtx(context.Background(), "m1", "ref1", "ptr")
	if reason != "not_configured" && reason != "app_server_sock_disabled" {
		t.Fatalf("expected disabled/not_configured reason for sockPath-only, got %q (uncertain=%v)", reason, uncertain)
	}

	// wsURL + tokenFile without execBin must also be disabled cleanly.
	wsCfg := codexWakeConfig{
		enabled:   true,
		wsURL:     "ws://127.0.0.1:4500/rpc",
		tokenFile: filepath.Join(t.TempDir(), "codex.tok"),
	}
	if wsCfg.configured() {
		t.Fatal("codexWakeConfig with only wsURL+tokenFile must NOT be treated as configured")
	}
	f.ep.setCodexWakeConfig(wsCfg)
	_, _, _, wsReason, wsUncertain := f.ep.wakeCodexBoundThreadWithDraftCtx(context.Background(), "m2", "ref2", "ptr")
	if wsReason != "not_configured" && wsReason != "app_server_ws_disabled" {
		t.Fatalf("expected disabled/not_configured reason for wsURL-only, got %q (uncertain=%v)", wsReason, wsUncertain)
	}
}
