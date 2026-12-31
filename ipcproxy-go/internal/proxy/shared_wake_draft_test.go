package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

// TestSharedWakeHelperProcess acts as a fake grok/codex CLI binary for real production-path tests.
// Controlled strictly by env vars placed in the test process when invoking execBin/Bin.
func TestSharedWakeHelperProcess(t *testing.T) {
	if os.Getenv("MOCK_WAKE_HELPER_MODE") == "" {
		return
	}
	for _, a := range os.Args[1:] {
		if a == "--version" {
			fmt.Println(os.Getenv("MOCK_WAKE_HELPER_VERSION"))
			os.Exit(0)
		}
	}
	// Mark the waking message read via the loopback inbox endpoint when configured.
	if inboxURL := os.Getenv("MOCK_WAKE_HELPER_READ_URL"); inboxURL != "" {
		req, _ := http.NewRequest(http.MethodGet, inboxURL, nil)
		req.Header.Set("Authorization", "Bearer "+os.Getenv("MOCK_WAKE_HELPER_TOKEN"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper http err: %v\n", err)
			os.Exit(2)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			fmt.Fprintf(os.Stderr, "helper http status: %d\n", resp.StatusCode)
			os.Exit(3)
		}
	}
	switch os.Getenv("MOCK_WAKE_HELPER_MODE") {
	case "grok":
		sid := os.Getenv("MOCK_WAKE_HELPER_SID")
		text := os.Getenv("MOCK_WAKE_HELPER_TEXT")
		b, _ := json.Marshal(map[string]any{"sessionId": sid, "text": text, "is_error": false, "stopReason": "end_turn"})
		_, _ = os.Stdout.Write(b)
	case "codex":
		_, _ = os.Stdout.WriteString(os.Getenv("MOCK_WAKE_HELPER_TEXT"))
	}
	os.Exit(0)
}

func makeHelperWrapperScript(t *testing.T, mode, version, sid, text, readURL, tok string) string {
	t.Helper()
	// Use a small Go-compiled helper binary path so Windows and Unix execute cleanly without shell quirks.
	// Note: writing a tiny .cmd/.sh wrapper avoids compiling a whole extra binary per test.
	dir := t.TempDir()
	self := os.Args[0]
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, mode+"-helper.cmd")
		content := strings.Join([]string{
			"@echo off",
			`if "%1"=="--version" (echo ` + version + ` & exit /b 0)`,
			`set "MOCK_WAKE_HELPER_MODE=` + mode + `"`,
			`set "MOCK_WAKE_HELPER_VERSION=` + version + `"`,
			`set "MOCK_WAKE_HELPER_SID=` + sid + `"`,
			`set "MOCK_WAKE_HELPER_TEXT=` + text + `"`,
			`set "MOCK_WAKE_HELPER_READ_URL=` + readURL + `"`,
			`set "MOCK_WAKE_HELPER_TOKEN=` + tok + `"`,
			`"` + self + `" -test.run=TestSharedWakeHelperProcess -- %*`,
		}, "\r\n") + "\r\n"
		if err := os.WriteFile(p, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := filepath.Join(dir, mode+"-helper.sh")
	content := strings.Join([]string{
		"#!/bin/sh",
		fmt.Sprintf("if [ \"$1\" = \"--version\" ]; then echo %q; exit 0; fi", version),
		fmt.Sprintf("MOCK_WAKE_HELPER_MODE=%q", mode),
		fmt.Sprintf("MOCK_WAKE_HELPER_VERSION=%q", version),
		fmt.Sprintf("MOCK_WAKE_HELPER_SID=%q", sid),
		fmt.Sprintf("MOCK_WAKE_HELPER_TEXT=%q", text),
		fmt.Sprintf("MOCK_WAKE_HELPER_READ_URL=%q", readURL),
		fmt.Sprintf("MOCK_WAKE_HELPER_TOKEN=%q", tok),
		"export MOCK_WAKE_HELPER_MODE MOCK_WAKE_HELPER_VERSION MOCK_WAKE_HELPER_SID MOCK_WAKE_HELPER_TEXT MOCK_WAKE_HELPER_READ_URL MOCK_WAKE_HELPER_TOKEN",
		fmt.Sprintf("exec %q -test.run=TestSharedWakeHelperProcess -- \"$@\"", self),
	}, "\n") + "\n"
	if err := os.WriteFile(p, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func waitForPendingDraftCount(t *testing.T, ep *mcpAttachEndpoint, want int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, st := doMCPHTTP(t, ep, http.MethodGet, "/v1/status", ep.token, "", "")
		if cnt, _ := st["pending_sends_count"].(float64); int(cnt) == want {
			return st
		}
		time.Sleep(25 * time.Millisecond)
	}
	_, st := doMCPHTTP(t, ep, http.MethodGet, "/v1/status", ep.token, "", "")
	logRaw, _ := os.ReadFile(filepath.Join(ep.p.State, "proxy.log"))
	t.Fatalf("timed out waiting for pending_sends_count=%d; got %v (port=%d)\nlog:\n%s", want, st["pending_sends_count"], ep.port, string(logRaw))
	return nil
}

func TestSharedWakeDraftFlowOpenCodeApproveAndDiscard(t *testing.T) {
	aliceAid := "01AAAAAAAAAAAAAAAAAAAAAA01"
	ocAid := "01BBBBBBBBBBBBBBBBBBBBBB02"
	alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice-oc", true)
	ocP := newPullOnlyTestProxy(t, "oc-a", ocAid, "p-oc-a", true)
	connectTestLinkPair(t, alice, ocP)
	allowPair(alice, ocP)

	ep := ocP.mcpAttachEP
	ep.harnessDisplay = "opencode"
	ep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, ep.cellsPath, `{"v":1,"default":null,"cells":[],"auto_wake":["`+ep.iid+`"],"grok_allow_read":["`+ep.iid+`"]}`) // allow_send = false
	uiTok := NewUIToken()
	ep.setUIToken(uiTok)

	const origID = "ses_orig_shared_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.configBody = []byte(`[]`)
	m.replyText = "OpenCode exact answer #1"
	m.onPrompt = func(forkID, ref, text string) {
		_, _ = ep.inbox.Read(ref)
	}
	w, _ := newTestForkWaker(t, m.srv.URL, origID)
	ep.setOpenCodeWaker(w)

	// Send msg #1 from alice -> OpenCode wakes (NO setOnDraft!) -> lands in shared store.
	if !ocP.Deliver("alice (ins_Alice1)", "", "msg", openCodeRelayMsg("alice", "q1"), "msg-oc-sh-1", deliverOpts{}) {
		t.Fatal("Deliver 1 failed")
	}
	ep.openCodeWakeCtrl.waitIdle()

	// Send msg #2 -> BOTH drafts must be visible in /v1/status!
	m.mu.Lock()
	m.replyText = "OpenCode exact answer #2"
	m.mu.Unlock()
	if !ocP.Deliver("alice (ins_Alice1)", "", "msg", openCodeRelayMsg("alice", "q2"), "msg-oc-sh-2", deliverOpts{}) {
		t.Fatal("Deliver 2 failed")
	}
	ep.openCodeWakeCtrl.waitIdle()

	st := waitForPendingDraftCount(t, ep, 2)
	if st["ui_approval_available"] != true {
		t.Fatalf("expected ui_approval_available=true, got %v", st["ui_approval_available"])
	}
	list, _ := st["pending_sends"].([]any)
	if len(list) != 2 {
		t.Fatalf("expected 2 pending_sends, got %d", len(list))
	}
	d1 := list[0].(map[string]any)
	d2 := list[1].(map[string]any)
	if d1["program"] != "opencode" || d1["harness"] != "opencode" || d1["draft"] != "OpenCode exact answer #1" {
		t.Fatalf("unexpected draft 1: %+v", d1)
	}
	if d2["program"] != "opencode" || d2["draft"] != "OpenCode exact answer #2" {
		t.Fatalf("unexpected draft 2: %+v", d2)
	}

	// Host and Origin checks enforced on /v1/wake/discard-draft.
	{
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/wake/discard-draft", ep.port), strings.NewReader(`{"draft_id":"`+d1["draft_id"].(string)+`"}`))
		req.Header.Set("Authorization", "Bearer "+ep.token)
		req.Header.Set("Origin", "https://evil.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("discard Origin check = %d; want 403", resp.StatusCode)
		}
	}

	// Discard draft #1 using normal cell token -> ONLY draft #1 removed, #2 stays, msg #1 stays in inbox!
	dc, dres := doMCPHTTP(t, ep, http.MethodPost, "/v1/wake/discard-draft", ep.token, "", `{"draft_id":"`+d1["draft_id"].(string)+`"}`)
	if dc != 200 || dres["discarded"] != true || dres["pending_sends_count"] != float64(1) {
		t.Fatalf("discard draft 1 failed: code=%d resp=%+v", dc, dres)
	}
	if _, err := ep.inbox.Read("msg-oc-sh-1"); err != nil {
		t.Fatalf("discarded waking message must stay in inbox: %v", err)
	}

	// Approve draft #2 with uiToken -> cell B (alice) receives EXACT bytes!
	ac, ares := doMCPHTTP(t, ep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+d2["draft_id"].(string)+`","sha256":"`+d2["sha256"].(string)+`"}`)
	if ac != 200 || ares["sent"] != true || ares["program"] != "opencode" {
		t.Fatalf("approve opencode draft 2 failed: code=%d resp=%+v", ac, ares)
	}
	// Verify alice received exact answer #2 in her inbox.
	deadline := time.Now().Add(3 * time.Second)
	gotBody := ""
	for time.Now().Before(deadline) {
		sums, _, _ := alice.mcpAttachEP.inbox.List(false, 10)
		for _, s := range sums {
			if msg, err := alice.mcpAttachEP.inbox.Read(s.MsgID); err == nil {
				gotBody = msg.Body
			}
		}
		if gotBody == "> OpenCode exact answer #2" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if gotBody != "> OpenCode exact answer #2" {
		t.Fatalf("alice received %q; want %q", gotBody, "> OpenCode exact answer #2")
	}
}

func TestSharedWakeDraftFlowCodexAndGrokProductionPath(t *testing.T) {
	t.Run("codex_exec_draft_and_approve", func(t *testing.T) {
		aliceAid := "01CCCCCCCCCCCCCCCCCCCCCC01"
		cxAid := "01DDDDDDDDDDDDDDDDDDDDDD02"
		alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice-cx", true)
		cxP := newPullOnlyTestProxy(t, "codex-a", cxAid, "p-codex-a", true)
		connectTestLinkPair(t, alice, cxP)
		allowPair(alice, cxP)

		ep := cxP.mcpAttachEP
		ep.harnessDisplay = "codex"
		ep.codexWakeCtrl = newCodexWakeController(ep)
		ep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
		seedGrokPermCellsJSON(t, ep.cellsPath, ep.iid, true, false, false) // allow_send = false
		uiTok := NewUIToken()
		ep.setUIToken(uiTok)

		writeCodexTestBindings(t, ep.dir, map[string]any{
			"thr_shared_01": map[string]any{"instance_id": ep.iid, "harness": "codex", "proxy_kind": MCPAttachHarness},
		})
		readURL := fmt.Sprintf("http://127.0.0.1:%d/v1/inbox/%s", ep.port, "msg-cx-sh-1")
		helper := makeHelperWrapperScript(t, "codex", "0.180.0", "", "Codex final answer bytes", readURL, ep.token)
		ep.setCodexWakeConfig(codexWakeConfig{
			enabled:     true,
			execBin:     helper,
			codexHome:   t.TempDir(), // empty dir, no config.toml (CODEX 4!)
			turnTimeout: 10 * time.Second,
		})

		if !cxP.Deliver("alice (ins_Alice1)", "", "msg", openCodeRelayMsg("alice", "q-codex"), "msg-cx-sh-1", deliverOpts{}) {
			t.Fatal("Deliver codex failed")
		}
		st := waitForPendingDraftCount(t, ep, 1)
		list, _ := st["pending_sends"].([]any)
		d := list[0].(map[string]any)
		if d["program"] != "codex" || d["harness"] != "codex" || d["draft"] != "Codex final answer bytes" {
			t.Fatalf("unexpected codex draft: %+v", d)
		}
		// Approve with uiToken -> alice receives exact bytes!
		ac, ares := doMCPHTTP(t, ep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+d["draft_id"].(string)+`","sha256":"`+d["sha256"].(string)+`"}`)
		if ac != 200 || ares["sent"] != true || ares["program"] != "codex" {
			t.Fatalf("approve codex draft failed: code=%d resp=%+v", ac, ares)
		}
		deadline := time.Now().Add(3 * time.Second)
		gotBody := ""
		for time.Now().Before(deadline) {
			sums, _, _ := alice.mcpAttachEP.inbox.List(false, 10)
			for _, s := range sums {
				if msg, err := alice.mcpAttachEP.inbox.Read(s.MsgID); err == nil {
					gotBody = msg.Body
				}
			}
			if gotBody == "> Codex final answer bytes" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if gotBody != "> Codex final answer bytes" {
			t.Fatalf("alice received %q; want %q", gotBody, "> Codex final answer bytes")
		}
	})

	t.Run("grok_draft_and_approve", func(t *testing.T) {
		aliceAid := "01EEEEEEEEEEEEEEEEEEEEEE01"
		grAid := "01FFFFFFFFFFFFFFFFFFFFFF02"
		alice := newPullOnlyTestProxy(t, "alice", aliceAid, "p-alice-gr", true)
		grP := newPullOnlyTestProxy(t, "grok-a", grAid, "p-grok-a", true)
		connectTestLinkPair(t, alice, grP)
		allowPair(alice, grP)

		ep := grP.mcpAttachEP
		ep.harnessDisplay = "grok"
		ep.grokWakeCtrl = newGrokWakeController(ep)
		ep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
		seedGrokPermCellsJSON(t, ep.cellsPath, ep.iid, true, false, false)
		uiTok := NewUIToken()
		ep.setUIToken(uiTok)

		readURL := fmt.Sprintf("http://127.0.0.1:%d/v1/inbox/%s", ep.port, "msg-gr-sh-1")
		helper := makeHelperWrapperScript(t, "grok", "1.0.104", mcpGrokTestSID, "Grok exact answer bytes", readURL, ep.token)
		ep.setGrokWakeConfig(harness.GrokWakeConfig{
			Enabled:   true,
			Bin:       helper,
			SessionID: mcpGrokTestSID,
			Timeout:   10 * time.Second,
		})

		if !grP.Deliver("alice (ins_Alice1)", "", "msg", openCodeRelayMsg("alice", "q-grok"), "msg-gr-sh-1", deliverOpts{}) {
			t.Fatal("Deliver grok failed")
		}
		st := waitForPendingDraftCount(t, ep, 1)
		list, _ := st["pending_sends"].([]any)
		d := list[0].(map[string]any)
		if d["program"] != "grok" || d["draft"] != "Grok exact answer bytes" {
			t.Fatalf("unexpected grok draft: %+v", d)
		}
		ac, ares := doMCPHTTP(t, ep, http.MethodPost, "/v1/wake/approve-send", uiTok, "", `{"draft_id":"`+d["draft_id"].(string)+`","sha256":"`+d["sha256"].(string)+`"}`)
		if ac != 200 || ares["sent"] != true || ares["program"] != "grok" {
			t.Fatalf("approve grok draft failed: code=%d resp=%+v", ac, ares)
		}
	})
}

func TestSharedWakeDraftFull32TextAndUntriedVersionGate(t *testing.T) {
	f := newMCPFixture(t, "opencode")
	for i := 1; i <= maxPendingWakeDrafts; i++ {
		if !f.ep.recordPendingWakeDraft(fmt.Sprintf("w-%d", i), "alice", "opencode", fmt.Sprintf("draft %d", i), false) {
			t.Fatalf("slot %d should succeed", i)
		}
	}
	code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
	if code != 200 {
		t.Fatalf("status=%d", code)
	}
	if st["pending_sends_full"] != true || st["pending_sends_full_text"] != PendingDraftsFullText {
		t.Fatalf("expected full banner text %q, got full=%v text=%v",
			PendingDraftsFullText, st["pending_sends_full"], st["pending_sends_full_text"])
	}
	// Overflow must refuse without evicting existing 32 drafts.
	if f.ep.recordPendingWakeDraft("w-33", "alice", "codex", "overflow", false) {
		t.Fatal("33rd draft must be refused at shared bound 32")
	}

	// Untried version gate for Codex (no opt-in in cells.json): 9.9.9 must be skipped!
	cx := newMCPFixture(t, "codex")
	cx.ep.cellsPath = filepath.Join(t.TempDir(), "cells.json")
	writeCodexTestBindings(t, cx.ep.dir, map[string]any{
		"thr_untried_01": map[string]any{"instance_id": cx.ep.iid, "harness": "codex", "proxy_kind": MCPAttachHarness},
	})
	badBin := makeHelperWrapperScript(t, "codex", "9.9.9", "", "should not wake", "", "")
	cx.ep.setCodexWakeConfig(codexWakeConfig{enabled: true, execBin: badBin, codexHome: t.TempDir(), turnTimeout: 5 * time.Second})
	done := make(chan bool, 1)
	cx.ep.codexWakeCtrl.triggerWithDone("msg-u-1", agyattach.ShortRef("msg-u-1"), func(ok bool) { done <- ok })
	if ok := <-done; ok {
		t.Fatal("untried codex 9.9.9 must not wake without user opt-in")
	}
	if !harness.IsCodexTriedVersion("0.180.0") || harness.IsCodexTriedVersion("9.9.9") {
		t.Fatal("IsCodexTriedVersion contract violated")
	}
	if !harness.IsGrokTriedVersion("1.0.104") || harness.IsGrokTriedVersion("9.9.9") {
		t.Fatal("IsGrokTriedVersion contract violated")
	}

	// Prove ProbeBinaryVersion re-probes on EVERY call with NO cache, even when size AND modTime
	// are preserved identically (shim launchers such as volta, asdf, or mise).
	probeDir := t.TempDir()
	var probePath string
	fixedTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	writeVerSameMeta := func(ver string) {
		if runtime.GOOS == "windows" {
			probePath = filepath.Join(probeDir, "prog.cmd")
			_ = os.WriteFile(probePath, []byte("@echo off\r\necho "+ver+"\r\n"), 0o700)
		} else {
			probePath = filepath.Join(probeDir, "prog.sh")
			_ = os.WriteFile(probePath, []byte("#!/bin/sh\necho "+ver+"\n"), 0o700)
		}
		_ = os.Chtimes(probePath, fixedTime, fixedTime)
	}
	writeVerSameMeta("1.0.104")
	if got := harness.ProbeBinaryVersion(nil, probePath, nil); got != "1.0.104" {
		t.Fatalf("initial probe = %q; want 1.0.104", got)
	}
	writeVerSameMeta("2.0.000")
	if got := harness.ProbeBinaryVersion(nil, probePath, nil); got != "2.0.000" {
		t.Fatalf("re-probe with identical size & modTime = %q; want 2.0.000", got)
	}
}
