package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestAddCellWizard_DefaultOn(t *testing.T) {
	t.Setenv(EnvAddCellWizard, "")
	if !AddCellWizardEnabled() {
		t.Fatal("expected wizard switch to be ON by default")
	}
	for _, off := range []string{"0", "false", "no", "off", " FALSE ", " Off "} {
		t.Setenv(EnvAddCellWizard, off)
		if AddCellWizardEnabled() {
			t.Fatalf("expected switch OFF for %q", off)
		}
	}
	for _, on := range []string{"1", "true", "on", "yes", " TRUE "} {
		t.Setenv(EnvAddCellWizard, on)
		if !AddCellWizardEnabled() {
			t.Fatalf("expected switch ON for %q", on)
		}
	}

	w := NewAddCellWizard(false)
	if _, err := w.Start(); err == nil {
		t.Fatal("expected Start to fail when wizard switch is off")
	}

	var ui UI
	h := ui.AddCellWizardHandler(w)
	for _, path := range []string{"/", "/view", "/state"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s when switch is off, got %d", path, rec.Code)
		}
	}
}

func TestAddCellWizard_FullHappyPathAndOpenOnce(t *testing.T) {
	w := NewAddCellWizard(true)
	t0 := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	tick := 0
	w.nowFn = func() time.Time {
		tick++
		return t0.Add(time.Duration(tick) * time.Second)
	}

	st, err := w.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !st.Open || st.Step != WizardStepProgramChat || st.Index != 1 {
		t.Fatalf("unexpected start state: %+v", st)
	}

	// Step 1: Antigravity attaches a running window.
	st, err = w.SelectProgramChat("antigravity", WizardChatModeOpen, "win-42", "Website redesign")
	if err != nil {
		t.Fatalf("SelectProgramChat: %v", err)
	}
	if st.Step != WizardStepMesh || st.Index != 2 || st.ProgramName != "Antigravity" {
		t.Fatalf("unexpected step 2 state: %+v", st)
	}

	// Step 2: Choose mesh with plain-language permissions.
	st, err = w.SelectMesh("msh-home", "Home Studio", false, "studio-ag")
	if err != nil {
		t.Fatalf("SelectMesh: %v", err)
	}
	if st.Step != WizardStepApproveWait || st.Index != 3 || len(st.PermissionSummary) < 3 {
		t.Fatalf("unexpected step 3 state: %+v", st)
	}

	// Step 3: Browser opens exactly once per attempt.
	opened1, st, err := w.BeginBrowserApproval("ABCD-1234", "https://example.invalid/approve")
	if err != nil || !opened1 || st.BrowserOpenCount != 1 {
		t.Fatalf("first BeginBrowserApproval: opened=%v count=%d err=%v", opened1, st.BrowserOpenCount, err)
	}
	opened2, st, err := w.BeginBrowserApproval("ABCD-1234", "https://example.invalid/approve")
	if err != nil || opened2 || st.BrowserOpenCount != 1 {
		t.Fatalf("second BeginBrowserApproval should not reopen: opened=%v count=%d err=%v", opened2, st.BrowserOpenCount, err)
	}

	// Approved -> waiting for program to finish connecting.
	st, err = w.MarkWaitState(WizardWaitProgramReady)
	if err != nil || !strings.Contains(st.WaitMessage, "Antigravity") {
		t.Fatalf("MarkWaitState(program ready): %+v err=%v", st, err)
	}

	// Step 4: Connected -> send first message -> delivered -> answered (distinct states & timestamps).
	st, err = w.MarkConnected([]WizardPeer{
		{Name: "studio-ag", Online: true, Self: true},
		{Name: "notes-cc", Online: true},
	})
	if err != nil || !st.Connected || st.Step != WizardStepConnected || st.Index != 4 {
		t.Fatalf("MarkConnected: %+v err=%v", st, err)
	}
	st, err = w.SendFirstMessage("Hello! Are you connected?")
	if err != nil || st.WaitKind != WizardWaitFirstAnswer || st.FirstMessageDelivered || st.FirstAnswerReceived {
		t.Fatalf("SendFirstMessage: %+v err=%v", st, err)
	}
	st, err = w.MarkFirstMessageDelivered()
	if err != nil || !st.FirstMessageDelivered || st.FirstMessageDeliveredAt == "" || st.FirstAnswerReceived {
		t.Fatalf("MarkFirstMessageDelivered: %+v err=%v", st, err)
	}
	st, err = w.ReceiveFirstAnswer("Yes — I can hear you inside Home Studio!")
	if err != nil || !st.FirstAnswerReceived || st.FirstAnswerAt == "" || st.WaitKind != WizardWaitNone {
		t.Fatalf("ReceiveFirstAnswer: %+v err=%v", st, err)
	}
	if st.FirstMessageDeliveredAt == st.FirstAnswerAt {
		t.Fatalf("expected distinct Delivered and Answered timestamps, both were %s", st.FirstAnswerAt)
	}
}

func TestAddCellWizard_Step2PermissionWordingNoGreenTick(t *testing.T) {
	w := NewAddCellWizard(true)
	w.SetMeshes([]WizardMeshOption{{ID: "m1", Name: "Home Studio"}})
	st, err := w.StartFromSidebar("claude-code", "cc-1", "Design review")
	if err != nil {
		t.Fatalf("StartFromSidebar: %v", err)
	}
	wantNote := "a4sx doesn't change what Claude Code may do on this computer. Its own settings decide."
	if st.PermissionNote != wantNote {
		t.Fatalf("PermissionNote = %q, want %q", st.PermissionNote, wantNote)
	}
	for _, p := range st.PermissionSummary {
		if strings.Contains(p, "Cannot read files outside") {
			t.Fatalf("old inaccurate permission text still present: %q", p)
		}
		if strings.Contains(p, "doesn't change") {
			t.Fatalf("PermissionNote must not be inside green-ticked PermissionSummary: %q", p)
		}
	}
	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	unescaped := html.UnescapeString(rendered)
	if strings.Contains(unescaped, "Cannot read files outside") {
		t.Fatal("rendered HTML still contains old inaccurate permission line")
	}
	if !strings.Contains(unescaped, wantNote) {
		t.Fatalf("rendered HTML missing new permission note %q", wantNote)
	}
	// Ensure no green tick precedes the permission note.
	if strings.Contains(rendered, `<span class="tick">✓</span><span>a4sx doesn&#39;t change`) ||
		strings.Contains(rendered, `<span class="tick">✓</span><span>a4sx doesn't change`) {
		t.Fatal("permission note must not have a green tick in front of it")
	}
}

func TestAddCellWizard_Step3CodeWordingCopyAndButtons(t *testing.T) {
	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, st, err := w.BeginBrowserApproval("K7NP-4M2Q", "https://a4sx.example/meshes/claim")
	if err != nil {
		t.Fatalf("BeginBrowserApproval: %v", err)
	}

	// While waiting: Open browser again ONLY (no Try again).
	if !st.Actions.CanOpenBrowserAgain || st.Actions.CanRetry {
		t.Fatalf("waiting state actions wrong: %+v", st.Actions)
	}
	htmlWait, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("render waiting HTML: %v", err)
	}
	if strings.Contains(htmlWait, "Match this code in your browser") {
		t.Fatal("rendered HTML still says 'Match this code in your browser'")
	}
	if !strings.Contains(htmlWait, "Type this code in your browser") {
		t.Fatal("rendered HTML missing 'Type this code in your browser'")
	}
	if !strings.Contains(htmlWait, `id="copy-code-btn"`) || !strings.Contains(htmlWait, ">Copy</button>") {
		t.Fatal("rendered HTML missing Copy button")
	}
	if !strings.Contains(htmlWait, "Open browser again") {
		t.Fatal("waiting HTML missing 'Open browser again'")
	}
	if strings.Contains(htmlWait, "Try again") {
		t.Fatal("waiting HTML must NOT show 'Try again' while waiting")
	}

	// After expired or declined: show Try again (no Open browser again).
	for _, kind := range []WizardWaitKind{WizardWaitApprovalTimeout, WizardWaitApprovalDenied} {
		st, err = w.MarkWaitState(kind)
		if err != nil {
			t.Fatalf("MarkWaitState(%s): %v", kind, err)
		}
		if !st.Actions.CanRetry || st.Actions.CanOpenBrowserAgain {
			t.Fatalf("%s actions wrong: %+v", kind, st.Actions)
		}
		htmlEnd, err := RenderAddCellWizardHTML(st)
		if err != nil {
			t.Fatalf("render %s HTML: %v", kind, err)
		}
		if !strings.Contains(htmlEnd, "Try again") {
			t.Fatalf("%s HTML missing 'Try again'", kind)
		}
		if strings.Contains(htmlEnd, "Open browser again") {
			t.Fatalf("%s HTML must NOT show 'Open browser again'", kind)
		}
	}
}

func TestAddCellWizard_BackAndCancelWithdrawOpenRequestOnce(t *testing.T) {
	// 1. Back withdraws open request exactly once (and subsequent Cancel does not withdraw again).
	var backWithdrawn []string
	w1 := NewAddCellWizard(true)
	w1.SetWithdrawFunc(func(code string) { backWithdrawn = append(backWithdrawn, code) })
	_, _ = w1.Start()
	_, _ = w1.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w1.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, _, _ = w1.BeginBrowserApproval("CODE-BACK", "https://a4sx.example/meshes/claim")

	var ui UI
	h1 := ui.AddCellWizardHandler(w1)
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/back", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /back got %d: %s", rec.Code, rec.Body.String())
	}
	if len(backWithdrawn) != 1 || backWithdrawn[0] != "CODE-BACK" {
		t.Fatalf("expected Back to withdraw CODE-BACK exactly once, got %v", backWithdrawn)
	}
	// Calling Cancel afterwards must NOT withdraw a second time.
	rec = httptest.NewRecorder()
	h1.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/cancel", nil))
	if len(backWithdrawn) != 1 {
		t.Fatalf("expected no second withdrawal after Back, got %v", backWithdrawn)
	}

	// 2. Cancel withdraws open request exactly once.
	var cancelWithdrawn []string
	w2 := NewAddCellWizard(true)
	w2.SetWithdrawFunc(func(code string) { cancelWithdrawn = append(cancelWithdrawn, code) })
	_, _ = w2.Start()
	_, _ = w2.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w2.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, _, _ = w2.BeginBrowserApproval("CODE-CANC", "https://a4sx.example/meshes/claim")

	h2 := ui.AddCellWizardHandler(w2)
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/cancel", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /cancel got %d: %s", rec.Code, rec.Body.String())
	}
	if len(cancelWithdrawn) != 1 || cancelWithdrawn[0] != "CODE-CANC" {
		t.Fatalf("expected Cancel to withdraw CODE-CANC exactly once, got %v", cancelWithdrawn)
	}
	// Second Cancel must NOT withdraw again.
	_ = w2.Cancel()
	if len(cancelWithdrawn) != 1 {
		t.Fatalf("expected no duplicate withdrawal on second Cancel, got %v", cancelWithdrawn)
	}
}

func TestAddCellWizard_SidebarStartAndSingleMeshAutoSelect(t *testing.T) {
	w := NewAddCellWizard(true)
	w.SetMeshes([]WizardMeshOption{{ID: "msh-only", Name: "Home Studio"}})

	st, err := w.StartFromSidebar("claude-code", "cc-42", "Docs cleanup")
	if err != nil {
		t.Fatalf("StartFromSidebar: %v", err)
	}
	if !st.LaunchedFromSidebar || st.Step != WizardStepMesh || st.Index != 2 {
		t.Fatalf("expected sidebar launch to start at Step 2, got %+v", st)
	}
	if st.ProgramID != "claude-code" || st.ChatID != "cc-42" || st.ChatTitle != "Docs cleanup" {
		t.Fatalf("expected program and chat pre-filled, got %+v", st)
	}
	if st.MeshID != "msh-only" || st.MeshName != "Home Studio" || !st.Actions.CanNext {
		t.Fatalf("expected single mesh auto-selected with CanNext=true, got %+v", st)
	}

	// Multiple meshes must NOT auto-select.
	w2 := NewAddCellWizard(true)
	w2.SetMeshes([]WizardMeshOption{
		{ID: "m1", Name: "Home Studio"},
		{ID: "m2", Name: "Work Team"},
	})
	st2, err := w2.StartFromSidebar("claude-code", "cc-42", "Docs cleanup")
	if err != nil {
		t.Fatalf("StartFromSidebar (multi-mesh): %v", err)
	}
	if st2.MeshID != "" || st2.Actions.CanNext {
		t.Fatalf("expected no auto-select when multiple meshes exist, got %+v", st2)
	}
}

func TestAddCellWizard_Step4NoYouLabelAndTruthfulDelivery(t *testing.T) {
	w := NewAddCellWizard(true)
	t0 := time.Date(2026, 12, 26, 15, 30, 0, 0, time.UTC)
	n := 0
	w.nowFn = func() time.Time {
		n++
		return t0.Add(time.Duration(n) * 2 * time.Second)
	}
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, _ = w.MarkConnected([]WizardPeer{
		{Name: "design-cc", Online: true, Self: true},
		{Name: "notes-oc", Online: true},
	})
	_, _ = w.SendFirstMessage("Hi, can you hear me?")
	_, _ = w.MarkFirstMessageDelivered()
	st, _ := w.ReceiveFirstAnswer("Yes, I am connected inside Home Studio.")

	if st.MessageRoute != "Asked in this chat" {
		t.Fatalf("unexpected MessageRoute: %q", st.MessageRoute)
	}
	html, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	if regexp.MustCompile(`\bYou\b`).MatchString(html) {
		t.Fatal("Step 4 rendered HTML must NOT label the cell 'You'")
	}
	if !strings.Contains(html, "Ask this in your chat:") {
		t.Fatal("Step 4 HTML missing honest 'Ask this in your chat:' label")
	}
	if !strings.Contains(html, `id="btn-copy-first-question"`) {
		t.Fatal("Step 4 HTML missing Copy button for first question")
	}
	if strings.Contains(html, "Thinking…") || strings.Contains(html, `id="reply-thinking"`) {
		t.Fatal("Step 4 HTML must NOT show fake 'Thinking…' state")
	}
}

func TestAddCellWizard_AntigravityRequiresAttachMode(t *testing.T) {
	for _, prog := range []string{"antigravity", "claude-code", "cursor"} {
		w := NewAddCellWizard(true)
		if _, err := w.Start(); err != nil {
			t.Fatalf("Start(%s): %v", prog, err)
		}
		if _, err := w.SelectProgramChat(prog, WizardChatModeNew, "", ""); err == nil {
			t.Fatalf("expected %s new-chat mode to be rejected with attach guidance", prog)
		}
		if _, err := w.SelectProgramChat(prog, WizardChatModeOpen, "chat-1", "Open chat"); err != nil {
			t.Fatalf("expected %s open-chat attach mode to succeed: %v", prog, err)
		}
	}
	w := NewAddCellWizard(true)
	if _, err := w.Start(); err != nil {
		t.Fatalf("Start(opencode): %v", err)
	}
	if _, ok := findWizardProgram("opencode"); ok {
		if _, err := w.SelectProgramChat("opencode", WizardChatModeNew, "", ""); err != nil {
			t.Fatalf("expected OpenCode new-chat mode to succeed: %v", err)
		}
	} else if _, err := w.SelectProgramChat("opencode", WizardChatModeNew, "", ""); err == nil {
		t.Fatal("expected hidden OpenCode program to be rejected")
	}
}

func TestAddCellWizard_TakenCellNameRefusedWithoutCLICall(t *testing.T) {
	cliCalls := 0
	existingSnap := &status.Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "shared-cell", "mesh_id": "msh_dup1", "harness": "codex", "state": "running"},
			},
		},
		MeshPeers: map[string]any{
			"msh_dup1": map[string]any{
				"peers": []any{
					map[string]any{"name": "shared-cell", "presence": "online"},
				},
			},
		},
	}
	runner := &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunCmd: func(_ context.Context, _ []string) (status.CommandOutput, error) {
			cliCalls++
			return status.CommandOutput{}, nil
		},
	}
	ui := &UI{
		snap:    existingSnap,
		actions: runner,
	}

	// 1. Wizard Step 2 refuses exact same name (case-insensitive) for claude-code.
	w := NewAddCellWizard(true)
	w.AttachUI(ui)
	_, _ = w.Start()
	if _, err := w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Claude chat"); err != nil {
		t.Fatalf("SelectProgramChat: %v", err)
	}
	if _, err := w.SelectMesh("msh_dup1", "Team Mesh", false, "Shared-Cell"); err == nil {
		t.Fatal("expected SelectMesh to refuse taken cell name")
	} else if !strings.Contains(err.Error(), status.TextCellNameTaken) {
		t.Fatalf("SelectMesh err = %q, want substring %q", err.Error(), status.TextCellNameTaken)
	}
	if cliCalls != 0 {
		t.Fatalf("SelectMesh made %d CLI calls, want 0", cliCalls)
	}

	// 2. UI.AddOpenChat refuses before calling a4sx cell attach.
	addRes := ui.AddOpenChat("", "cc-1", "claude-code", "msh_dup1", "shared-cell")
	if addRes.OK || addRes.Status != status.ActionStatusError {
		t.Fatalf("AddOpenChat = %+v, want error refusal", addRes)
	}
	if addRes.Summary != status.TextCellNameTaken || !strings.Contains(addRes.Error, status.TextCellNameTaken) {
		t.Fatalf("AddOpenChat summary=%q err=%q, want %q", addRes.Summary, addRes.Error, status.TextCellNameTaken)
	}
	if cliCalls != 0 {
		t.Fatalf("AddOpenChat made %d CLI calls, want 0", cliCalls)
	}

	// 3. UI.AttachSessionToMesh / ActionRunner refuses before calling a4sx cell attach.
	attachRes := ui.AttachSessionToMesh("", "cc-1", "claude-code", "msh_dup1", "SHARED-CELL")
	if attachRes.OK || attachRes.Status != status.ActionStatusError {
		t.Fatalf("AttachSessionToMesh = %+v, want error refusal", attachRes)
	}
	if attachRes.Summary != status.TextCellNameTaken {
		t.Fatalf("AttachSessionToMesh summary=%q, want %q", attachRes.Summary, status.TextCellNameTaken)
	}
	if cliCalls != 0 {
		t.Fatalf("AttachSessionToMesh made %d CLI calls, want 0", cliCalls)
	}

	// Existing codex cell in snapshot is completely unchanged.
	cellsMap := ui.snap.Cells.(map[string]any)["cells"].([]any)[0].(map[string]any)
	if cellsMap["name"] != "shared-cell" || cellsMap["harness"] != "codex" || cellsMap["state"] != "running" {
		t.Fatalf("existing codex cell mutated: %+v", cellsMap)
	}
}

func TestNextFreeCellNameAndWizardSuggestion(t *testing.T) {
	existing := []string{"opencode-cell", "OPENCODE-CELL-2"}
	if got := status.NextFreeCellName(existing, "opencode-cell"); got != "opencode-cell-3" {
		t.Fatalf("NextFreeCellName = %q, want %q", got, "opencode-cell-3")
	}
	if got := status.NextFreeCellName(existing, "codex-cell"); got != "codex-cell" {
		t.Fatalf("NextFreeCellName(free) = %q, want %q", got, "codex-cell")
	}
}

func TestAddCellWizard_CellNameCheckFailsClosedWithoutCellsSnapshot(t *testing.T) {
	cases := []struct {
		name string
		snap *status.Snapshot
	}{
		{name: "nil_snapshot", snap: nil},
		{name: "cells_error", snap: &status.Snapshot{Errors: map[string]string{"cells": "timeout"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliCalls := 0
			runner := &status.ActionRunner{
				CLI: status.Amdx{Bin: "fake"},
				RunCmd: func(_ context.Context, _ []string) (status.CommandOutput, error) {
					cliCalls++
					return status.CommandOutput{}, nil
				},
			}
			ui := &UI{
				snap:    tc.snap,
				actions: runner,
			}

			// 1. Wizard Step 2 refuses cleanly.
			w := NewAddCellWizard(true)
			w.AttachUI(ui)
			_, _ = w.Start()
			if _, err := w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Claude chat"); err != nil {
				t.Fatalf("SelectProgramChat: %v", err)
			}
			if _, err := w.SelectMesh("msh_dup1", "Team Mesh", false, "fresh-cell"); err == nil {
				t.Fatal("expected SelectMesh to fail closed")
			} else if err.Error() != status.TextCouldntCheckCellsRetry {
				t.Fatalf("SelectMesh err = %q, want %q", err.Error(), status.TextCouldntCheckCellsRetry)
			}
			if cliCalls != 0 {
				t.Fatalf("SelectMesh made %d CLI calls, want 0", cliCalls)
			}

			// 2. UI.AddOpenChat refuses cleanly with zero CLI call.
			addRes := ui.AddOpenChat("", "cc-1", "claude-code", "msh_dup1", "fresh-cell")
			if addRes.OK || addRes.Status != status.ActionStatusError {
				t.Fatalf("AddOpenChat = %+v, want error refusal", addRes)
			}
			if addRes.Summary != status.TextCouldntCheckCellsRetry || addRes.Error != status.TextCouldntCheckCellsRetry {
				t.Fatalf("AddOpenChat summary=%q err=%q, want %q", addRes.Summary, addRes.Error, status.TextCouldntCheckCellsRetry)
			}
			if cliCalls != 0 {
				t.Fatalf("AddOpenChat made %d CLI calls, want 0", cliCalls)
			}

			// 3. UI.AttachSessionToMesh refuses cleanly with zero CLI call.
			attachRes := ui.AttachSessionToMesh("", "cc-1", "claude-code", "msh_dup1", "fresh-cell")
			if attachRes.OK || attachRes.Status != status.ActionStatusError {
				t.Fatalf("AttachSessionToMesh = %+v, want error refusal", attachRes)
			}
			if attachRes.Summary != status.TextCouldntCheckCellsRetry || attachRes.Error != status.TextCouldntCheckCellsRetry {
				t.Fatalf("AttachSessionToMesh summary=%q err=%q, want %q", attachRes.Summary, attachRes.Error, status.TextCouldntCheckCellsRetry)
			}
			if cliCalls != 0 {
				t.Fatalf("AttachSessionToMesh made %d CLI calls, want 0", cliCalls)
			}
		})
	}
}

func TestAddCellWizard_ClaudeCodeEmptyPIDNeverReturnsInternalError(t *testing.T) {
	var gotArgs []string
	wantURL := status.DefaultApproveOrigin + "/meshes/claim#clm_0123456789abcdef0123456789abcdef"
	runner := &status.ActionRunner{
		CLI:       status.Amdx{Bin: "fake"},
		OpenURLFn: func(string) error { return nil },
		RunCmd: func(_ context.Context, args []string) (status.CommandOutput, error) {
			gotArgs = append([]string(nil), args...)
			return status.CommandOutput{
				Stdout: []byte(`{"v":1,"state":"approve_in_browser","harness":"claude-code","claim_id":"clm_0123456789abcdef0123456789abcdef","user_code":"WXYZ-1234","verification_url":"` + wantURL + `","expires_in":300}`),
			}, nil
		},
	}
	res := runner.AttachSessionToMesh(context.Background(), "", "", "claude-code", "msh_abc1", "claude-code-cell")
	if res.Error == status.MsgInternalError || strings.Contains(strings.ToLower(res.Error), "invalid target pid") {
		t.Fatalf("expected non-blocking browser claim, got internal error %q", res.Error)
	}
	if res.Status != status.ActionStatusApproveInBrowser {
		t.Fatalf("status = %q, want %q (err=%q)", res.Status, status.ActionStatusApproveInBrowser, res.Error)
	}
	if res.Data["user_code"] != "WXYZ-1234" {
		t.Fatalf("user_code = %v, want WXYZ-1234", res.Data["user_code"])
	}
	if res.Data["harness"] != "claude-code" {
		t.Fatalf("harness = %v, want claude-code (never opencode)", res.Data["harness"])
	}
	wantArgPrefix := []string{"cell", "attach", "--harness", "claude-code", "--mesh", "msh_abc1", "--as", "claude-code-cell", "--json"}
	if strings.Join(gotArgs, " ") != strings.Join(wantArgPrefix, " ") {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgPrefix)
	}
}

func TestAddCellWizard_NoDeadEndsAndPlainLanguageWaitStates(t *testing.T) {
	w := NewAddCellWizard(true)
	if _, err := w.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Docs chat"); err != nil {
		t.Fatalf("SelectProgramChat: %v", err)
	}
	if _, err := w.SelectMesh("msh-team", "Team Docs", false, "docs-cc"); err != nil {
		t.Fatalf("SelectMesh: %v", err)
	}

	jargon := []string{"cli", "json", "mcp", "http", "pid", "stdout", "stderr", "token", "webhook", "terminal", "command"}
	kinds := []WizardWaitKind{
		WizardWaitBrowserApproval,
		WizardWaitProgramReady,
		WizardWaitApprovalTimeout,
		WizardWaitApprovalDenied,
		WizardWaitBrowserFailed,
		WizardWaitConnectFailed,
		WizardWaitFirstAnswer,
	}
	for _, k := range kinds {
		st, err := w.MarkWaitState(k)
		if err != nil {
			t.Fatalf("MarkWaitState(%s): %v", k, err)
		}
		if strings.TrimSpace(st.WaitMessage) == "" {
			t.Fatalf("wait state %s has empty WaitMessage", k)
		}
		if !st.Actions.CanCancel && !st.Actions.CanDone {
			t.Fatalf("wait state %s is a dead end (no Cancel or Done): %+v", k, st.Actions)
		}
		if k == WizardWaitBrowserApproval {
			if !st.Actions.CanOpenBrowserAgain || st.Actions.CanRetry {
				t.Fatalf("waiting approval must show Open browser again only: %+v", st.Actions)
			}
		} else if !st.Actions.CanRetry {
			t.Fatalf("wait state %s must offer Retry: %+v", k, st.Actions)
		}
		lower := strings.ToLower(st.WaitMessage + " " + st.WaitDetail)
		for _, bad := range jargon {
			re := regexp.MustCompile(`\b` + regexp.QuoteMeta(bad) + `\b`)
			if re.MatchString(lower) {
				t.Fatalf("wait state %s contains developer jargon %q: %q", k, bad, lower)
			}
		}
	}

	// Retry resets browser open count so the user can approve again once.
	if _, _, err := w.BeginBrowserApproval("WXYZ-9999", "https://example.invalid/approve"); err != nil {
		t.Fatalf("BeginBrowserApproval: %v", err)
	}
	st, err := w.Retry()
	if err != nil || st.BrowserOpenCount != 0 || st.WaitKind != WizardWaitBrowserApproval {
		t.Fatalf("Retry: %+v err=%v", st, err)
	}

	// Cancel cleanly resets state.
	st = w.Cancel()
	if st.Open || st.Step != WizardStepProgramChat || st.ProgramID != "" || st.MeshID != "" {
		t.Fatalf("Cancel did not reset cleanly: %+v", st)
	}
}

func TestAddCellWizard_HTTPHandlerWhenEnabled(t *testing.T) {
	w := NewAddCellWizard(true)
	ui := UI{snap: &status.Snapshot{}, takeFn: func(status.Amdx) status.Snapshot { return status.Snapshot{} }}
	h := ui.AddCellWizardHandler(w)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/start", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /start got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/view", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Add a cell") {
		t.Fatalf("GET /view got %d, body len=%d", rec.Code, rec.Body.Len())
	}

	body := bytes.NewBufferString(`{"program_id":"claude-code","chat_mode":"open","chat_id":"c1","chat_title":"Design review"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/step1", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /step1 got %d: %s", rec.Code, rec.Body.String())
	}

	body = bytes.NewBufferString(`{"mesh_id":"m1","mesh_name":"Home Studio","create_new_mesh":false,"cell_name":"design-cc"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/step2", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /step2 got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAddCellWizard_Step2AlwaysShowsCellNameAndCreateNewMeshWithSingleMesh(t *testing.T) {
	w := NewAddCellWizard(true)
	w.SetMeshes([]WizardMeshOption{{ID: "msh-only", Name: "Home Studio"}})

	st, err := w.StartFromSidebar("claude-code", "cc-1", "Docs chat")
	if err != nil {
		t.Fatalf("StartFromSidebar: %v", err)
	}
	if len(st.AvailableMeshes) != 1 {
		t.Fatalf("expected exactly 1 mesh, got %d", len(st.AvailableMeshes))
	}
	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	for _, want := range []string{
		`id="wizard-cell-name"`,
		`Cell's name`,
		`id="wizard-create-mesh-option"`,
		`role="radio"`,
		`Create a mesh`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("Step 2 HTML with 1 mesh missing %q", want)
		}
	}
	for _, forbid := range []string{
		`type="checkbox"`,
		`id="wizard-create-new-mesh"`,
		`id="wizard-new-mesh-name"`,
	} {
		if strings.Contains(rendered, forbid) {
			t.Fatalf("Step 2 HTML with existing mesh selected must NOT contain %q", forbid)
		}
	}

	preview := w.PreviewMeshName("Studio")
	renderedNew, err := RenderAddCellWizardHTML(preview)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(create new): %v", err)
	}
	if !strings.Contains(renderedNew, `id="wizard-new-mesh-name"`) {
		t.Fatal("Step 2 HTML with CreateNewMesh=true must show new mesh name input")
	}
}

func TestAddCellWizard_MeshNameCapitalizationNormalizedVisibly(t *testing.T) {
	w := NewAddCellWizard(true)
	w.SetMeshes([]WizardMeshOption{{ID: "msh-only", Name: "Home Studio"}})
	_, err := w.StartFromSidebar("claude-code", "cc-1", "Docs chat")
	if err != nil {
		t.Fatalf("StartFromSidebar: %v", err)
	}

	preview := w.PreviewMeshName("Studio")
	if preview.MeshName != "studio" || preview.MeshNameInput != "Studio" || !preview.MeshNameNormalized {
		t.Fatalf("PreviewMeshName(Studio) unexpected state: %+v", preview)
	}
	if !preview.CreateNewMesh || preview.Error != "" {
		t.Fatalf("PreviewMeshName(Studio) should not fail and should set CreateNewMesh: %+v", preview)
	}

	rendered, err := RenderAddCellWizardHTML(preview)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	if !strings.Contains(rendered, `id="wizard-mesh-normalized"`) || !strings.Contains(rendered, `>studio</strong>`) {
		t.Fatalf("Step 2 HTML must visibly show normalized lowercase mesh name 'studio' before continuing")
	}

	// Advancing with capitalized mesh name must succeed (never fail) and preserve normalized lowercase.
	st, err := w.SelectMesh("", "Studio", true, "design-cc")
	if err != nil {
		t.Fatalf("SelectMesh with capitalized mesh name should succeed: %v", err)
	}
	if st.MeshName != "studio" || !st.MeshNameNormalized || st.MeshID != "" {
		t.Fatalf("SelectMesh normalized state wrong: %+v", st)
	}
}

func TestAddCellWizard_FullWiredFlowAgainstLocalHTTPTestServer(t *testing.T) {
	origDiscover := discoverOpenChatsFn
	origAdd := addOpenChatFn
	origSend := sendWizardMeshMessageFn
	defer func() {
		discoverOpenChatsFn = origDiscover
		addOpenChatFn = origAdd
		sendWizardMeshMessageFn = origSend
	}()
	sendWizardMeshMessageFn = func(_ context.Context, _ *status.ActionRunner, _ string, _ string, _ string, _ string) (WizardMeshMessageResult, error) {
		return WizardMeshMessageResult{MessageID: "msg-test-1", Delivered: false}, nil
	}

	discoverOpenChatsFn = func() status.OpenChatsView {
		return status.OpenChatsView{
			Chats: []status.OpenChat{
				{
					SessionID:     "sess-1234",
					PID:           4242,
					Harness:       "claude-code",
					Program:       "Claude Code",
					Badge:         "CC",
					Title:         "Design review",
					SuggestedName: "design-cc",
					CanAttach:     true,
				},
			},
		}
	}

	var claimedReqs []status.AddChatRequest
	addOpenChatFn = func(_ *status.ActionRunner, _ context.Context, req status.AddChatRequest) status.AddChatResult {
		claimedReqs = append(claimedReqs, req)
		return status.AddChatResult{
			OK:               true,
			PendingApproval:  true,
			Status:           status.ActionStatusApproveInBrowser,
			UserCode:         "ABCD-5678",
			ConfirmationCode: "req-5678",
			VerifyURL:        "https://session-exchange.com/meshes/claim",
			CellName:         req.CellName,
			MeshID:           req.MeshID,
			Program:          "Claude Code",
		}
	}

	ui := UI{snap: &status.Snapshot{}, takeFn: func(status.Amdx) status.Snapshot { return status.Snapshot{} }}
	w := NewWiredAddCellWizard(&ui, true)
	w.SetMeshes([]WizardMeshOption{{ID: "msh-only", Name: "Home Studio"}})
	var withdrawn []string
	w.SetWithdrawFunc(func(code string) { withdrawn = append(withdrawn, code) })

	t0 := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	tick := 0
	w.nowFn = func() time.Time {
		tick++
		return t0.Add(time.Duration(tick) * time.Second)
	}

	srv := httptest.NewServer(ui.AddCellWizardHandler(w))
	defer srv.Close()

	// 1. GET /open-chats delegates to real UI.OpenChats()
	resp, err := http.Get(srv.URL + "/open-chats")
	if err != nil {
		t.Fatalf("GET /open-chats: %v", err)
	}
	var openView status.OpenChatsView
	_ = json.NewDecoder(resp.Body).Decode(&openView)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(openView.Chats) != 1 || openView.Chats[0].SessionID != "sess-1234" {
		t.Fatalf("unexpected open chats response: status=%d view=%+v", resp.StatusCode, openView)
	}

	// 2. Start from sidebar & attach real chat target
	resp, err = http.Post(srv.URL+"/start-sidebar", "application/json",
		strings.NewReader(`{"program_id":"claude-code","chat_id":"sess-1234","chat_title":"Design review"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /start-sidebar: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	w.SetChatTarget("4242", "sess-1234")

	// 3. Normalize capitalized mesh name visibly before continuing
	resp, err = http.Post(srv.URL+"/normalize-mesh", "application/json", strings.NewReader(`{"mesh_name":"Studio"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /normalize-mesh: resp=%v err=%v", resp, err)
	}
	var normState AddCellWizardState
	_ = json.NewDecoder(resp.Body).Decode(&normState)
	_ = resp.Body.Close()
	if normState.MeshName != "studio" || !normState.MeshNameNormalized {
		t.Fatalf("expected normalized 'studio', got %+v", normState)
	}

	// 4. Select existing mesh + custom cell name and call real /claim hook
	resp, err = http.Post(srv.URL+"/step2", "application/json",
		strings.NewReader(`{"mesh_id":"msh-only","mesh_name":"Home Studio","create_new_mesh":false,"cell_name":"design-cc"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /step2: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Post(srv.URL+"/claim", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /claim: resp=%v err=%v", resp, err)
	}
	var claimBody struct {
		Result status.AddChatResult `json:"result"`
		State  AddCellWizardState   `json:"state"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&claimBody)
	_ = resp.Body.Close()
	if len(claimedReqs) != 1 || claimedReqs[0].SessionID != "sess-1234" || claimedReqs[0].PID != "4242" || claimedReqs[0].MeshID != "msh-only" || claimedReqs[0].CellName != "design-cc" {
		t.Fatalf("unexpected claimed request: %+v", claimedReqs)
	}
	if !claimBody.State.ApprovalOpen || claimBody.State.ApprovalCode != "ABCD-5678" || claimBody.State.PendingRequestID != "req-5678" {
		t.Fatalf("unexpected approval state after /claim: %+v", claimBody.State)
	}

	// 5. Back withdraws open request once
	resp, err = http.Post(srv.URL+"/back", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /back: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	if len(withdrawn) != 1 || withdrawn[0] != "ABCD-5678" {
		t.Fatalf("expected Back to withdraw ABCD-5678 once, got %v", withdrawn)
	}

	// 6. Re-claim -> connect -> send -> deliver -> answer
	resp, err = http.Post(srv.URL+"/claim", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("second POST /claim: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	_, err = w.MarkConnected([]WizardPeer{{Name: "design-cc", Online: true, Self: true}})
	if err != nil {
		t.Fatalf("MarkConnected: %v", err)
	}

	resp, err = http.Post(srv.URL+"/send", "application/json", strings.NewReader(`{"text":"hello wizard"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /send: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Post(srv.URL+"/deliver", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /deliver: resp=%v err=%v", resp, err)
	}
	var deliveredState AddCellWizardState
	_ = json.NewDecoder(resp.Body).Decode(&deliveredState)
	_ = resp.Body.Close()
	if !deliveredState.FirstMessageDelivered || deliveredState.FirstAnswerReceived {
		t.Fatalf("expected delivered but not yet answered: %+v", deliveredState)
	}

	resp, err = http.Post(srv.URL+"/answer", "application/json", strings.NewReader(`{"reply":"hi back!"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /answer: resp=%v err=%v", resp, err)
	}
	var answeredState AddCellWizardState
	_ = json.NewDecoder(resp.Body).Decode(&answeredState)
	_ = resp.Body.Close()
	if !answeredState.FirstAnswerReceived || answeredState.FirstAnswer != "hi back!" {
		t.Fatalf("expected inline answer: %+v", answeredState)
	}
	if answeredState.FirstMessageDeliveredAt == answeredState.FirstAnswerAt {
		t.Fatalf("expected distinct delivered and answered timestamps, got %s", answeredState.FirstAnswerAt)
	}
}

func TestAddCellWizard_AppMuxMounting(t *testing.T) {
	assets, err := fs.Sub(assetsFS, "assets")
	if err != nil {
		t.Fatalf("fs.Sub(assets): %v", err)
	}

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/add-cell-wizard"},
		{http.MethodGet, "/add-cell-wizard/"},
		{http.MethodGet, "/add-cell-wizard/view"},
		{http.MethodGet, "/add-cell-wizard/state"},
		{http.MethodGet, "/add-cell-wizard/programs"},
		{http.MethodPost, "/add-cell-wizard/start"},
	}

	t.Run("disabled_returns_404", func(t *testing.T) {
		t.Setenv(EnvAddCellWizard, "0")
		ui := &UI{}
		h := newAppHTTPHandler(assets, ui)

		for _, rt := range routes {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s with switch off: got %d, want 404", rt.method, rt.path, rec.Code)
			}
		}

		// Bundled assets still serve normally when the wizard switch is off.
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET / with switch off: got %d, want 200", rec.Code)
		}
	})

	t.Run("enabled_serves_wizard_routes", func(t *testing.T) {
		t.Setenv(EnvAddCellWizard, "1")
		ui := &UI{}
		h := newAppHTTPHandler(assets, ui)

		for _, rt := range routes {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("%s %s with switch on: got %d, want 200 (body=%q)", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		}

		// Confirm HTML is rendered on /add-cell-wizard and JSON state on /add-cell-wizard/state.
		recHTML := httptest.NewRecorder()
		h.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "/add-cell-wizard", nil))
		if ct := recHTML.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("GET /add-cell-wizard Content-Type = %q, want text/html", ct)
		}
		if !strings.Contains(recHTML.Body.String(), "Add a cell") {
			t.Errorf("GET /add-cell-wizard missing wizard heading")
		}

		recState := httptest.NewRecorder()
		h.ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "/add-cell-wizard/state", nil))
		var st AddCellWizardState
		if err := json.Unmarshal(recState.Body.Bytes(), &st); err != nil {
			t.Fatalf("decode /add-cell-wizard/state: %v", err)
		}
		if !st.Enabled {
			t.Errorf("expected state.Enabled=true when %s=1", EnvAddCellWizard)
		}
	})
}

func TestWailsV3LicensePresent(t *testing.T) {
	info, err := os.Stat("third_party/wails-v3/LICENSE")
	if err != nil {
		t.Fatalf("expected third_party/wails-v3/LICENSE to exist: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("third_party/wails-v3/LICENSE is empty")
	}
}

func TestAddCellWizard_Step4RefusesConnectedWhenOffline(t *testing.T) {
	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("msh-home", "Home Studio", false, "design-cc")

	st, err := w.MarkConnectedChecked(false, []WizardPeer{{Name: "design-cc", Online: true, Self: true}})
	if err != nil {
		t.Fatalf("MarkConnectedChecked(false): %v", err)
	}
	if st.Connected {
		t.Fatal("must refuse to mark Connected=true when cell is not online by green-dot check")
	}
	if !st.StartFailed || st.WaitKind != WizardWaitStartFailed {
		t.Fatalf("expected StartFailed state when offline, got %+v", st)
	}

	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	if strings.Contains(rendered, "is connected to") {
		t.Fatal("Step 4 must NOT render green 'is connected' box when cell is offline")
	}
	if strings.Contains(rendered, `status-banner good`) {
		t.Fatal("Step 4 must NOT render green status banner when start failed")
	}
	if !strings.Contains(rendered, `id="btn-start-again"`) || !strings.Contains(rendered, "Start again") {
		t.Fatal("Step 4 failure state must offer a 'Start again' button")
	}
}

func TestAddCellWizard_Step1UsesRealSVGIcons(t *testing.T) {
	w := NewAddCellWizard(true)
	st, err := w.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	wantIcons := []string{
		"/icons/claude-color.svg",
		"/icons/antigravity-color.svg",
		"/icons/cursor.svg",
	}
	for _, src := range wantIcons {
		if !strings.Contains(rendered, `src="`+src+`"`) {
			t.Fatalf("Step 1 HTML missing real SVG icon %q", src)
		}
	}
	for _, p := range DefaultWizardPrograms() {
		wantSrc := `src="/icons/` + p.Icon + `"`
		if !strings.Contains(rendered, wantSrc) {
			t.Fatalf("Step 1 HTML missing real SVG icon %q for active program %q", wantSrc, p.ID)
		}
		badBadge := `>` + p.Badge + `</div>`
		if strings.Contains(rendered, badBadge) {
			t.Fatalf("Step 1 HTML still contains text fallback badge %q for %q", badBadge, p.ID)
		}
	}
	for _, badBadge := range []string{">CC</div>", ">OC</div>", ">CX</div>", ">GK</div>", ">AG</div>", ">CU</div>"} {
		if strings.Contains(rendered, badBadge) {
			t.Fatalf("Step 1 HTML still contains text fallback badge %q", badBadge)
		}
	}
}

func TestAddCellWizard_Step3CompactURLAndUserCode(t *testing.T) {
	rawURL := "https://session-exchange.com/meshes/claim?redirect=https%3A%2F%2Fexample.com%2Fcallback&state=very-long-state-token"
	compact := WizardApproveDisplayURL(rawURL)
	if compact != "session-exchange.com/meshes/claim" {
		t.Fatalf("WizardApproveDisplayURL = %q, want session-exchange.com/meshes/claim", compact)
	}
	openURL := WizardApproveOpenURL(rawURL, "K7NP-4M2Q")
	if !strings.Contains(openURL, "user_code=K7NP-4M2Q") {
		t.Fatalf("WizardApproveOpenURL missing user_code param: %q", openURL)
	}

	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, st, err := w.BeginBrowserApproval("K7NP-4M2Q", rawURL)
	if err != nil {
		t.Fatalf("BeginBrowserApproval: %v", err)
	}
	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	if !strings.Contains(rendered, ">session-exchange.com/meshes/claim</span>") {
		t.Fatalf("Step 3 HTML missing compact address")
	}
	if !strings.Contains(rendered, "user_code=K7NP-4M2Q") {
		t.Fatalf("Step 3 Open browser button missing user_code in data-open-url")
	}
}

func TestAddCellWizard_Step4MeshSendHonestReceipts(t *testing.T) {
	origSend := sendWizardMeshMessageFn
	defer func() { sendWizardMeshMessageFn = origSend }()

	if origSend != nil {
		t.Fatal("expected sendWizardMeshMessageFn to be nil by default (window never direct-sends)")
	}

	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, _ = w.MarkConnectedChecked(true, []WizardPeer{{Name: "design-cc", Online: true, Self: true}})

	// Default production path: window asks the chat itself; does not fabricate delivery/answer.
	st, err := w.SendFirstMessageViaMesh("say hello to peer-check")
	if err != nil {
		t.Fatalf("expected default SendFirstMessageViaMesh to succeed cleanly, got: %v", err)
	}
	if st.MessageRoute != "Asked in this chat" || st.FirstMessageDelivered || st.FirstAnswerReceived {
		t.Fatalf("default path must record chat ask without fabricating receipts: %+v", st)
	}

	// Failure must NOT fabricate Delivered or Answered.
	sendWizardMeshMessageFn = func(_ context.Context, _ *status.ActionRunner, _, _, _, _ string) (WizardMeshMessageResult, error) {
		return WizardMeshMessageResult{}, errors.New("mesh unreachable")
	}
	st, err = w.SendFirstMessageViaMesh("ping")
	if err == nil {
		t.Fatal("expected error when mesh send fails")
	}
	if st.FirstMessageDelivered || st.FirstAnswerReceived {
		t.Fatalf("must not fake delivery/answer on mesh failure: %+v", st)
	}
	if st.MessageError != "mesh unreachable" {
		t.Fatalf("unexpected MessageError: %q", st.MessageError)
	}

	// Real mesh receipt populates exact Delivered and Answered timestamps.
	sendWizardMeshMessageFn = func(_ context.Context, _ *status.ActionRunner, _, _, _, _ string) (WizardMeshMessageResult, error) {
		return WizardMeshMessageResult{
			MessageID:   "m-42",
			Delivered:   true,
			DeliveredAt: "2026-12-27T11:30:01Z",
			Reply:       "connected via mesh",
			ReplyAt:     "2026-12-27T11:30:04Z",
		}, nil
	}
	st, err = w.SendFirstMessageViaMesh("ping again")
	if err != nil {
		t.Fatalf("SendFirstMessageViaMesh: %v", err)
	}
	if !st.FirstMessageDelivered || st.FirstMessageDeliveredAt != "2026-12-27T11:30:01Z" {
		t.Fatalf("unexpected Delivered receipt: %+v", st)
	}
	if !st.FirstAnswerReceived || st.FirstAnswerAt != "2026-12-27T11:30:04Z" || st.FirstAnswer != "connected via mesh" {
		t.Fatalf("unexpected Answered receipt: %+v", st)
	}
	if st.MeshMessageID != "m-42" || st.MessageError != "" {
		t.Fatalf("unexpected message metadata: %+v", st)
	}
}

func TestAddCellWizard_Step4PullOnlyOpenCodeNotice(t *testing.T) {
	w := NewAddCellWizard(true)
	if _, err := w.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := w.SelectProgramChat("cursor", WizardChatModeOpen, "cur-1", "Docs chat"); err != nil {
		t.Fatalf("SelectProgramChat(cursor): %v", err)
	}
	if _, err := w.SelectMesh("msh-home", "Home Studio", false, "docs-cur"); err != nil {
		t.Fatalf("SelectMesh: %v", err)
	}
	st, err := w.MarkConnectedChecked(true, []WizardPeer{{Name: "docs-cur", Online: true, Self: true}})
	if err != nil {
		t.Fatalf("MarkConnectedChecked: %v", err)
	}
	const want = "It reads its messages when you ask."
	if !st.PullOnlyHarness || st.PullOnlyNotice != want {
		t.Fatalf("expected pull-only notice %q, got pull_only=%v notice=%q", want, st.PullOnlyHarness, st.PullOnlyNotice)
	}
	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	if !strings.Contains(rendered, `id="pull-only-note"`) || !strings.Contains(rendered, want) {
		t.Fatalf("Step 4 HTML missing pull-only notice %q", want)
	}

	// Non-pull-only harness (Claude Code) must NOT display the pull-only notice.
	w2 := NewAddCellWizard(true)
	_, _ = w2.Start()
	_, _ = w2.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w2.SelectMesh("msh-home", "Home Studio", false, "design-cc")
	st2, _ := w2.MarkConnectedChecked(true, []WizardPeer{{Name: "design-cc", Online: true, Self: true}})
	if st2.PullOnlyNotice != "" {
		t.Fatalf("Claude Code should not have pull-only notice, got %q", st2.PullOnlyNotice)
	}
}

func TestAddCellWizard_Step4AskedInChatDefaultQuestionAndToolStatus(t *testing.T) {
	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("msh-home", "Home Studio", false, "design-cc")
	st, err := w.MarkConnectedChecked(true, []WizardPeer{{Name: "design-cc", Online: true, Self: true}})
	if err != nil {
		t.Fatalf("MarkConnectedChecked: %v", err)
	}
	if st.AskLabel != "Asked in this chat" {
		t.Fatalf("AskLabel = %q, want %q", st.AskLabel, "Asked in this chat")
	}
	if st.DefaultFirstQuestion != "Which cells do you see in home studio?" {
		t.Fatalf("DefaultFirstQuestion = %q", st.DefaultFirstQuestion)
	}
	if st.ToolCalled {
		t.Fatal("ToolCalled must start false before tool is genuinely invoked")
	}
	rendered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML: %v", err)
	}
	for _, want := range []string{
		"Ask this in your chat:",
		"Which cells do you see in home studio?",
		`id="btn-copy-first-question"`,
		"Looked into the mesh: not yet",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("Step 4 HTML missing %q", want)
		}
	}
	for _, forbid := range []string{
		"Thinking…",
		`id="reply-thinking"`,
		"a4sx_mesh_list_peers",
		"Not called yet",
		`id="wizard-delivery-states"`,
	} {
		if strings.Contains(rendered, forbid) {
			t.Fatalf("Step 4 HTML must NOT contain %q", forbid)
		}
	}

	st, err = w.MarkToolCalled("a4sx_mesh_list_peers")
	if err != nil {
		t.Fatalf("MarkToolCalled: %v", err)
	}
	if !st.ToolCalled || st.ToolName != "a4sx_mesh_list_peers" {
		t.Fatalf("unexpected tool state: called=%v name=%q", st.ToolCalled, st.ToolName)
	}
	renderedCalled, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(tool called): %v", err)
	}
	if !strings.Contains(renderedCalled, "Looked into the mesh: yes") {
		t.Fatal("Step 4 HTML must show 'Looked into the mesh: yes' after tool call")
	}
}

func TestAddCellWizard_Step4AloneOffersAddAnotherCellAndPeerOffersSayHello(t *testing.T) {
	// Case 1: First cell alone -> offers "Add another cell", no "Say hello".
	w1 := NewAddCellWizard(true)
	_, _ = w1.Start()
	_, _ = w1.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w1.SelectMesh("msh-home", "Home Studio", false, "design-cc")
	st1, err := w1.MarkConnectedChecked(true, []WizardPeer{{Name: "design-cc", Online: true, Self: true}})
	if err != nil {
		t.Fatalf("MarkConnectedChecked (alone): %v", err)
	}
	if !st1.FirstCellAlone || st1.HelloTargetPeer != "" {
		t.Fatalf("expected alone state, got FirstCellAlone=%v HelloTargetPeer=%q", st1.FirstCellAlone, st1.HelloTargetPeer)
	}
	html1, err := RenderAddCellWizardHTML(st1)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML (alone): %v", err)
	}
	if !strings.Contains(html1, `id="btn-add-another-cell"`) || !strings.Contains(html1, "Add another cell") {
		t.Fatal("alone Step 4 HTML missing 'Add another cell' button")
	}
	if strings.Contains(html1, `id="btn-say-hello"`) {
		t.Fatal("alone Step 4 HTML must NOT offer 'Say hello'")
	}

	// Case 2: Another peer online -> offers "Say hello to notes-oc", no "Add another cell" until "none yet".
	w2 := NewAddCellWizard(true)
	_, _ = w2.Start()
	_, _ = w2.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w2.SelectMesh("msh-home", "Home Studio", false, "design-cc")
	st2, err := w2.MarkConnectedChecked(true, []WizardPeer{
		{Name: "design-cc", Online: true, Self: true},
		{Name: "notes-oc", Online: true},
	})
	if err != nil {
		t.Fatalf("MarkConnectedChecked (with peer): %v", err)
	}
	if st2.FirstCellAlone || st2.HelloTargetPeer != "notes-oc" {
		t.Fatalf("expected peer state, got FirstCellAlone=%v HelloTargetPeer=%q", st2.FirstCellAlone, st2.HelloTargetPeer)
	}
	html2, err := RenderAddCellWizardHTML(st2)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML (with peer): %v", err)
	}
	if !strings.Contains(html2, `id="btn-copy-hello-prompt"`) || !strings.Contains(html2, "Say hello to notes-oc") || !strings.Contains(html2, "Send a short hello to notes-oc in home studio.") {
		t.Fatal("Step 4 HTML with online peer missing copyable 'Say hello to notes-oc' prompt")
	}
	if strings.Contains(html2, `id="btn-add-another-cell"`) {
		t.Fatal("Step 4 HTML with online peer should NOT show 'Add another cell' before 'none yet'")
	}

	// Answer "none yet" -> offers "Add another cell".
	st3, err := w2.ReceiveFirstAnswer("I see none yet.")
	if err != nil {
		t.Fatalf("ReceiveFirstAnswer: %v", err)
	}
	if !st3.FirstCellAlone {
		t.Fatal("expected FirstCellAlone=true when answer contains 'none yet'")
	}
	html3, err := RenderAddCellWizardHTML(st3)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML (none yet): %v", err)
	}
	if !strings.Contains(html3, `id="btn-add-another-cell"`) {
		t.Fatal("Step 4 HTML missing 'Add another cell' when answer is 'none yet'")
	}
}

func TestAddCellWizard_Step4ThinkingAndAnswersWaitSentenceAndDraftApproval(t *testing.T) {
	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("msh-home", "Home Studio", false, "design-cc")
	st, err := w.MarkConnectedChecked(true, []WizardPeer{{Name: "design-cc", Online: true, Self: true}})
	if err != nil {
		t.Fatalf("MarkConnectedChecked: %v", err)
	}

	const waitSentence = "Answers to other cells wait for your OK."
	htmlConnected, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(connected): %v", err)
	}
	if strings.Contains(htmlConnected, waitSentence) {
		t.Fatalf("Step 4 SSR HTML must NOT show %q when auto_send is unknown", waitSentence)
	}
	// Program alone (without explicit AutoSendKnown && !AutoSend) must NOT show the sentence.
	stGrokUnknown := st
	stGrokUnknown.ProgramID = "grok"
	htmlGrokUnknown, err := RenderAddCellWizardHTML(stGrokUnknown)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(grok unknown): %v", err)
	}
	if strings.Contains(htmlGrokUnknown, waitSentence) {
		t.Fatalf("Step 4 SSR HTML must NOT show %q for grok when AutoSendKnown is false", waitSentence)
	}
	// Explicit AutoSendKnown && !AutoSend MUST show the sentence.
	stGrokHeld := st
	stGrokHeld.ProgramID = "grok"
	stGrokHeld.AutoSendKnown = true
	stGrokHeld.AutoSend = false
	htmlGrokHeld, err := RenderAddCellWizardHTML(stGrokHeld)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(grok held): %v", err)
	}
	if !strings.Contains(htmlGrokHeld, waitSentence) {
		t.Fatalf("Step 4 SSR HTML missing %q when AutoSendKnown=true && AutoSend=false", waitSentence)
	}

	// Step 4 SSR HTML must never show fake "Thinking…" indicator.
	st, err = w.SendFirstMessage("Which cells do you see in Home Studio?")
	if err != nil {
		t.Fatalf("SendFirstMessage: %v", err)
	}
	htmlSent, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(sent): %v", err)
	}
	if strings.Contains(htmlSent, `id="reply-thinking"`) || strings.Contains(htmlSent, "Thinking…") {
		t.Fatal("Step 4 SSR HTML must NOT show fake 'Thinking…' indicator")
	}

	// Once final answer arrives, final answer and delivery states are displayed.
	st, err = w.ReceiveFirstAnswer("I see design-cc and notes-oc.")
	if err != nil {
		t.Fatalf("ReceiveFirstAnswer: %v", err)
	}
	htmlAnswered, err := RenderAddCellWizardHTML(st)
	if err != nil {
		t.Fatalf("RenderAddCellWizardHTML(answered): %v", err)
	}
	if !strings.Contains(htmlAnswered, "I see design-cc and notes-oc.") {
		t.Fatal("Step 4 SSR HTML missing final answer text")
	}
	if !strings.Contains(htmlAnswered, `id="wizard-delivery-states"`) {
		t.Fatal("Step 4 SSR HTML should show delivery states after a message has been sent/answered")
	}

	// Verify assets/app.js carries honest Step 4 copyable prompts, strict auto_send === false guard,
	// single radio button for Create a new mesh, unticks createNewMesh after CreateMesh succeeds,
	// and has no fake /add-cell-wizard/send or Thinking….
	jsBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		waitSentence,
		`cellProxy && cellProxy.auto_send === false`,
		`Ask this in your chat:`,
		`Send a short hello to ${otherPeer} in ${meshLabel}.`,
		`createNewMesh = false;`,
		`hidden: !createNewMesh`,
		`wants to answer ${firstDraft.peer}.`,
		`Don't send`,
		`call("ApproveGrokSend", it.cell, it.instance_id || "", it.draft_id, it.sha256)`,
		`call("DiscardWakeDraft", it.cell, it.instance_id || "", it.draft_id)`,
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("assets/app.js missing %q", want)
		}
	}
	for _, forbid := range []string{
		`/add-cell-wizard/send`,
		`wizard-reply-thinking`,
		`Thinking…`,
		`wizard-create-new-mesh`,
	} {
		if strings.Contains(js, forbid) {
			t.Fatalf("assets/app.js must NOT contain %q", forbid)
		}
	}
}

func TestAddCellWizard_LoopbackApproveURLAcceptedWhenConfigured(t *testing.T) {
	t.Run("configured_loopback_allows_matching_origin_only", func(t *testing.T) {
		t.Setenv("AGENT_MDX_URL", "http://127.0.0.1:18080")
		ui := newUI(status.Amdx{Bin: "fake"}, nil, false)
		ui.snap = &status.Snapshot{}
		runner := ui.actionRunner()
		var opened []string
		runner.OpenURLFn = func(u string) error {
			opened = append(opened, u)
			return nil
		}

		const claimURL = "http://127.0.0.1:18080/meshes/claim#clm_3a7c57e875e9d946d275ea4373dc2e0d"
		runner.RunCmd = func(ctx context.Context, args []string) (status.CommandOutput, error) {
			return status.CommandOutput{
				Stdout: []byte(`{"v":1,"state":"approve_in_browser","verification_url":"` + claimURL + `","user_code":"K7M2-P9Q4","expires_in":599}`),
			}, nil
		}

		res := runner.AttachSessionToMesh(context.Background(), "", "", "opencode", "msh_abc1", "opencode-cell")
		if !res.OK || res.Status != status.ActionStatusApproveInBrowser {
			t.Fatalf("expected ok approve_in_browser for configured loopback, got OK=%v Status=%q Error=%q Summary=%q", res.OK, res.Status, res.Error, res.Summary)
		}
		if gotURL, _ := res.Data["verification_url"].(string); gotURL != claimURL {
			t.Fatalf("verification_url = %q, want %q", gotURL, claimURL)
		}
		if gotCode, _ := res.Data["user_code"].(string); gotCode != "K7M2-P9Q4" {
			t.Fatalf("user_code = %q, want K7M2-P9Q4", gotCode)
		}
		if len(opened) != 0 {
			t.Fatalf("plain http loopback URL must not be auto-opened by ValidateHTTPSURL, opened=%v", opened)
		}

		// Mismatched port, non-loopback host, and wrong path must still fail closed.
		for _, badURL := range []string{
			"http://127.0.0.1:19999/meshes/claim#clm_wrong_port",
			"http://evil.example/meshes/claim#clm_evil",
			"http://127.0.0.1:18080/other#clm_wrong_path",
			"http://user:pass@127.0.0.1:18080/meshes/claim#clm_creds",
			"http://127.0.0.1:18080/meshes/claim?next=http://evil.example#clm_q",
		} {
			runner.RunCmd = func(ctx context.Context, args []string) (status.CommandOutput, error) {
				return status.CommandOutput{
					Stdout: []byte(`{"v":1,"state":"approve_in_browser","verification_url":"` + badURL + `","user_code":"K7M2-P9Q4"}`),
				}, nil
			}
			badRes := runner.AttachSessionToMesh(context.Background(), "", "", "opencode", "msh_abc1", "opencode-cell")
			if badRes.OK || badRes.Error != status.MsgInternalError {
				t.Errorf("badURL=%q: expected fail-closed MsgInternalError, got OK=%v Error=%q", badURL, badRes.OK, badRes.Error)
			}
		}
	})

	t.Run("unconfigured_loopback_still_fails_closed", func(t *testing.T) {
		t.Setenv("AGENT_MDX_URL", "")
		ui := newUI(status.Amdx{Bin: "fake"}, nil, false)
		ui.snap = &status.Snapshot{}
		runner := ui.actionRunner()
		runner.RunCmd = func(ctx context.Context, args []string) (status.CommandOutput, error) {
			return status.CommandOutput{
				Stdout: []byte(`{"v":1,"state":"approve_in_browser","verification_url":"http://127.0.0.1:18080/meshes/claim#clm_unconf","user_code":"K7M2-P9Q4"}`),
			}, nil
		}
		res := runner.AttachSessionToMesh(context.Background(), "", "", "opencode", "msh_abc1", "opencode-cell")
		if res.OK || res.Error != status.MsgInternalError {
			t.Fatalf("expected fail-closed MsgInternalError when AGENT_MDX_URL is unset, got OK=%v Error=%q", res.OK, res.Error)
		}
	})
}

func TestAddCellWizard_OnlineWaitTimeout60sAndTryAgain(t *testing.T) {
	jsBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsBytes)

	idx := strings.Index(js, "const startAndVerifyWizardCell =")
	if idx < 0 {
		t.Fatal("assets/app.js missing startAndVerifyWizardCell")
	}
	endIdx := strings.Index(js[idx:], "const prog = currentProgram();")
	if endIdx < 0 {
		t.Fatal("could not locate end of renderStep4 startFailed block")
	}
	section := js[idx : idx+endIdx]

	for _, want := range []string{
		`const deadline = Date.now() + 60000;`,
		`stopAddCellWizardTimers();`,
		`Still waiting for ${cellName} to come online after 60 s. Make sure the program is running and connected, then try again.`,
		`id: "wizard-try-again", text: "Try again"`,
		`id: "wizard-start-again", text: "Start again"`,
	} {
		if !strings.Contains(section, want) {
			t.Fatalf("startAndVerifyWizardCell / renderStep4 missing %q", want)
		}
	}
	if strings.Contains(section, "Date.now() + 20000") {
		t.Fatal("startAndVerifyWizardCell still uses 20 s timeout instead of 60 s")
	}
}
