package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestCand3CellWakingDisabledInGo(t *testing.T) {
	if status.CellWakingUIEnabled {
		t.Fatal("status.CellWakingUIEnabled must be false in cand3")
	}
	u := &UI{}
	if u.CellWakingEnabled() {
		t.Fatal("UI.CellWakingEnabled() must be false in cand3")
	}

	called := false
	runner := &status.ActionRunner{
		CLI: status.Amdx{},
		RunCmd: func(_ context.Context, _ []string) (status.CommandOutput, error) {
			called = true
			return status.CommandOutput{}, nil
		},
	}

	r1 := runner.SetCellAutoWake(context.Background(), "alpha", "msh_abc123", "on")
	if r1.OK || !r1.Unavailable || r1.Summary != "not available in this version" {
		t.Fatalf("ActionRunner.SetCellAutoWake unexpected result: %+v", r1)
	}
	r2 := runner.SetCellSlowDownReplies(context.Background(), "alpha", "msh_abc123", "on")
	if r2.OK || !r2.Unavailable || r2.Summary != "not available in this version" {
		t.Fatalf("ActionRunner.SetCellSlowDownReplies unexpected result: %+v", r2)
	}

	u1 := u.SetCellAutoWake("alpha", "msh_abc123", "on")
	if u1.OK || !u1.Unavailable || u1.Summary != "not available in this version" {
		t.Fatalf("UI.SetCellAutoWake unexpected result: %+v", u1)
	}
	u2 := u.SetCellSlowDownReplies("alpha", "msh_abc123", "on")
	if u2.OK || !u2.Unavailable || u2.Summary != "not available in this version" {
		t.Fatalf("UI.SetCellSlowDownReplies unexpected result: %+v", u2)
	}
	u3 := u.SidebarSetAutoWake("chat-1", "on")
	if u3.OK || u3.Code != "unavailable" || u3.Detail != "not available in this version" {
		t.Fatalf("UI.SidebarSetAutoWake unexpected result: %+v", u3)
	}
	u4 := u.DeliverWakeNow("alpha", "ins_1", "beta")
	if u4.OK || !u4.Unavailable || u4.Summary != "not available in this version" {
		t.Fatalf("UI.DeliverWakeNow unexpected result: %+v", u4)
	}
	u5 := u.DiscardWakeDraft("alpha", "ins_1", "gdr_1")
	if u5.OK || !u5.Unavailable || u5.Summary != "not available in this version" {
		t.Fatalf("UI.DiscardWakeDraft unexpected result: %+v", u5)
	}
	u6 := u.AllowUntriedWakeVersion("alpha", "ins_1", "1.0.0")
	if u6.OK || !u6.Unavailable || u6.Summary != "not available in this version" {
		t.Fatalf("UI.AllowUntriedWakeVersion unexpected result: %+v", u6)
	}
	if called {
		t.Fatal("a4sx.exe RunCmd must never be invoked when CellWakingUIEnabled is false")
	}
}

func TestCand3CellWakingGatedInAssets(t *testing.T) {
	appJS, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(appJS)

	want := []string{
		"const CELL_WAKING_UI_ENABLED = false;",
		"function canShowExistingWakePrompt(c, ps, wp, harnessKind) {\n  if (!CELL_WAKING_UI_ENABLED) return false;",
		"function existingWakePromptEl(c, ps, harnessKind) {\n  if (!CELL_WAKING_UI_ENABLED) return null;",
		"function wakeControlsSection(local, name, iid, meshID, hk) {\n  if (!CELL_WAKING_UI_ENABLED) return null;",
		"...(CELL_WAKING_UI_ENABLED ? { waking_msg_id: ps.pending_send_msg_id || \"\" } : {}),",
		"if (!CELL_WAKING_UI_ENABLED) {\n    createCellWakeWidget = null;\n    wrap.hidden = true;",
		"const preWakeChoice = (CELL_WAKING_UI_ENABLED && createCellWakeWidget) ? createCellWakeWidget.getState() : null;",
		"if (CELL_WAKING_UI_ENABLED && wakeChoice && wakeChoice.consented === true) {",
		"if (CELL_WAKING_UI_ENABLED && wakeSpec && wakeSpec.active && !alreadyAdded) {",
		"const wakeWidget = CELL_WAKING_UI_ENABLED ? (addChatWakeWidgets.get(key) || null) : null;",
		"if (CELL_WAKING_UI_ENABLED && it.kind === \"pending_draft\" && it.can_approve && it.draft_id && it.sha256 && String(it.draft || \"\").length > 0) {",
		"function openGrokPermModal({ name, iid, meshID, enableWake = true, allowRead = true, allowSend = false, writers = [] }) {\n  if (!CELL_WAKING_UI_ENABLED) return;",
		"case \"DeliverWakeNow\": {\n        if (!CELL_WAKING_UI_ENABLED) {",
	}
	for _, sub := range want {
		if !strings.Contains(js, sub) {
			t.Errorf("assets/app.js missing waking gate snippet:\n%s", sub)
		}
	}

	sidebarJS, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sb := string(sidebarJS)
	wantSidebar := []string{
		"function openWakeSubmenu(chat, triggerBtn, focusFirst) {\n    if (window.CELL_WAKING_UI_ENABLED !== true) return;",
		"if (window.CELL_WAKING_UI_ENABLED === true) {\n          menu.appendChild(\n            buildMenuItem({\n              label: \"Wake by itself\",",
	}
	for _, sub := range wantSidebar {
		if !strings.Contains(sb, sub) {
			t.Errorf("assets/sidebar.js missing waking gate snippet:\n%s", sub)
		}
	}
	if strings.Count(sb, "SidebarSetAutoWake") != 1 {
		t.Errorf("expected exactly 1 SidebarSetAutoWake reference in assets/sidebar.js (inside guarded openWakeSubmenu), got %d", strings.Count(sb, "SidebarSetAutoWake"))
	}

	idxHTML, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	html := string(idxHTML)
	if !strings.Contains(html, `<div id="ccell-wake-ask" hidden></div>`) {
		t.Error(`assets/index.html must mark #ccell-wake-ask hidden`)
	}
	if !strings.Contains(html, `<li><strong>OpenCode</strong> — Check inbox by default.</li>`) {
		t.Error(`assets/index.html must contain trimmed OpenCode tool guide text`)
	}
	if strings.Contains(html, `enable auto-wake per cell in cell settings`) {
		t.Error(`assets/index.html must not mention enabling auto-wake per cell in cell settings`)
	}
}
