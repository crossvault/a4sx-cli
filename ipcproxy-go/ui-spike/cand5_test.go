package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCand5OpenMoreSubmenuGated(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	js := string(raw)

	start := strings.Index(js, "function openMoreSubmenu(")
	if start < 0 {
		t.Fatal("openMoreSubmenu not found in assets/sidebar.js")
	}
	end := strings.Index(js[start:], "function buildBackupGroup(")
	if end < 0 {
		t.Fatal("buildBackupGroup not found after openMoreSubmenu")
	}
	block := js[start : start+end]

	if !strings.Contains(block, "const savedBackupOn = window.SAVED_BACKUP_UI_ENABLED === true;") {
		t.Fatal("openMoreSubmenu must check window.SAVED_BACKUP_UI_ENABLED === true")
	}
	gateIdx := strings.Index(block, "if (savedBackupOn) {")
	if gateIdx < 0 {
		t.Fatal("openMoreSubmenu must gate backup items inside if (savedBackupOn)")
	}
	for _, label := range []string{
		"Save as a file with a password…",
		"Save every day",
	} {
		idx := strings.Index(block, label)
		if idx < 0 {
			t.Fatalf("openMoreSubmenu missing %q", label)
		}
		if idx < gateIdx {
			t.Fatalf("%q must appear inside if (savedBackupOn) block", label)
		}
	}
	if !strings.Contains(block, "if (nodes.length === 0) return;") {
		t.Fatal("openMoreSubmenu must not open an empty submenu")
	}
}

func TestCand5CloseChatDetailContract(t *testing.T) {
	sidebarRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sjs := string(sidebarRaw)

	closeStart := strings.Index(sjs, "window.A4SXCloseChatDetail = function () {")
	if closeStart < 0 {
		t.Fatal("window.A4SXCloseChatDetail missing in assets/sidebar.js")
	}
	closeEnd := strings.Index(sjs[closeStart:], "window.A4SXSidebarMenu = {")
	if closeEnd < 0 {
		t.Fatal("window.A4SXSidebarMenu not found after A4SXCloseChatDetail")
	}
	closeBlock := sjs[closeStart : closeStart+closeEnd]
	for _, want := range []string{
		"state.previewReqSeq++;",
		"clearPreviewLoadingTimer();",
		`state.activeChatId = "";`,
		"is-active",
		"hideChatDetail();",
	} {
		if !strings.Contains(closeBlock, want) {
			t.Errorf("A4SXCloseChatDetail missing %q", want)
		}
	}
	fpStart := strings.Index(sjs, "function fetchChatPreview(chat) {")
	if fpStart < 0 {
		t.Fatal("fetchChatPreview not found")
	}
	fpEnd := strings.Index(sjs[fpStart:], "// ---- Modal helpers")
	if fpEnd < 0 {
		t.Fatal("end of fetchChatPreview not found")
	}
	fpBody := sjs[fpStart : fpStart+fpEnd]
	const inFlightGuard = "if (state.previewInFlight.get(chat.id) !== reqToken) return;"
	if got := strings.Count(fpBody, inFlightGuard); got != 2 {
		t.Fatalf("fetchChatPreview must guard both .then and .catch with %q; got %d", inFlightGuard, got)
	}
	const activeGuard = "if (state.activeChatId === chat.id) {\n          renderChatDetail(chat);"
	if got := strings.Count(fpBody, activeGuard); got != 2 {
		t.Fatalf("fetchChatPreview must check state.activeChatId === chat.id before drawing in both branches; got %d", got)
	}

	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	ajs := string(appRaw)

	svStart := strings.Index(ajs, "function switchView(viewName) {")
	if svStart < 0 {
		t.Fatal("switchView not found in assets/app.js")
	}
	svHead := ajs[svStart : svStart+260]
	callIdx := strings.Index(svHead, `if (typeof window.A4SXCloseChatDetail === "function") window.A4SXCloseChatDetail();`)
	if callIdx < 0 {
		t.Fatal("switchView must call window.A4SXCloseChatDetail()")
	}
	retIdx := strings.Index(svHead, "return;")
	if retIdx >= 0 && callIdx > retIdx {
		t.Fatal("switchView must call A4SXCloseChatDetail before any early return")
	}

	popStart := strings.Index(ajs, "function popTrafficNavState() {")
	if popStart < 0 {
		t.Fatal("popTrafficNavState not found in assets/app.js")
	}
	popHead := ajs[popStart : popStart+420]
	if !strings.Contains(popHead, "cs-chat-detail") || !strings.Contains(popHead, "window.A4SXCloseChatDetail()") {
		t.Fatal("popTrafficNavState must close open chat detail panel first")
	}
}

func TestCand5AddCellWizardEscape(t *testing.T) {
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	ajs := string(appRaw)

	escStart := strings.Index(ajs, `if (e.key === "Escape") {`)
	if escStart < 0 {
		t.Fatal(`global Escape handler not found in assets/app.js`)
	}
	escEnd := strings.Index(ajs[escStart:], "closeOverlayDrawers();")
	if escEnd < 0 {
		t.Fatal("end of global Escape handler not found")
	}
	escBlock := ajs[escStart : escStart+escEnd]
	want := `if ($("#modal-add-cell-wizard") && !$("#modal-add-cell-wizard").hidden) { if ($("#wizard-cancel")) $("#wizard-cancel").click(); else closeAddCellWizardModal(); return; }`
	if !strings.Contains(escBlock, want) {
		t.Fatalf("global Escape handler missing %q", want)
	}
}

func TestCand5OpenInNonClaudeDisabled(t *testing.T) {
	sidebarRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sjs := string(sidebarRaw)
	if !strings.Contains(sjs, "function isNonClaudeOpenDisabled(chat)") {
		t.Fatal("sidebar.js missing isNonClaudeOpenDisabled helper")
	}
	if count := strings.Count(sjs, "if (!isNonClaudeOpenDisabled(chat))"); count < 2 {
		t.Fatalf("expected at least 2 isNonClaudeOpenDisabled UI gates (detail page + context menu), got %d", count)
	}

	// Go refusal checks
	for _, blocked := range []string{"codex", "grok", "opencode", "Codex", "Grok", "OpenCode"} {
		if !nonClaudeOpenDisabled(blocked) {
			t.Errorf("nonClaudeOpenDisabled(%q) must be true", blocked)
		}
		u := &UI{}
		res := u.OpenChatPlain("chat-1", "", "", blocked)
		if res.OK || res.Error != "not available in this version" || !res.OldChatPreserved {
			t.Errorf("OpenChatPlain(%q) unexpected result: %+v", blocked, res)
		}
	}
	for _, allowed := range []string{"claude", "claude-code", "Claude Code", "antigravity", "Antigravity"} {
		if nonClaudeOpenDisabled(allowed) {
			t.Errorf("nonClaudeOpenDisabled(%q) must be false", allowed)
		}
	}

	// SidebarOpenPlain & SidebarResumeChatInPlace refusal checks
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{ID: "c-codex", Program: "Codex", Harness: "codex"},
		{ID: "c-grok", Program: "Grok", Harness: "grok"},
		{ID: "c-open", Program: "OpenCode", Harness: "opencode"},
	})
	for _, id := range []string{"c-codex", "c-grok", "c-open"} {
		r1 := u.SidebarOpenPlain(id)
		if r1.OK || r1.Code != "unavailable" || r1.Detail != "not available in this version" {
			t.Errorf("SidebarOpenPlain(%q) unexpected result: %+v", id, r1)
		}
		r2 := u.SidebarResumeChatInPlace(id)
		if r2.OK || r2.Code != "unavailable" || r2.Detail != "not available in this version" {
			t.Errorf("SidebarResumeChatInPlace(%q) unexpected result: %+v", id, r2)
		}
	}
}

func TestCand5MacOSSettingsShortcutHint(t *testing.T) {
	htmlRaw, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	if !strings.Contains(string(htmlRaw), `<span id="popover-settings-hint" class="popover-hint">Ctrl+,</span>`) {
		t.Fatal("assets/index.html missing id=popover-settings-hint on Settings shortcut hint")
	}
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	ajs := string(appRaw)
	for _, want := range []string{
		"function updateSettingsShortcutHint()",
		"popover-settings-hint",
		"navigator.platform || navigator.userAgent",
		`/Mac/i.test(plat) ? "⌘," : "Ctrl+,"`,
	} {
		if !strings.Contains(ajs, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
}




