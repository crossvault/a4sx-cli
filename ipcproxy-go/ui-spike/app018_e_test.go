package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApp018E_SidebarVisibilityDefaultChatsAndScopeGuard(t *testing.T) {
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	appSrc := string(appRaw)

	// 1. Hoisted sidebarKind near top of app.js (before renderAuthUI, no duplicate).
	hoistIdx := strings.Index(appSrc, `let sidebarKind = "cells";`)
	authIdx := strings.Index(appSrc, "function renderAuthUI()")
	if hoistIdx < 0 || hoistIdx > 1000 {
		t.Errorf("expected let sidebarKind = \"cells\"; hoisted near top of app.js (got index %d)", hoistIdx)
	}
	if authIdx >= 0 && hoistIdx >= authIdx {
		t.Errorf("expected sidebarKind hoisted before renderAuthUI (hoist=%d, auth=%d)", hoistIdx, authIdx)
	}
	if count := strings.Count(appSrc, `let sidebarKind = "cells";`); count != 1 {
		t.Errorf("expected exactly 1 declaration of sidebarKind in app.js, got %d", count)
	}

	// 2. Single visibility helper called from both renderAuthUI and setSidebarKind.
	helperChecks := []struct {
		label  string
		needle string
	}{
		{"helper definition", "function applySidebarListVisibility("},
		{"helper controls cellsTree", "if (cellsTree) cellsTree.hidden = !showCells;"},
		{"helper controls chatsDiv", "if (chatsDiv) chatsDiv.hidden = !showChats;"},
		{"helper controls chatsBar", "if (chatsBar) chatsBar.hidden = !showChats;"},
		{"helper controls chatsTree", "chatsTree.hidden = !showChats || collapsed;"},
		{"helper exposed on window", "window.A4SXApplySidebarListVisibility = applySidebarListVisibility;"},
		{"renderAuthUI routes through helper", "applySidebarListVisibility(!showSignIn);"},
		{"setSidebarKind routes through helper", "applySidebarListVisibility();"},
		{"scope menu guards meshMenuItems", "const items = meshMenuItems(mid);\n  if (!items) return false;"},
		{"scope menu passes guarded items", "openCtxMenu(`Mesh · ${title}`, items, x, y, triggerEl);"},
	}
	for _, c := range helperChecks {
		if !strings.Contains(appSrc, c.needle) {
			t.Errorf("%s: expected app.js to contain %q", c.label, c.needle)
		}
	}

	// 3. index.html exact filter option order and wording.
	idxRaw, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	idxSrc := string(idxRaw)
	wantSelect := `<select id="cs-chat-filter" class="cs-chat-filter" aria-label="Filter local chats">` + "\n" +
		`            <option value="unattached" selected>Not in a mesh</option>` + "\n" +
		`            <option value="in_mesh">In a mesh</option>` + "\n" +
		`            <option value="all">All chats</option>` + "\n" +
		`          </select>`
	if !strings.Contains(idxSrc, wantSelect) {
		t.Errorf("index.html #cs-chat-filter options do not match exact order/wording:\nwant:\n%s", wantSelect)
	}
	if strings.Contains(idxSrc, "All programs") {
		t.Errorf("index.html still contains legacy 'All programs' label")
	}

	// 4. sidebar.js default chatScope, empty-all-cells copy, search includes cells, tab badge, revealLocalChat.
	sbRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sbSrc := string(sbRaw)
	sbChecks := []struct {
		label  string
		needle string
	}{
		{"default chatScope unattached", `chatScope: "unattached",`},
		{"empty all-cells message", "All your chats are already in a mesh. You'll find them under Cells."},
		{"routes visibility through app.js helper", "window.A4SXApplySidebarListVisibility();"},
		{"search bypasses scope filter", "if (q || matchesScope(item)) {"},
		{"updates Chats tab count badge", "function updateChatsTabCount(count)"},
		{"revealLocalChat updates scope and select", "classList.contains(\"layout4\") ? \"all\" : chat.is_cell ? \"in_mesh\" : \"unattached\";\n      }"},
		{"revealLocalChat syncs filterSel.value", "if (filterSel) filterSel.value = state.chatScope;"},
		{"exposes isChatsCollapsed", "isChatsCollapsed: () => !!state.chatsCollapsed,"},
	}
	for _, c := range sbChecks {
		if !strings.Contains(sbSrc, c.needle) {
			t.Errorf("%s: expected sidebar.js to contain %q", c.label, c.needle)
		}
	}

	// 5. app.css enforces hidden attribute on sidebar lists.
	cssRaw, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatalf("read assets/app.css: %v", err)
	}
	if !strings.Contains(string(cssRaw), ".sidebar-tree[hidden],") || !strings.Contains(string(cssRaw), "display: none !important;") {
		t.Errorf("expected app.css to enforce display: none !important on .sidebar-tree[hidden]")
	}
}
