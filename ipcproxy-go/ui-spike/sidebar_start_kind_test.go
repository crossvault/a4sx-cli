package main

import (
	"os"
	"strings"
	"testing"
)

// TestStartViewCellsTabKeepsChatsTreeHidden verifies that on initial launch, while the
// Cells tab is active, the Cells tree is shown and sidebar.js never unhides #chat-sidebar-tree.
func TestStartViewCellsTabKeepsChatsTreeHidden(t *testing.T) {
	htmlBytes, err := os.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(htmlBytes)

	for _, want := range []string{
		`id="sidebar-tab-cells" class="sidebar-kind-tab on" role="tab" data-sidebar-kind="cells" aria-selected="true" aria-pressed="true"`,
		`id="sidebar-tab-chats" class="sidebar-kind-tab" role="tab" data-sidebar-kind="chats" aria-selected="false" aria-pressed="false"`,
		`<div id="sidebar-tree" class="sidebar-tree" role="tree" aria-label="Meshes and cells"></div>`,
		`<div id="cs-chats-divider" class="cs-chats-divider" hidden></div>`,
		`<div id="cs-sidebar-bar" class="cs-sidebar-bar" hidden>`,
		`<div id="chat-sidebar-tree" class="chat-sidebar-tree" role="tree" aria-label="All chats" hidden></div>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing expected start-view sidebar state: %s", want)
		}
	}

	sidebarBytes, err := os.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatalf("read sidebar.js: %v", err)
	}
	sidebarJS := string(sidebarBytes)
	if !strings.Contains(sidebarJS, `function isChatsTabActive()`) {
		t.Fatal("sidebar.js missing isChatsTabActive() guard")
	}
	if !strings.Contains(sidebarJS, `mount.hidden = !isChatsTabActive() || !!state.chatsCollapsed;`) {
		t.Fatal("sidebar.js renderSidebarTree must keep #chat-sidebar-tree hidden when Cells tab is active")
	}
	if strings.Contains(sidebarJS, "\n    mount.hidden = !!state.chatsCollapsed;") {
		t.Fatal("sidebar.js still contains unguarded mount.hidden = !!state.chatsCollapsed;")
	}

	appBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	appJS := string(appBytes)
	if !strings.Contains(appJS, `setSidebarKind("cells");`) {
		t.Fatal("app.js must initialize sidebar kind to cells")
	}
	if !strings.Contains(appJS, `if (showChats && typeof window !== "undefined" && window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.syncStatus === "function")`) {
		t.Fatal("app.js setSidebarKind must sync sidebar.js when switching to Chats")
	}
}
