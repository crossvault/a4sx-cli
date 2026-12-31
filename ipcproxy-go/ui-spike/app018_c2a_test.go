package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApp018C2a_SignedOutMatrixRovingTabsAndDeferRedraw(t *testing.T) {
	appRaw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	appSrc := string(appRaw)

	sbRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sbSrc := string(sbRaw)

	idxRaw, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	idxSrc := string(idxRaw)

	// 1. Signed-out/signed-in x Cells/Chats visibility matrix.
	matrixChecks := []struct {
		label  string
		needle string
	}{
		{"chats stay visible regardless of sign-in", `const showChats = sidebarKind === "chats";`},
		{"cells visible whenever chats not active", `const showCells = !showChats;`},
		{"search wrap stays visible on both tabs even when signed out", `if (searchWrap) searchWrap.hidden = false;`},
		{"sidebar divider stays visible on both tabs even when signed out", `if (sidebarDiv) sidebarDiv.hidden = false;`},
		{"signed-out Cells shows plain sign-in text", `if (cellsTree && showCells && !show) {` + "\n" + `    cellsTree.replaceChildren(domEl("div", { class: "tree-empty", text: "Sign in to see your cells." }));`},
		{"renderSidebarTree guards signed-out state", `if (snap && isSignedIn(snap.me) === false) {` + "\n" + `    updateSidebarCellsTabCount(null);` + "\n" + `    syncLayout4RailCellsHeader(null, "");` + "\n" + `    applySidebarListVisibility(false);` + "\n" + `    return;`},
		{"setSidebarKind re-renders cells when signed in", `if (!showChats && !(snap && isSignedIn(snap.me) === false)) {` + "\n" + `    renderSidebarTree();`},
	}
	for _, c := range matrixChecks {
		if !strings.Contains(appSrc, c.needle) {
			t.Errorf("%s: app.js missing %q", c.label, c.needle)
		}
	}
	if strings.Contains(appSrc, `text: "Sign in to see your cells."`) {
		// Ensure no second sign-in button was injected alongside the plain line.
		blockStart := strings.Index(appSrc, "if (cellsTree && showCells && !show)")
		if blockStart >= 0 {
			end := blockStart + 220
			if end > len(appSrc) {
				end = len(appSrc)
			}
			block := appSrc[blockStart:end]
			if strings.Contains(block, "button") || strings.Contains(block, "data-signin") {
				t.Errorf("signed-out Cells block must not add a second sign-in button: %s", block)
			}
		}
	}
	if !strings.Contains(sbSrc, "window.A4SXApplySidebarListVisibility();") {
		t.Errorf("sidebar.js must call window.A4SXApplySidebarListVisibility() on startup and render")
	}

	// 2. WAI-ARIA roving keyboard navigation on #sidebar-kind-tabs.
	if !strings.Contains(idxSrc, `id="sidebar-tab-cells" class="sidebar-kind-tab on" role="tab" data-sidebar-kind="cells" aria-selected="true" aria-pressed="true" aria-controls="sidebar-tree" tabindex="0"`) {
		t.Errorf("index.html #sidebar-tab-cells missing roving tabindex=\"0\"")
	}
	if !strings.Contains(idxSrc, `id="sidebar-tab-chats" class="sidebar-kind-tab" role="tab" data-sidebar-kind="chats" aria-selected="false" aria-pressed="false" aria-controls="chat-sidebar-tree" tabindex="-1"`) {
		t.Errorf("index.html #sidebar-tab-chats missing roving tabindex=\"-1\"")
	}
	rovingChecks := []struct {
		label  string
		needle string
	}{
		{"setSidebarKind accepts focusActive", "function setSidebarKind(kind, focusActive = false)"},
		{"roving tabindex sync", `btn.setAttribute("tabindex", active ? "0" : "-1");`},
		{"focuses active tab on keynav", `if (active && focusActive && typeof btn.focus === "function")`},
		{"ArrowRight handler", `if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;`},
		{"ArrowLeft handler", `else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;`},
		{"Home handler", `else if (e.key === "Home") nextIdx = 0;`},
		{"End handler", `else if (e.key === "End") nextIdx = tabs.length - 1;`},
		{"keyboard activates and focuses target", `setSidebarKind(tabs[nextIdx].dataset.sidebarKind, true);`},
	}
	for _, c := range rovingChecks {
		if !strings.Contains(appSrc, c.needle) {
			t.Errorf("%s: app.js missing %q", c.label, c.needle)
		}
	}

	// 3. Single shared deferRedraw helper and all listed call sites.
	appDeferChecks := []struct {
		label  string
		needle string
	}{
		{"pending dedup set", "const _pendingDeferredRedraws = new Set();"},
		{"helper definition", "function deferRedraw(fn, opts)"},
		{"dedup check", "if (key && _pendingDeferredRedraws.has(key)) return false;"},
		{"defers via setTimeout 0", "}, 0);"},
		{"focus restoration", `if (typeof o.focusAfter === "function")`},
		{"exposed on window", "window.A4SXDeferRedraw = deferRedraw;"},
		{"offline fold call site", "key: `offline-fold:${mid}:${gk}`"},
		{"group fold call site", "key: `group-fold:${key}`"},
		{"ctx menu item call site", "key: `ctx-item:${it.label || \"\"}`"},
	}
	for _, c := range appDeferChecks {
		if !strings.Contains(appSrc, c.needle) {
			t.Errorf("%s: app.js missing %q", c.label, c.needle)
		}
	}

	sbDeferChecks := []struct {
		label  string
		needle string
	}{
		{"delegates to window.A4SXDeferRedraw", "return window.A4SXDeferRedraw(fn, opts);"},
		{"Try again call site", `key: "preview-retry:" + chat.id`},
		{"Load older ones call site", `key: "load-older:" + chat.id`},
		{"Show N older chats call site", `key: "fold-older:" + folderKey`},
		{"auto group fold call site", `key: "auto-fold:" + autoKey`},
		{"folder fold call site", `key: "folder-fold:" + folderKey`},
		{"program fold call site", `key: "prog-fold:" + prog.key`},
		{"chats toggle call site", `key: "chats-toggle"`},
		{"legacy section fold call site", `key: "section-fold:" + key`},
		{"sidebar context menu item call site", `key: "cs-menu-item:" + (label || "")`},
	}
	for _, c := range sbDeferChecks {
		if !strings.Contains(sbSrc, c.needle) {
			t.Errorf("%s: sidebar.js missing %q", c.label, c.needle)
		}
	}
}
