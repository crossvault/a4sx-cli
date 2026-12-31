package main

import (
	"strings"
	"testing"
)

func TestSidebarW2A11yDialogFocusTrap(t *testing.T) {
	b, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)

	start := strings.Index(js, "function openDialog(")
	if start < 0 {
		t.Fatal("missing openDialog in sidebar.js")
	}
	end := strings.Index(js[start:], "function promptRename(")
	if end < 0 {
		t.Fatal("missing promptRename after openDialog in sidebar.js")
	}
	body := js[start : start+end]

	for _, want := range []string{
		`if (e.key === "Tab")`,
		`e.shiftKey`,
		`first.focus()`,
		`last.focus()`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("openDialog missing Tab focus-trap logic (%q)", want)
		}
	}
}

func TestSidebarW2A11yTreeKeyboardNavigation(t *testing.T) {
	b, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)

	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"visible tree row filter helper", "function visibleChatRows()"},
		{"excludes collapsed section rows", `.cs-section[data-collapsed="true"]`},
		{"Home key jumps to first visible row", `if (e.key === "Home")`},
		{"End key jumps to last visible row", `if (e.key === "End")`},
	} {
		if !strings.Contains(js, want.sub) {
			t.Errorf("sidebar.js missing %s (%q)", want.desc, want.sub)
		}
	}
}

func TestSidebarW2A11yNarratorAndAriaLabels(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	html := string(htmlBytes)

	if !strings.Contains(html, `id="cs-chats-toggle" type="button" class="cs-group-toggle" aria-expanded="true" aria-controls="chat-sidebar-tree"`) {
		t.Errorf("index.html #cs-chats-toggle missing aria-controls=\"chat-sidebar-tree\"")
	}

	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"treeitem accessible label includes state/location", `"aria-label": ariaLabel`},
		{"explicit Local/Remote label in row aria-label", `chat.local_confirmed === false ? "Remote" : "Local"`},
		{"unread dot exposes img role", `role: "img"`},
		{"more button initializes aria-expanded", `"aria-expanded": "false"`},
		{"archive toggle exposes aria-pressed", `"aria-pressed": state.showArchive ? "true" : "false"`},
	} {
		if !strings.Contains(js, want.sub) {
			t.Errorf("sidebar.js missing %s (%q)", want.desc, want.sub)
		}
	}
}

func TestSidebarW2A11yZoom200Reflow(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/sidebar.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)

	// .cs-sidebar-head-row must wrap at narrow width / 200% zoom
	if idx := strings.Index(css, ".cs-sidebar-head-row {"); idx < 0 {
		t.Fatal("missing .cs-sidebar-head-row")
	} else {
		block, _, _ := strings.Cut(css[idx:], "}")
		if !strings.Contains(block, "flex-wrap: wrap;") {
			t.Errorf(".cs-sidebar-head-row must set flex-wrap: wrap; to avoid clipping at 200%% zoom:\n%s", block)
		}
	}

	// .cs-sidebar-keyline must wrap at narrow width / 200% zoom
	if idx := strings.Index(css, ".cs-sidebar-keyline {"); idx < 0 {
		t.Fatal("missing .cs-sidebar-keyline")
	} else {
		block, _, _ := strings.Cut(css[idx:], "}")
		if !strings.Contains(block, "flex-wrap: wrap;") {
			t.Errorf(".cs-sidebar-keyline must set flex-wrap: wrap; to avoid clipping Archive button at 200%% zoom:\n%s", block)
		}
	}

	// .cs-submenu.is-programs must clamp width to viewport
	if idx := strings.Index(css, ".cs-submenu.is-programs {"); idx < 0 {
		t.Fatal("missing .cs-submenu.is-programs")
	} else {
		block, _, _ := strings.Cut(css[idx:], "}")
		if !strings.Contains(block, "max-width: calc(100vw - 16px);") {
			t.Errorf(".cs-submenu.is-programs must clamp max-width to calc(100vw - 16px):\n%s", block)
		}
	}

	// .cs-detail-title must wrap long titles
	if idx := strings.Index(css, ".cs-detail-title {"); idx < 0 {
		t.Fatal("missing .cs-detail-title")
	} else {
		block, _, _ := strings.Cut(css[idx:], "}")
		if !strings.Contains(block, "overflow-wrap: anywhere;") {
			t.Errorf(".cs-detail-title must set overflow-wrap: anywhere;:\n%s", block)
		}
	}
}

func TestSidebarW2A11yForcedColorsHighContrast(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/sidebar.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)

	idx := strings.Index(css, "@media (forced-colors: active)")
	if idx < 0 {
		t.Fatal("sidebar.css missing @media (forced-colors: active)")
	}
	fcBlock := css[idx:]

	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"active row border bar", "border-left: 3px solid Highlight;"},
		{"visible separators in forced colors", ".cs-menu-sep,"},
		{"separator CanvasText border", "border-top: 1px solid CanvasText;"},
		{"menu and dialog CanvasText border", "border-color: CanvasText;"},
		{"focus-visible Highlight on detail/keyline/filter buttons", ".cs-keyline-link:focus-visible,"},
	} {
		if !strings.Contains(fcBlock, want.sub) {
			t.Errorf("sidebar.css @media (forced-colors: active) missing %s (%q)", want.desc, want.sub)
		}
	}
}
