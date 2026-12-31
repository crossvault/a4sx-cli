package main

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestAssetsNoUndefinedCSSVars(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	defRe := regexp.MustCompile(`(--[a-zA-Z0-9_-]+)\s*:`)
	useRe := regexp.MustCompile(`var\(\s*(--[a-zA-Z0-9_-]+)`)
	defined := map[string]bool{}
	for _, m := range defRe.FindAllStringSubmatch(css, -1) {
		defined[m[1]] = true
	}
	missingMap := map[string]bool{}
	for _, src := range []string{css, string(jsBytes), string(htmlBytes)} {
		for _, m := range useRe.FindAllStringSubmatch(src, -1) {
			if !defined[m[1]] {
				missingMap[m[1]] = true
			}
		}
	}
	if len(missingMap) > 0 {
		var missing []string
		for k := range missingMap {
			missing = append(missing, k)
		}
		sort.Strings(missing)
		t.Fatalf("undefined CSS custom properties referenced in assets: %v", missing)
	}
}

func TestAssetsA11yCSSRules(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)

	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"global focus-visible outline", "button:focus-visible"},
		{"tree-row focus-visible outline", ".tree-row:focus-visible"},
		{"table row focus-visible outline", ".data-table tbody tr[tabindex]:focus-visible"},
		{"prefers-contrast: more block", "@media (prefers-contrast: more)"},
		{"forced-colors visible status dots", ".dot {\n    forced-color-adjust: none;"},
		{"forced-colors primary button", ".btn-primary {\n    forced-color-adjust: none;"},
		{"forced-colors Added badge", ".addchat-added:disabled {"},
		{"forced-colors harness badge border", ".addchat-badge {"},
		{"forced-colors focus-visible outline", ":focus-visible {\n    outline: 2px solid Highlight;"},
		{"addchat narrow layout wrapping", ".addchat-row-top { flex-wrap: wrap; }"},
		{"addchat short window scroll", ".addchat-list { max-height: none; overflow-y: visible; flex-shrink: 0; }"},
		{"small window titlebar center hide", ".tb-center { display: none; }"},
	} {
		if !strings.Contains(css, want.sub) {
			t.Errorf("app.css missing %s (%q)", want.desc, want.sub)
		}
	}

	if base, media := strings.Index(css, ".addchat-unsupported { font-size:"), strings.Index(css, ".addchat-unsupported { max-width: none;"); base < 0 || media < 0 || media < base {
		t.Errorf("app.css @media (max-width: 520px) .addchat-unsupported override must follow base rule (base=%d media=%d)", base, media)
	}
}

func TestAssetsKeyboardAndModalFocus(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	html := string(htmlBytes)

	for _, want := range []string{
		"function topOpenModal()",
		"function trapModalTab(e)",
		"function rememberModalTrigger()",
		"function restoreModalFocus()",
		`if ($("#modal-add-chat") && !$("#modal-add-chat").hidden) { closeAddChatModal(); return; }`,
		`b.setAttribute("aria-selected", active ? "true" : "false")`,
		`tabindex: "0"`,
		`if (e.key === "Enter" || e.key === " ")`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	if strings.Contains(js, `window.addEventListener("keydown"`) {
		t.Error("app.js should route #modal-add-chat Escape through the unified document keydown handler")
	}

	for _, want := range []string{
		`aria-selected="true" aria-controls="msub-cells"`,
		`aria-selected="false" aria-controls="msub-rules"`,
		`id="msub-cells" class="msub-pane on" role="tabpanel"`,
		`id="msub-rules" class="msub-pane" role="tabpanel"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
}

func TestAssetsResponsiveLayoutAndA11y(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	html := string(htmlBytes)
	js := string(jsBytes)

	// 1. Primary roster tables must use fixed layout + truncation so 64-char
	// mesh/cell names never push Subscription / Weekly or row actions past the edge.
	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"auto layout on home table", "#home-table {\n  width: 100%;\n  table-layout: auto;\n}"},
		{"fixed layout on peer table", "#peer-table {\n  width: 100%;\n  min-width: 609px;\n  table-layout: fixed;\n}"},
		{"home table mesh column width", "#home-table th.col-mesh,\n#home-table td.col-mesh {\n  width: 1%;\n  min-width: 80px;"},
		{"home table subscription column width", "#home-table th.col-sub,\n#home-table td.col-sub {\n  width: 1%;\n  min-width: 148px;"},
		{"home table actions column width", "#home-table th.col-actions,\n#home-table td.actions {\n  width: 1%;\n  min-width: 104px;"},
		{"peer table subscription column width", "#peer-table th.col-sub { width: 122px; }"},
		{"cell-name-wrap flex shrink", ".cell-name-wrap { display: inline-flex; align-items: center; gap: 6px; max-width: 100%; min-width: 0; }"},
		{"cell-name-text truncation", ".cell-name-text { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;"},
		{"sub-line2 ellipsis", ".sub-line2 {\n  display: inline-flex;\n  align-items: center;\n  gap: 5px;\n  font-size: 11px;\n  color: var(--muted);\n  overflow: hidden;\n  text-overflow: ellipsis;\n  white-space: nowrap;\n}"},
		{"inline-search shrink cap", ".inline-search {\n  position: relative;\n  display: flex;\n  align-items: center;\n  min-width: 0;\n  max-width: 100%;\n}"},
		{"search-input.sm max-width", ".search-input.sm {\n  height: 28px;\n  width: 210px;\n  max-width: 100%;"},
		{"kpi-card min-width: 0", ".kpi-card {\n  background: var(--bg-card);\n  border: 1px solid var(--border);\n  border-radius: var(--radius-md);\n  padding: 10px 12px;\n  min-width: 0;"},
		{"mesh-title wrap", "overflow-wrap: anywhere;"},
		{"host-setup-row wrapping", "flex-wrap: wrap;\n  gap: 8px 12px;"},
		{"forced-colors ctx-item focus-visible", ".ctx-item:focus-visible,"},
		{"forced-colors switch track", ".switch-track {\n    forced-color-adjust: none;"},
		{"forced-colors attention dot", ".attention-dot {\n    forced-color-adjust: none;"},
	} {
		if !strings.Contains(css, want.sub) {
			t.Errorf("app.css missing %s (%q)", want.desc, want.sub)
		}
	}

	// Verify responsive breakpoints for 125% (992px), 150% (827px), 200% (620px), and min size (540px).
	for _, bp := range []string{
		"@media (max-width: 1219px)",
		"@media (max-width: 980px)",
		"@media (max-width: 899px)",
		"@media (max-width: 720px)",
		"@media (max-width: 580px)",
		"@media (max-width: 560px)",
	} {
		if !strings.Contains(css, bp) {
			t.Errorf("app.css missing responsive breakpoint %s", bp)
		}
	}

	// Verify filter placeholders fit cleanly at 135px width (620x400 / 200% scaling)
	// and all previously unlabeled inputs expose explicit aria-labels.
	for _, want := range []string{
		`id="home-search" class="search-input sm" type="search" placeholder="Filter cells…" aria-label="Filter cells"`,
		`id="peer-search" class="search-input sm" type="search" placeholder="Filter cells…" aria-label="Filter cells"`,
		`id="matrix-search" class="search-input sm" type="search" placeholder="Filter matrix…" aria-label="Filter matrix cells"`,
		`id="sidebar-search" class="search-input" type="search" placeholder="Find a mesh, cell or chat" aria-label="Find a mesh, cell or chat"`,
		`id="settings-search" class="search-input" type="search" placeholder="Search" aria-label="Search settings"`,
		`id="mset-ttl" class="text-input compact" type="text" placeholder="e.g. 24h" aria-label="Delivery TTL"`,
		`id="mset-offline-custom" class="text-input compact" type="text" placeholder="mode" aria-label="Custom offline policy mode"`,
		`id="setting-show-inspector" aria-label="Show right inspector panel"`,
		`id="setting-show-sidebar" aria-label="Show left sidebar"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	// Verify truncated roster cells expose full text via title tooltip.
	for _, want := range []string{
		`domEl("span", { class: "cell-name-text", title: c.name, text: c.name })`,
		`domEl("td", { class: "col-mesh", title: meshName, text: meshName })`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestAssetsD2ErrorHelpAndD3A11yFixes(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	html := string(htmlBytes)
	js := string(jsBytes)

	// D3: missing ARIA role/labels on alert, tablist, and drawer region.
	for _, want := range []string{
		`<div id="wake-ask-err" class="modal-err" role="alert" hidden></div>`,
		`<div id="mesh-subtabs" class="subtabs" role="tablist" aria-label="Mesh sections">`,
		`<section id="action-drawer" class="drawer" aria-labelledby="drawer-title" hidden>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	// D3: modal-foot and toast wrapping/overflow rules for 200% zoom.
	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"modal-foot flex-wrap", ".modal-foot {\n  margin: 4px -20px 0;\n  padding: 12px 20px 0;\n  border-top: 1px solid var(--border);\n  display: flex;\n  flex-wrap: wrap;"},
		{"toasts-staying max-width", ".toasts-staying { display: flex; flex-direction: column; align-items: flex-end; gap: 8px; max-width: 100%; }"},
		{"toast flex-wrap and max-width", ".toast {\n  pointer-events: auto;\n  display: flex;\n  flex-wrap: wrap;\n  align-items: center;\n  gap: 12px;\n  max-width: 100%;"},
		{"toast-msg overflow-wrap", ".toast-msg { font-weight: 500; color: var(--fg-strong); font-size: 13px; overflow-wrap: anywhere; }"},
	} {
		if !strings.Contains(css, want.sub) {
			t.Errorf("app.css missing %s (%q)", want.desc, want.sub)
		}
	}

	// D2: wake-ask errors route through showModalError (plain sentence + action buttons)
	// and missingCLI host setup error exposes Open Settings action when inline box helper is available.
	for _, want := range []string{
		`showModalError(errEl, res, {`,
		`showModalError(errEl, err, {`,
		`fallback: "Could not turn on automatic waking. Try again."`,
		`clearModalError(errEl);`,
		`renderInlineErrorBox(errEl, missingCLINote, { actions });`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	// D3: openAgainModal / closeAgainModal use rememberModalTrigger / restoreModalFocus.
	openIdx := strings.Index(js, "async function openAgainModal()")
	closeIdx := strings.Index(js, "function closeAgainModal()")
	if openIdx < 0 || closeIdx < 0 || closeIdx <= openIdx {
		t.Fatal("could not locate openAgainModal / closeAgainModal in app.js")
	}
	openBody := js[openIdx:closeIdx]
	if !strings.Contains(openBody, "rememberModalTrigger();") {
		t.Error("openAgainModal must call rememberModalTrigger()")
	}
	closeEnd := closeIdx + 220
	if closeEnd > len(js) {
		closeEnd = len(js)
	}
	closeBody := js[closeIdx:closeEnd]
	if !strings.Contains(closeBody, "restoreModalFocus();") {
		t.Error("closeAgainModal must call restoreModalFocus()")
	}
}

func TestAssetsGoalD3CompleteA11yAndZoom(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	html := string(htmlBytes)
	js := string(jsBytes)

	// Screen-reader landmarks, menu names, dialog descriptions, and polite live regions.
	for _, want := range []string{
		`<div id="account-popover" class="account-popover" role="menu" aria-label="Account menu" hidden>`,
		`<section id="view-home" class="view on" aria-label="This computer">`,
		`<section id="view-traffic" class="view view-traffic" aria-label="Traffic">`,
		`<section id="view-mesh" class="view" aria-label="Meshes">`,
		`<section id="view-accounts" class="view" aria-label="AI usage">`,
		`<div id="ctx-menu" class="ctx-menu" role="menu" aria-label="Actions" hidden></div>`,
		`<div id="setup-again-opened" class="host-setup-status" role="status" aria-live="polite" hidden></div>`,
		`<div id="rules-status-text" class="muted hint-text rules-status-line" role="status" aria-live="polite"></div>`,
		`<span id="mset-status-text" class="muted hint-text" role="status" aria-live="polite"></span>`,
		`<div id="ccell-hint" class="modal-hint" role="status" aria-live="polite" hidden></div>`,
		`<div id="attach-modal-hint" class="modal-hint" role="status" aria-live="polite" hidden></div>`,
		`<span id="again-count" class="muted" role="status" aria-live="polite"></span>`,
		`<div class="modal modal-sm" role="dialog" aria-modal="true" aria-labelledby="grok-perm-title" aria-describedby="grok-perm-wake-text">`,
		`<div class="modal modal-sm" role="dialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-body">`,
		`<div id="diag-summary-bar" class="facts mt-8" role="status" aria-live="polite" hidden></div>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	// Keyboard navigation for sidebar tree and context menu Home/End.
	for _, want := range []string{
		`$("#sidebar-tree").addEventListener("keydown", (e) => {`,
		`if (e.key === "ArrowDown") {`,
		`if (e.key === "ArrowUp") {`,
		`if (e.key === "ArrowRight" && togKey && active.getAttribute("aria-expanded") === "false") {`,
		`if (e.key === "ArrowLeft") {`,
		`if (e.key === "Home" && items.length) { e.preventDefault(); items[0].focus(); return; }`,
		`if (e.key === "End" && items.length) { e.preventDefault(); items[items.length - 1].focus(); return; }`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	// 200% zoom / narrow-width (640px-800px) wrapping & overflow protection.
	for _, want := range []struct {
		desc string
		sub  string
	}{
		{"segmented wrap and max-width", ".segmented {\n  display: inline-flex;\n  flex-wrap: wrap;\n  max-width: 100%;"},
		{"id-chip responsive max-width", "max-width: min(240px, 100%);"},
		{"rule-editor-grid responsive minmax", "grid-template-columns: repeat(auto-fit, minmax(min(170px, 100%), 1fr));"},
		{"rules-lists-grid responsive minmax", "grid-template-columns: repeat(auto-fit, minmax(min(290px, 100%), 1fr));"},
		{"rule-item wrap", ".rule-item {\n  display: flex;\n  flex-wrap: wrap;"},
		{"setting-row-info responsive min-width", ".setting-row-info { flex: 1; min-width: min(220px, 100%); }"},
		{"modal-head title wrap", ".modal-head strong,\n.modal-head h2 {\n  min-width: 0;\n  overflow-wrap: anywhere;"},
		{"attach-approve-code-row wrap", ".attach-approve-code-row {\n  display: flex;\n  flex-wrap: wrap;"},
		{"again-row wrap", ".again-row { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 10px; padding: 10px 12px; }"},
		{"toast-actions wrap", ".toast-actions { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; flex-shrink: 0; max-width: 100%; }"},
	} {
		if !strings.Contains(css, want.sub) {
			t.Errorf("app.css missing %s (%q)", want.desc, want.sub)
		}
	}
}

func TestA11yAccountPopoverAndPillLabel(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	html := string(htmlBytes)
	js := string(jsBytes)

	// Signed-out wide viewports hide #sidebar-tree (the only flex: 1 spacer),
	// so .sidebar-footer must pin itself to the bottom to avoid clipping the popover.
	_, footerCSS, ok := strings.Cut(css, "/* Bottom-left Account Pill + Popover */\n.sidebar-footer {")
	if !ok {
		t.Fatal("app.css missing .sidebar-footer block")
	}
	footerBlock, _, _ := strings.Cut(footerCSS, "}")
	if !strings.Contains(footerBlock, "margin-top: auto;") {
		t.Errorf(".sidebar-footer must set margin-top: auto so signed-out wide viewports pin #account-pill to the bottom:\n%s", footerBlock)
	}

	// #account-pill must expose a descriptive aria-label instead of just "?".
	wantPill := `<button id="account-pill" class="account-pill" type="button" aria-haspopup="menu" aria-expanded="false" aria-controls="account-popover" aria-label="Account menu">`
	if !strings.Contains(html, wantPill) {
		t.Errorf("index.html missing descriptive aria-label on #account-pill")
	}

	// Popover positioning must clamp against the top of the viewport, and renderAccountPill must keep aria-label descriptive.
	for _, want := range []string{
		`function positionAccountPopover() {`,
		`if (popRect.top < pad) {`,
		`positionAccountPopover();`,
		`pillBtn.setAttribute("aria-label", "Account menu — Not signed in");`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestAssetsT12Zoom200EmptyOfflineErrorAndA11y(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css, html, js := string(cssBytes), string(htmlBytes), string(jsBytes)

	// Header polish: real "Save every day" toggle switch, no duplicate "Private library" subtitle in title bar.
	if strings.Contains(html, `class="saved-v2-subtitle"`) {
		t.Error("index.html should not duplicate 'Private library' subtitle in #view-saved header")
	}
	for _, want := range []string{
		`id="saved-autosave-toggle" type="checkbox" role="switch"`,
		`Save every day`,
		`id="saved-offline-banner"`,
		`id="saved-live-status" class="saved-live-status" role="status" aria-live="polite"`,
		`id="saved-open-title" tabindex="-1"`,
		`id="saved-open-status" class="sr-only" role="status" aria-live="polite"`,
		`id="saved-bb-status" class="saved-bb-status" role="status" aria-live="polite"`,
		`id="save-session-title" tabindex="-1"`,
		`id="save-session-progress" class="saved-progress" aria-label="Saving"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing T12-8 a11y/header element %q", want)
		}
	}

	// Modal stack & Escape handling for #modal-save-session, list keyboard navigation, Marketplace nav, and empty/offline/error states.
	for _, want := range []string{
		`if (!["home", "traffic", "mesh", "accounts", "saved", "marketplace"].includes(viewName)) return;`,
		`loadMarketplace();`,
		`const hideChrome = savedState.total === 0 && !filtered;`,
		`"modal-save-session",`,
		`if ($("#modal-save-session") && !$("#modal-save-session").hidden) { closeSaveSessionModal(); return; }`,
		`function announceSavedStatus(msg)`,
		`No saved chats yet`,
		`View chats`,
		`Could not load saved copies`,
		`role: "listitem"`,
		`Waiting for a safe copy…`,
		`Saved copy deleted. Local chats unchanged.`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing T12-8 keyboard/aria/state behavior %q", want)
		}
	}

	// 200% zoom (450x300) zero-overflow CSS rules and focus-within rings.
	for _, want := range []string{
		`@media (max-width: 520px), (max-height: 420px)`,
		`.saved-v2-modal .modal-head,`,
		`margin: 0 -14px 2px;`,
		`.saved-version-option:focus-within`,
		`.saved-bb-option:focus-within`,
		`.saved-autosave-switch`,
		`.saved-offline-banner`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing T12-8 zoom/a11y rule %q", want)
		}
	}
}
