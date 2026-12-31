package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readUIAsset(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("assets", name))
	if err != nil {
		t.Fatalf("read assets/%s: %v", name, err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// TestG1ThisComputerFeedback3 checks "This computer" / "Local cells & sessions".
func TestG1ThisComputerFeedback3(t *testing.T) {
	html := readUIAsset(t, "index.html")
	js := readUIAsset(t, "app.js")
	css := readUIAsset(t, "app.css")

	// 1. Yellow attention bar button jumps to row, opens inspector, resets filters, resets chip sig when hidden, offers Start or explains why not.
	t.Run("1_AttentionBarNavigationAndStartHelp", func(t *testing.T) {
		for _, want := range []string{
			`homeStatusFilter = "all";`,
			`selectEntity({ kind: "cell", id: resolved }, true);`,
			`tr.scrollIntoView({ block: "center" });`,
			`lastAttnChipsSig = "";`,
			`k.startsWith("on") && typeof v === "function"`,
			`insp: "start"`,
			`Reload MCP servers in Cursor Settings → MCP`,
			`Automatic Start isn't available for this cell here.`,
			`else if (act === "start")`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing attention/start contract %q", want)
			}
		}
	})

	// 2. Coloured dot for every row that is a cell (online=green, warn=orange, error=red, stopped-user=outline), no dot on plain chats.
	t.Run("2_CellStateDots", func(t *testing.T) {
		for _, want := range []string{
			`function cellDotSpec(`,
			`cell-state-dot is-online`,
			`cell-state-dot is-warn`,
			`cell-state-dot is-error`,
			`cell-state-dot is-stopped-user`,
			`Stopped on purpose`,
			`Stopped (should be running)`,
			`role: "img"`,
			`"aria-label": spec.label`,
			`title: spec.label`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing cell dot contract %q", want)
			}
		}
		for _, want := range []string{
			`.cell-state-dot.is-online { background: var(--good); }`,
			`.cell-state-dot.is-warn { background: var(--warn-solid); }`,
			`.cell-state-dot.is-error { background: var(--bad); }`,
			`.cell-state-dot.is-stopped-user {`,
			`border: 1.5px solid var(--muted);`,
		} {
			if !strings.Contains(css, want) {
				t.Errorf("app.css missing cell dot style %q", want)
			}
		}
	})

	// 3. Right-side action column never cut off from 900px on; Subscription / Weekly wraps under name under 1180px.
	t.Run("3_ActionColumnAndNarrowSubWrap", func(t *testing.T) {
		for _, want := range []string{
			`table-layout: auto;`,
			`min-width: 104px;`,
			`flex-shrink: 0;`,
			`@media (max-width: 1180px)`,
			`.sub-under-name`,
			`#home-table th.col-sub,`,
			`#home-table td.col-sub`,
		} {
			if !strings.Contains(css, want) {
				t.Errorf("app.css missing responsive action/sub rule %q", want)
			}
		}
		if !strings.Contains(js, `cellSubInlineEl(c.name, true)`) {
			t.Error("app.js missing cellSubInlineEl under cell name")
		}
	})

	// 4. Subscription / Weekly cleanup: no bare program names, child rows use aligned State column, fallback dash.
	t.Run("4_SubscriptionColumnCleanup", func(t *testing.T) {
		if strings.Contains(js, `class: "child-row-span"`) {
			t.Error("app.js still spans child session rows into Subscription/Weekly column")
		}
		for _, want := range []string{
			`domEl("td", { class: "col-state" }, statePill)`,
			`domEl("span", { class: "pill pill-dim", text: "session" })`,
			`domEl("span", { class: "pill pill-dim", text: "not running" })`,
			`domEl("td", { class: "col-sub" }, domEl("span", { class: "muted sub-empty", text: "–" }))`,
			`const stripped = plan.replace(/^(claude|antigravity|cursor|grok`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing subscription cleanup %q", want)
			}
		}
	})

	// 5. Real bundled SVG icons instead of single-letter badges.
	t.Run("5_BundledIcons", func(t *testing.T) {
		for _, icon := range []string{
			"antigravity-color.svg",
			"claude-color.svg",
			"cursor.svg",
			"grok.svg",
			"openai.svg",
			"opencode.svg",
		} {
			if !strings.Contains(js, icon) {
				t.Errorf("app.js HARNESS_ICONS missing %s", icon)
			}
			if _, err := os.Stat(filepath.Join("assets", "icons", icon)); err != nil {
				t.Errorf("bundled icon missing on disk: assets/icons/%s (%v)", icon, err)
			}
		}
		if !strings.Contains(js, `src: "/icons/" + file`) {
			t.Error("app.js badgeEl does not render /icons/ images")
		}
	})

	// 6. No bare-UUID chat names.
	t.Run("6_NoBareUUIDChatNames", func(t *testing.T) {
		if strings.Contains(js, `const chatName = r.name || sid.slice(0, 8);`) {
			t.Error("app.js still falls back to bare 8-char session ID for chatName")
		}
		for _, want := range []string{
			`function looksLikeBareChatId(`,
			`function displaySessionTitle(`,
			`const chatName = displaySessionTitle(r);`,
			`Chat of ${datePart}, ${timePart}`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing chat title helper %q", want)
			}
		}
	})

	// 7. Per program: cells first, then folded "<N> chats not in a mesh".
	t.Run("7_FoldedUnattachedChatsPerProgram", func(t *testing.T) {
		for _, want := range []string{
			`const expandedFreeGroups = new Set();`,
			`chats not in a mesh`,
			`1 chat not in a mesh`,
			`data-free-toggle`,
			`button[data-free-toggle]`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing folded unattached chats contract %q", want)
			}
		}
	})

	// 8. Grok-Build/Cursor split into Grok and Cursor.
	t.Run("8_SplitGrokAndCursor", func(t *testing.T) {
		if strings.Contains(js, `Grok-Build/Cursor`) {
			t.Error("app.js still contains combined Grok-Build/Cursor group label")
		}
		for _, want := range []string{
			`{ id: "grok", label: "Grok" }`,
			`{ id: "cursor", label: "Cursor" }`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing split group %q", want)
			}
		}
	})

	// 9. One word per state across bar, row, and filter (no "stale" mismatch).
	t.Run("9_ConsistentStateWordsAndFilterCount", func(t *testing.T) {
		fn := jsPart(t, js, "function cellStatePill(", "\nfunction cellDisplayStatePill(")
		if strings.Contains(fn, `"stale"`) {
			t.Errorf("cellStatePill still renders 'stale' instead of 'stopped':\n%s", fn)
		}
		for _, want := range []string{
			`const attnNow = computeAttention(s);`,
			`const attnStoppedSet = new Set(`,
			`const needsAttn = Boolean(trouble || c.needs_approval || shouldRunStopped || hasAttnItem`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing unified attention count %q", want)
			}
		}
	})

	// 10. Getting started 4 of 4 auto-folds once complete, clickable to re-open.
	t.Run("10_GettingStartedAutoFold", func(t *testing.T) {
		for _, want := range []string{
			`id="home-first-run-toggle"`,
			`id="home-first-run-chevron"`,
			`id="home-first-run-fold-note"`,
		} {
			if !strings.Contains(html, want) {
				t.Errorf("index.html missing %q", want)
			}
		}
		for _, want := range []string{
			`const isFolded = state.complete ? !firstRunChecklistExpanded : firstRunChecklistCollapsed;`,
			`wrap.classList.toggle("is-folded", isFolded);`,
			`stepsEl.hidden = isFolded;`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing auto-fold logic %q", want)
			}
		}
	})

	// 11. Wrapped Cursor hint text strictly contained in its own column.
	t.Run("11_WrappedHintContained", func(t *testing.T) {
		note := jsPart(t, css, ".cell-cursor-note {", "\n}")
		for _, want := range []string{
			`max-width: 100%;`,
			`overflow: hidden;`,
			`overflow-wrap: anywhere;`,
			`word-break: break-word;`,
		} {
			if !strings.Contains(note, want) {
				t.Errorf(".cell-cursor-note missing %q", want)
			}
		}
	})

	// 12. Trial 2 polish: full-width table + Name >= 22-24 chars (no broken nth-child),
	// Saved button look & gap, dark-mode KPI contrast via CSS vars, mutually exclusive Start/Stop.
	t.Run("12_Trial2Polish", func(t *testing.T) {
		for _, want := range []string{
			`<th scope="col" class="col-activity">Activity</th>`,
			`<th scope="col" class="col-state">State</th>`,
		} {
			if !strings.Contains(html, want) {
				t.Errorf("index.html missing %q", want)
			}
		}
		if strings.Contains(css, `#home-table th:nth-child(2)`) {
			t.Error("app.css must not use fragile nth-child(2) on #home-table (it shrank col-name)")
		}
		for _, want := range []string{
			`min-width: 220px;`,
			`.mesh-under-name`,
			`@media (max-width: 1280px)`,
			`@media (max-width: 960px)`,
			`#home-table-wrap { container: home-table / inline-size; }`,
			`@container home-table (max-width: 860px)`,
			`@container home-table (max-width: 700px)`,
			"#home-table th.col-actions,\n#home-table td.actions {\n  position: sticky;\n  right: 0;",
			`#tb-saved-btn {`,
			`#tb-attention {`,
			`color: var(--fg-strong);`,
		} {
			if !strings.Contains(css, want) {
				t.Errorf("app.css missing trial 2 polish rule %q", want)
			}
		}
		for _, want := range []string{
			`domEl("div", { class: "mesh-under-name", title: meshName, text: meshName })`,
			`card("Meshes", meshes.length, "var(--fg-strong)"`,
			`isLocal && !isOnline && cellsLifecycleEnabled() && !local.moved_away && hk !== "cursor" ? inspActionBtn("insp-btn primary", { insp: "start"`,
			`isLocal && isOnline && local.canStop ? inspActionBtn("insp-btn danger", { insp: "stop"`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("app.js missing trial 2 polish contract %q", want)
			}
		}
	})
}
