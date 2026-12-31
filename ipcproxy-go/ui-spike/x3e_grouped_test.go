package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestX3eGroupedLocalCells(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)
	css := string(cssBytes)

	// 1. Exact group order and exact labels (Grok and Cursor split per feedback #3)
	groupsBlock := jsPart(t, js, "const PROGRAM_GROUPS = [", "];")
	wantOrder := []string{
		`{ id: "claude", label: "Claude" }`,
		`{ id: "chatgpt", label: "ChatGPT" }`,
		`{ id: "grok", label: "Grok" }`,
		`{ id: "cursor", label: "Cursor" }`,
		`{ id: "antigravity", label: "Antigravity" }`,
		`{ id: "opencode", label: "OpenCode" }`,
	}
	last := -1
	for _, entry := range wantOrder {
		idx := strings.Index(groupsBlock, entry)
		if idx < 0 {
			t.Fatalf("PROGRAM_GROUPS missing %s", entry)
		}
		if idx <= last {
			t.Fatalf("PROGRAM_GROUPS out of order at %s", entry)
		}
		last = idx
	}

	// 2. Program mapping: Claude Desktop/Code combined, ChatGPT/Codex combined, Grok and Cursor separate, OpenCode last
	for _, want := range []string{
		`if (k === "claude" || k === "claude-vscode") return "claude";`,
		`if (k === "chatgpt" || k === "codex") return "chatgpt";`,
		`if (k === "grok") return "grok";`,
		`if (k === "cursor") return "cursor";`,
		`if (k === "agy") return "antigravity";`,
		`if (k === "opencode") return "opencode";`,
		`if (h.includes("claude")) return "claude";`,
		`if (h.includes("chatgpt") || h.includes("codex")) return "chatgpt";`,
		`if (h.includes("grok")) return "grok";`,
		`if (h.includes("cursor")) return "cursor";`,
		`if (h.includes("antigravity") || h.includes("agy")) return "antigravity";`,
		`if (h.includes("opencode") || h === "open-code") return "opencode";`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing group mapping rule: %s", want)
		}
	}

	// 3. Sort inside each group: running (0) -> stopped (1) -> stored (2)
	sortFn := jsPart(t, js, "function localCellSortRank(", "\n}")
	for _, want := range []string{
		"if (isLocalCellRunning(c, s)) return 0;",
		`if (st === "stored") return 2;`,
		"return 1;",
	} {
		if !strings.Contains(sortFn, want) {
			t.Errorf("localCellSortRank missing %s", want)
		}
	}
	if !strings.Contains(js, "localCellSortRank(a, s) - localCellSortRank(b, s) || a.name.localeCompare(b.name)") {
		t.Errorf("app.js missing intra-group running->stopped->stored sort")
	}

	// 4. Real heading semantics, empty-group hiding, child branch, unattached placement with "Add"
	for _, want := range []string{
		`.filter((g) => g.cells.length > 0 || g.free.length > 0)`,
		`domEl("h3", { class: "home-group-title", id: headingId, text: g.label })`,
		`domEl("th", { scope: "colgroup", colSpan: 6, class: "home-group-head-cell" }`,
		`role: "rowgroup"`,
		`"aria-labelledby": headingId`,
		`domEl("span", { class: "cell-child-branch", "aria-hidden": "true", text: "└" })`,
		`dataset: { session: sid, unattached: "1" }`,
		`class: "btn btn-xs btn-primary home-unatt-add-btn"`,
		`$("#home-table").onclick = (e) => {`,
		`domEl("h4", { class: "addchat-group-title", id: headingId, text: g.label })`,
		`groupByProgram(chats, (c) => programGroupForOpenChat(c))`,
		`unattSec.hidden = showFullHome || firstCellMode || !signedIn || free.length === 0;`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing X3e grouped contract: %s", want)
		}
	}
	if strings.Contains(js, `$("#home-table tbody").onclick`) {
		t.Errorf("app.js must delegate click handler to #home-table (not only first tbody)")
	}

	// 5. Thin vertical left connector line in CSS for both home table and add-chat modal
	for _, want := range []string{
		"#home-table tbody.home-group tr.home-group-head th.home-group-head-cell::before",
		"#home-table tbody.home-group tr[data-cell] td:first-child::before",
		"#home-table tbody.home-group tr.home-group-last td:first-child::before",
		".addchat-group::before",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing left connector line rule: %s", want)
		}
	}

	// 6. Five more items folded into X3e
	// 6a. Signed-out page copy
	for _, want := range []string{
		"Bring your team's agents into one swarm.",
		"People decide who may write to whom.",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing signed-out copy: %q", want)
		}
	}
	for _, gone := range []string{
		"Connect your AI chats across computers",
		"a4sx links your AI chats in a private mesh so they can send each other messages.",
	} {
		if strings.Contains(html, gone) {
			t.Errorf("index.html still contains old signed-out copy: %q", gone)
		}
	}

	// 6b. Hide a4sx Router free in cell subscription & inspector
	if !strings.Contains(js, "function isHiddenRouterAccount(ca)") {
		t.Errorf("app.js missing isHiddenRouterAccount")
	}
	if strings.Contains(js, `prov === "a4sx-router" ? "a4sx Router"`) {
		t.Errorf("formatProviderPlan must not emit a4sx Router")
	}

	// 6c. "Chats not in a mesh" + "Add" button (not "Unattached sessions" / "Sessions not in a mesh" / "Make cell…")
	for _, gone := range []string{
		"<h2>Unattached sessions</h2>",
		`text: "Unattached sessions"`,
		`text: "Sessions not in a mesh"`,
		`text: "Make cell…"`,
		`"Make cell…", "+"`,
	} {
		if strings.Contains(html+"\n"+js, gone) {
			t.Errorf("assets still contain old unattached/make-cell copy: %q", gone)
		}
	}
	if !strings.Contains(html, "<h2>Chats not in a mesh</h2>") {
		t.Errorf("index.html missing <h2>Chats not in a mesh</h2>")
	}

	// 6d. Preserve computer name casing (no .toUpperCase() on host title)
	if strings.Contains(js, `(snap.host || "This computer").toUpperCase()`) {
		t.Errorf("app.js must not uppercase snap.host in inspector title")
	}

	// 6e. Host setup hidden on 0-cell page & "Wakes by itself" / "Reads when asked"
	if !strings.Contains(js, "if (hostSetupEl) hostSetupEl.hidden = !showFullHome;") {
		t.Errorf("app.js must hide #host-setup-section until at least one cell exists")
	}
	for _, want := range []string{`"Wakes by itself"`, `"Reads when asked"`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing plain wake copy: %s", want)
		}
	}
	for _, gone := range []string{`"Auto-wake"`, `"Pull only"`} {
		if strings.Contains(js, gone) {
			t.Errorf("app.js still contains old wake copy: %s", gone)
		}
	}
}
