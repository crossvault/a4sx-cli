package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestX3gChatRowSpanAndApprovedTexts(t *testing.T) {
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
	all := html + "\n" + js

	// 1. Indented chat rows use aligned columns, friendly titles (no bare UUIDs), and expose full name on hover.
	childBlock := jsPart(t, js, "for (const r of cellSess) {", "\n    }")
	for _, want := range []string{
		"const chatName = displaySessionTitle(r);",
		`domEl("td", { class: "col-name" },`,
		`domEl("span", { class: "cell-name-wrap" },`,
		`domEl("span", { class: "cell-child-branch", "aria-hidden": "true", text: "└" }),`,
		`domEl("span", { class: "cell-name-text", title: chatName, text: chatName }))),`,
		`domEl("td", { class: "act" }, domEl("span", { class: "cell-act-text", text: actText })),`,
		`domEl("td", { class: "col-state" }, statePill),`,
		`domEl("td", { class: "col-sub" }, domEl("span", { class: "muted sub-empty", text: "–" })),`,
		`domEl("span", { class: "pill pill-dim", text: "session" })`,
		`domEl("span", { class: "pill pill-dim", text: "not running" })`,
		`domEl("td", { class: "actions" },`,
	} {
		if !strings.Contains(childBlock, want) {
			t.Errorf("X3g chat row missing %s", want)
		}
	}
	for _, want := range []string{
		"#home-table tbody.home-group tr.child td.child-row-span",
		".child-row-flex {",
		".child-row-flex .cell-name-wrap {",
		".child-row-meta {",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing X3g chat row rule %q", want)
		}
	}

	// 2. Approved 11:00 UTC UI text replacements.
	for _, want := range []string{
		`title: "Program unknown"`,
		"The traffic rules overview isn't there yet.",
		"All ${prog} chats on this computer share this cell.",
		"if (c && c.wake_mode === \"auto\") return base;",
		"New messages wait until you ask ${prog} to read them.",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("X3g assets missing approved string: %q", want)
		}
	}
	for _, gone := range []string{
		"Program not advertised",
		"Inspect which AI program plugins are installed and how each receives messages.",
		"Checking installed program plugins…",
		"Traffic matrix isn't available yet.",
		"Every ${prog} chat on this computer will use this cell.",
		"receives mesh messages when it checks its inbox.",
	} {
		if strings.Contains(all, gone) {
			t.Errorf("X3g assets still contain replaced string: %q", gone)
		}
	}
}
