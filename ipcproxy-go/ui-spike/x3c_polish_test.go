package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestX3cOwnerPolishContracts(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	// 1. Safe DOM child insertion in inspector (prevents literal "null" text nodes)
	for _, want := range []string{
		"function setChildren(el, ...children)",
		"setChildren(el,",
		`id="setting-theme"`,
		`id="home-first-cell-card"`,
		`id="ccell-no-mesh-box"`,
		`id="first-message-tip"`,
		`id="mesh-btn-add-chat"`,
		"Email (optional)",
		"Open to load its cells.",
		"No supported programs found on this computer yet.",
		"The traffic rules overview isn't there yet.",
		"Invite created. Open this mesh on the website to copy its link.",
		"New messages wait here until you ask Cursor to read them.",
		"Each person's cells can message each other. Cells of different people can't, until an admin allows it.",
		"Every cell can message every other cell, including other people's. A browser cell only reaches its own person's cells.",
		"No cell can message another until an admin allows it.",
	} {
		if !strings.Contains(html+"\n"+js, want) {
			t.Errorf("X3c assets missing required contract string: %q", want)
		}
	}

	// 2. Ensure old hardcoded strings and raw prompt copy are gone
	for _, gone := range []string{
		"Bound email (optional)",
		"No open Claude Code or Antigravity chats found right now.",
		"Select a mesh or enter a valid mesh ID (msh_...).",
	} {
		if strings.Contains(html+"\n"+js, gone) {
			t.Errorf("X3c assets still contain removed copy: %q", gone)
		}
	}

	// 3. Ensure duplicate updateFirstCellProgramsText was removed
	if n := strings.Count(js, "function updateFirstCellProgramsText()"); n != 1 {
		t.Errorf("expected exactly 1 updateFirstCellProgramsText definition, got %d", n)
	}
}
