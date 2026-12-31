package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestX3dShowcasePolishContracts(t *testing.T) {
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

	// 1. Single truth for running cell counts
	for _, want := range []string{
		"function isLocalCellRunning(c, s)",
		"cells.filter((c) => isLocalCellRunning(c, s)).length",
		"cells.filter((c) => isLocalCellRunning(c, snap)).length",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing single-truth running count helper usage: %q", want)
		}
	}

	// 2. "Harness" -> "Program" in all visible labels
	for _, want := range []string{
		"<h3>Installed programs</h3>",
		`<th scope="col">Program</th>`,
		`<th scope="col" class="col-harness">Program</th>`,
		`kvRowEl("Program", hLbl)`,
		`kvRowEl("Program", harnessLabel(hk, s.harness || s.entrypoint))`,
	} {
		if !strings.Contains(html+"\n"+js, want) {
			t.Errorf("assets missing plain 'Program' label: %q", want)
		}
	}
	for _, gone := range []string{
		"<h3>Installed harnesses</h3>",
		"<th>Harness</th>",
		`<th class="col-harness">Harness</th>`,
		`kvRowEl("Harness",`,
		"Checking installed harness plugins…",
	} {
		if strings.Contains(html+"\n"+js, gone) {
			t.Errorf("assets still contain technical 'Harness' label: %q", gone)
		}
	}

	// 3. No "Weekly limit n/a" anywhere in UI assets
	if strings.Contains(js, "Weekly limit n/a") {
		t.Errorf("app.js must omit unknown weekly limits instead of rendering 'Weekly limit n/a'")
	}

	// 4. Add-a-chat: no terminal command in UI copy, single "Set up" button, single-chat ChatGPT copy
	for _, gone := range []string{
		"a4sx plugin install claude-code",
		"Install the Claude Code plugin first",
	} {
		if strings.Contains(js, gone) {
			t.Errorf("app.js still contains CLI setup copy: %q", gone)
		}
	}
	for _, want := range []string{
		`text: "Set up"`,
		"Set up Claude Code once so this chat can receive messages, then reopen the chat.",
		"This chat gets its own cell. New messages wait here until you ask it to read them.",
		"This chat gets its own cell.",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing X3d Add-a-chat contract string: %q", want)
		}
	}

	// 5. Home KPI reduction (expert KPIs live on Traffic view, not Home)
	cardsStart := strings.Index(js, "function renderCards()")
	if cardsStart < 0 {
		t.Fatal("app.js missing renderCards()")
	}
	cardsBlock := js[cardsStart:]
	if end := strings.Index(cardsBlock, "\n}"); end > 0 {
		cardsBlock = cardsBlock[:end]
	}
	for _, gone := range []string{`"Links up"`, `"In / min"`, `"Out / min"`, `"Relay today"`} {
		if strings.Contains(cardsBlock, gone) {
			t.Errorf("Home renderCards() must not show expert KPI %s (belongs on Traffic view)", gone)
		}
	}
	for _, want := range []string{`"Cells running"`, `"Waiting for you"`, `"Meshes"`} {
		if !strings.Contains(cardsBlock, want) {
			t.Errorf("Home renderCards() missing person-friendly KPI %s", want)
		}
	}
	if !strings.Contains(js, "`${relay} relay · ${(l.links || []).length - relay} direct`") {
		t.Errorf("Traffic view missing relay · direct breakdown")
	}

	// 6. Table columns have enough width to avoid clipping Activity and State pills at 1240x800
	for _, want := range []string{
		"#home-table th.col-activity,\n#home-table td.act {\n  width: 1%;\n  min-width: 72px;",
		"#home-table th.col-state,\n#home-table td.col-state {\n  width: 1%;\n  min-width: 84px;",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing widened column rule: %q", want)
		}
	}
}
