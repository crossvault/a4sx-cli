package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCand8fProgramMoreMenuDisconnectOnlyCursor verifies that openProgramMoreMenu
// exposes "Disconnect from a4sx" (calling DisconnectProgram) only for cursor,
// and does not render a stray separator line when nothing appears below it.
func TestCand8fProgramMoreMenuDisconnectOnlyCursor(t *testing.T) {
	src := appJS(t)

	// Pure-Go guard (runs on Windows/CI even without Node.js).
	menu := jsPart(t, src, "function openProgramMoreMenu(anchorBtn, row) {", "\nfunction appendProgramInstallUpdateActions(")

	const disconnectCall = `addItem("Disconnect from a4sx", () => runProgramAction("DisconnectProgram", row.id), true);`
	const cursorGuard = `if (String(row.id || "") === "cursor") {`
	const sepLine = `menu.appendChild(domEl("div", { class: "prog-menu-sep", role: "separator" }));`

	if count := strings.Count(menu, "DisconnectProgram"); count != 1 {
		t.Fatalf("openProgramMoreMenu must reference DisconnectProgram exactly once, got %d", count)
	}
	discIdx := strings.Index(menu, disconnectCall)
	if discIdx < 0 {
		t.Fatalf("openProgramMoreMenu missing expected cursor Disconnect from a4sx item")
	}
	guardIdx := strings.Index(menu, cursorGuard)
	if guardIdx < 0 || guardIdx > discIdx {
		t.Fatalf("openProgramMoreMenu must guard DisconnectProgram inside %q before the addItem call", cursorGuard)
	}
	afterGuard := menu[guardIdx+len(cursorGuard) : discIdx]
	if strings.Contains(afterGuard, "}") {
		t.Fatalf("cursor guard closes before DisconnectProgram addItem call")
	}

	// Separator must be conditional, never unconditionally appended before guarded items.
	if sepIdx := strings.Index(menu, sepLine); sepIdx >= 0 {
		prefix := menu[strings.LastIndex(menu[:sepIdx], "\n")+1 : sepIdx]
		linesBefore := strings.Split(menu[:sepIdx], "\n")
		prevLine := ""
		if len(linesBefore) >= 2 {
			prevLine = strings.TrimSpace(linesBefore[len(linesBefore)-2])
		}
		if strings.TrimSpace(prefix) == "" && !strings.HasPrefix(prevLine, "if ") {
			t.Fatalf("openProgramMoreMenu unconditionally appends prog-menu-sep separator")
		}
	}

	// Guard every assets/*.js file so DisconnectProgram is not reachable from another menu item.
	files, err := filepath.Glob(filepath.Join("assets", "*.js"))
	if err != nil {
		t.Fatalf("glob assets/*.js: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if base := filepath.Base(f); base != "app.js" && strings.Contains(string(data), "DisconnectProgram") {
			t.Errorf("%s references DisconnectProgram unexpectedly", base)
		}
	}
	for i, line := range strings.Split(src, "\n") {
		if !strings.Contains(line, "DisconnectProgram") {
			continue
		}
		if strings.Contains(line, `addItem("Disconnect from a4sx", () => runProgramAction("DisconnectProgram", row.id), true);`) {
			continue
		}
		if strings.Contains(line, `method === "DisconnectProgram"`) {
			continue
		}
		t.Errorf("assets/app.js:%d unexpectedly references DisconnectProgram: %s", i+1, strings.TrimSpace(line))
	}

	// Behavioral matrix test when Node.js is available.
	runJS(
		t,
		"cand8f_program_menu_test.js",
		"/*DOMEL*/", jsPart(t, src, "function domEl(", "\n}\n")+"\n}\n",
		"/*MENU*/", menu,
	)
}
