package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readFeedback15Asset(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("assets", name))
	if err != nil {
		t.Fatalf("read assets/%s: %v", name, err)
	}
	return string(b)
}

func TestFeedback15Wizard_StaticContracts(t *testing.T) {
	appJS := readFeedback15Asset(t, "app.js")
	sidebarJS := readFeedback15Asset(t, "sidebar.js")
	appCSS := readFeedback15Asset(t, "app.css")

	// sidebar.js must pass full chat identity in a4sx-add-chat detail.
	for _, want := range []string{
		`window.dispatchEvent(new CustomEvent("a4sx-add-chat"`,
		`session_id: res.session_id || chat.session_id || ""`,
		`program: targetProgram || chat.harness || chat.program || ""`,
		`id: chat.id || ""`,
		`title: chat.title || ""`,
		`folder: chat.folder || ""`,
		`live: !!chat.live`,
	} {
		if !strings.Contains(sidebarJS, want) {
			t.Errorf("sidebar.js missing %q", want)
		}
	}

	// Scenario 1: Open chat auto-advances to Step 2 with "Your chat" + "Change".
	for _, want := range []string{
		`let autoAdvanceToStep2 = hasPreferredChat;`,
		`const tryAutoAdvanceToStep2 = () =>`,
		`id: "wizard-step2-your-chat"`,
		`text: "Your chat"`,
		`id: "wizard-change-chat", text: "Change"`,
		`if (autoAdvanceToStep2 && tryAutoAdvanceToStep2()) return;`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing Scenario 1 contract %q", want)
		}
	}

	// Scenario 2: Closed chat shows "Your chat" card with "Not open right now",
	// calls SidebarResumeChatInPlace(preferChat.id), never preselects other open chats,
	// and keeps Next disabled.
	for _, want := range []string{
		`id: "wizard-your-chat"`,
		`text: "Not open right now"`,
		`id: "wizard-open-your-chat"`,
		`text: ` + "`Open in ${prefProgName}`",
		`call("SidebarResumeChatInPlace", preferChat.id)`,
		`// Never preselect another chat when a specific chat was requested.`,
		`selectedChat = null;`,
		`nextBtn.disabled = !(selectedChatMode === "new" && prog.supportsNewChat) && !selectedChat;`,
		`text: "Other open chats"`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing Scenario 2 contract %q", want)
		}
	}

	// Must NOT call old SidebarOpenPlain from wizard button.
	if strings.Contains(appJS, `call("SidebarOpenPlain"`) {
		t.Errorf("app.js must call SidebarResumeChatInPlace, not SidebarOpenPlain")
	}

	// Scenario 3: Folder is displayed on Step 1 "Your chat" card and Step 2 summary.
	for _, want := range []string{
		`const prefFolder = String((preferChat && preferChat.folder) || (matchedPref && matchedPref.cwd) || "").trim();`,
		`if (prefFolder) metaParts.push(prefFolder);`,
		`const step2ChatFolder = String((chat && (chat.cwd || chat.folder)) || (preferChat && preferChat.folder) || "").trim();`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing Scenario 3 contract %q", want)
		}
	}

	// Scenario 4: Match strictly by exact session_id (and harness when known), NEVER by title.
	startIdx := strings.Index(appJS, "const wizardMatchPreferredChat = (list) => {")
	if startIdx < 0 {
		t.Fatalf("app.js missing wizardMatchPreferredChat")
	}
	endIdx := strings.Index(appJS[startIdx:], "};\n")
	if endIdx < 0 {
		t.Fatalf("app.js wizardMatchPreferredChat block not terminated")
	}
	matchBlock := appJS[startIdx : startIdx+endIdx]
	if !strings.Contains(matchBlock, `String(c.session_id || "").trim() !== prefSessionID`) {
		t.Errorf("wizardMatchPreferredChat must match exact session_id")
	}
	if !strings.Contains(matchBlock, `!wizardHarnessMatches(c.harness, resolvedPrefProgID)`) {
		t.Errorf("wizardMatchPreferredChat must check harness when known")
	}
	if strings.Contains(matchBlock, ".title") {
		t.Errorf("wizardMatchPreferredChat must never match by title")
	}

	// Scenario 5: Not found state shows "Not found", leaves nothing selected, Next disabled.
	for _, want := range []string{
		`text: "Not found"`,
		`statusNote = "This chat wasn't found among open chats.";`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing Scenario 5 contract %q", want)
		}
	}

	// Scenario 6: Active 1.0.7 programs present in WIZARD_PROGRAMS and resolved via resolveWizardProgramID.
	wizStart := strings.Index(appJS, "const WIZARD_PROGRAMS = [")
	if wizStart < 0 {
		t.Fatalf("app.js missing WIZARD_PROGRAMS")
	}
	wizEnd := strings.Index(appJS[wizStart:], "];")
	if wizEnd < 0 {
		t.Fatalf("app.js WIZARD_PROGRAMS block not terminated")
	}
	wizBlock := appJS[wizStart : wizStart+wizEnd]
	for _, progID := range []string{
		`id: "claude-code"`,
		`id: "antigravity"`,
		`id: "cursor"`,
	} {
		if !strings.Contains(wizBlock, progID) {
			t.Errorf("app.js WIZARD_PROGRAMS missing %s", progID)
		}
	}
	if !strings.Contains(appJS, `const resolveWizardProgramID = (raw) => {`) {
		t.Errorf("app.js missing resolveWizardProgramID")
	}

	// CSS styles for Feedback 15 wizard cards.
	for _, sel := range []string{".wizard-pill.off", "#wizard-your-chat", "#wizard-step2-your-chat"} {
		if !strings.Contains(appCSS, sel) {
			t.Errorf("app.css missing selector %s", sel)
		}
	}
}
