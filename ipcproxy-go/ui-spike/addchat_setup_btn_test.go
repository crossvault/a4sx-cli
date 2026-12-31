package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestAddChatSetupButtonContractAndPress verifies that the "Set up" button inside
// "+ Add a chat" calls pluginConfirmCopy("install", harness) instead of the removed
// pluginMutateCopy, names the real program in confirm/done/error copy, keeps
// #modal-confirm stacked in front of #modal-add-chat, restores focus on Cancel, and
// (when Node.js is available) presses the button end-to-end.
func TestAddChatSetupButtonContractAndPress(t *testing.T) {
	src := appJS(t)
	cssBytes, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	css := strings.ReplaceAll(string(cssBytes), "\r\n", "\n")

	// 1. CSS stacking: #modal-confirm must sit strictly above .modal-backdrop and below .toasts.
	zOf := func(selector string) int {
		re := regexp.MustCompile(regexp.QuoteMeta(selector) + `\s*\{[^}]*\bz-index:\s*(\d+)`)
		m := re.FindStringSubmatch(css)
		if m == nil {
			t.Fatalf("app.css missing z-index for %s", selector)
		}
		v, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("invalid z-index for %s: %v", selector, err)
		}
		return v
	}
	backdropZ := zOf(".modal-backdrop")
	confirmZ := zOf("#modal-confirm")
	toastsZ := zOf(".toasts")
	if !(confirmZ > backdropZ && confirmZ < toastsZ) {
		t.Fatalf("#modal-confirm z-index=%d must sit between .modal-backdrop (%d) and .toasts (%d)", confirmZ, backdropZ, toastsZ)
	}

	// 2. MODAL_STACK ordering: modal-confirm must precede modal-add-chat.
	stackBlock := jsPart(t, src, "const MODAL_STACK = [", "];")
	ci := strings.Index(stackBlock, `"modal-confirm"`)
	ai := strings.Index(stackBlock, `"modal-add-chat"`)
	if ci < 0 || ai < 0 || ci >= ai {
		t.Fatalf("MODAL_STACK must list modal-confirm before modal-add-chat: %s", stackBlock)
	}

	// 3. Handler wiring: real program name, pluginConfirmCopy, no hardcoded "Claude Code".
	handler := jsPart(t, src, "async function handleSetupOpenChatProgram(", "\n}\n") + "\n}\n"
	for _, want := range []string{
		`pluginConfirmCopy("install", harness)`,
		`PLUGIN_PROGRAMS[harness] || (chat && chat.program) || harness`,
		"`${program} is set up. Reopen this chat once so it can receive messages.`",
		"`Could not set up ${program} right now.`",
		"`One-time ${program} setup isn't turned on in this build yet.",
	} {
		if !strings.Contains(handler, want) {
			t.Errorf("handleSetupOpenChatProgram missing %q", want)
		}
	}
	for _, gone := range []string{
		`pluginMutateCopy`,
		`"Claude Code is set up`,
		`"Could not set up Claude Code`,
		`"One-time Claude Code setup`,
		`confirmClass:`,
	} {
		if strings.Contains(handler, gone) {
			t.Errorf("handleSetupOpenChatProgram must not contain %q", gone)
		}
	}

	// 4. Press-button behavioral test (runs under Node.js when available; required in CI).
	programsBlock := jsPart(t, src, "// plugin mutators confirm: begin", "// plugin mutators confirm: end")
	modalBlock := jsPart(t, src, "function openConfirmModal(", "\n};\n") + "\n};\n"
	renderBlock := jsPart(t, src, "function renderAddChatList(", "\n}\n\nasync function loadAddChatList(") + "\n}\n"
	runJS(t, "addchat_setup_btn_test.js",
		"/*PROGRAMS*/", programsBlock,
		"/*MODAL*/", modalBlock,
		"/*RENDER*/", renderBlock,
		"/*HANDLER*/", handler,
	)
}
