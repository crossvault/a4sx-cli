package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestWakeAskUIVerbatimCopyAndDefaults(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	html := string(htmlBytes)
	css := string(cssBytes)

	// Verbatim approved copy from "Where the person is asked" spec.
	for _, want := range []string{
		`toggleLabel: "New messages start this chat by themselves"`,
		`planSentence: "New messages from other cells can start work in this chat by themselves. That uses your {program} plan or credit. You can turn this off at any time in the cell's settings."`,
		`readChoice: "Let {program} read mesh messages without asking you."`,
		`sendChoice: "Let {program} answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them, even while nobody is here."`,
		`nothingElse: "Nothing else changes."`,
		`existingPromptLine: "New messages can start this chat by themselves."`,
		`existingTurnOnBtn: "Turn on"`,
		`existingNoThanksBtn: "No thanks"`,
		`warningInfoKey: "opencode_auto_wake_warning",`,
		`info[spec.warningInfoKey]`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing verbatim wake-ask string: %s", want)
		}
	}

	// Reusable per-program table: opencode active first, clean slots for grok/codex/cursor,
	// ALL unticked & unreviewed by default across every OS.
	start := strings.Index(js, "const WAKE_ASK_PROGRAMS = {")
	if start < 0 {
		t.Fatal("app.js missing WAKE_ASK_PROGRAMS table")
	}
	table := js[start:]
	if end := strings.Index(table, "\n};"); end > 0 {
		table = table[:end+3]
	}
	for _, prog := range []string{"opencode:", "grok:", "codex:", "cursor:"} {
		if !strings.Contains(table, prog) {
			t.Errorf("WAKE_ASK_PROGRAMS missing slot %s", prog)
		}
	}
	if strings.Contains(table, "defaultChecked: true") {
		t.Errorf("WAKE_ASK_PROGRAMS must keep defaultChecked: false until reviewed & verified on OS")
	}
	if strings.Contains(table, "reviewed: true") {
		t.Errorf("WAKE_ASK_PROGRAMS must keep reviewed: false until somebody has reviewed the part")
	}
	if strings.Contains(table, "windows: true") || strings.Contains(table, "linux: true") || strings.Contains(table, "darwin: true") || strings.Contains(table, "macos: true") {
		t.Errorf("WAKE_ASK_PROGRAMS must keep all defaultCheckedByOS entries false")
	}
	for _, want := range []string{
		`if (k === "open-code") return WAKE_ASK_PROGRAMS.opencode;`,
		`if (k === "grok-build" || k.startsWith("grok-")) return WAKE_ASK_PROGRAMS.grok;`,
		`if (k === "codex-cli" || k === "codex-desktop" || k.startsWith("codex-")) return WAKE_ASK_PROGRAMS.codex;`,
		`if (k === "cursor-ide" || k.startsWith("cursor-")) return WAKE_ASK_PROGRAMS.cursor;`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js wakeAskProgramSpec missing alias mapping: %s", want)
		}
	}
	if strings.Count(table, "active: true") != 1 {
		t.Errorf("expected only opencode active first in WAKE_ASK_PROGRAMS, got:\n%s", table)
	}

	// Send checkbox must NEVER be pre-checked in createWakeAskComponent.
	sendIdx := strings.Index(js, `class: "wake-ask-send"`)
	if sendIdx < 0 {
		t.Fatal("app.js missing wake-ask-send checkbox")
	}
	sendSnippet := js[sendIdx : sendIdx+120]
	if strings.Contains(sendSnippet, "checked:") {
		t.Errorf("wake-ask-send checkbox must NEVER be ticked at first: %s", sendSnippet)
	}

	// Same-dialog integration in "+ New cell" and "+ Add a chat", plus existing-cell "Turn on" modal.
	for _, want := range []string{
		`id="ccell-program-select"`,
		`id="ccell-wake-ask"`,
		`id="modal-wake-ask"`,
		`id="wake-ask-body"`,
		`id="wake-ask-cancel"`,
		`id="wake-ask-confirm"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %s", want)
		}
	}
	for _, want := range []string{
		`"modal-wake-ask"`,
		`if ($("#modal-wake-ask") && !$("#modal-wake-ask").hidden) { closeWakeAskModal(); return; }`,
		`call("DismissCellWakePrompt",`,
		`wakePromptDismissedLocal`,
		`addChatWakeWidgets`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %s", want)
		}
	}

	// Ensure CSS classes exist for wake-ask box and existing-cell quiet line.
	for _, want := range []string{".wake-ask-box", ".wake-ask-warning", ".wake-ask-choices", ".cell-wake-prompt"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %s", want)
		}
	}

	// UI.Info must expose OS so WAKE_ASK_PROGRAMS OS gating works cleanly,
	// and OpenCode's verbatim warning must come from the single Go source of truth.
	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	if got := ui.Info()["os"]; got != runtime.GOOS {
		t.Fatalf("UI.Info()[os] = %v, want %q", got, runtime.GOOS)
	}
	const wantOpenCodeWarn = "OpenCode can read and write files, run commands and open web pages without asking you. A message from another cell can start that, even while nobody is here."
	if cli.OpenCodeAutoWakeWarningText != wantOpenCodeWarn {
		t.Fatalf("cli.OpenCodeAutoWakeWarningText = %q, want %q", cli.OpenCodeAutoWakeWarningText, wantOpenCodeWarn)
	}
	if got := ui.Info()["opencode_auto_wake_warning"]; got != wantOpenCodeWarn {
		t.Fatalf("UI.Info()[opencode_auto_wake_warning] = %v, want %q", got, wantOpenCodeWarn)
	}
}

func TestWakeAskConsentCheckboxesGateEnable(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)

	// readWithoutAsking and sendWithoutAsking must actively gate enabling auto-wake
	// across all 3 callers (existing-cell Turn on modal, + New cell, + Add a chat).
	for _, want := range []string{
		`const consented = enabled && readWithoutAsking && sendWithoutAsking;`,
		`confirmBtn.disabled = !(choice && choice.consented === true);`,
		`if (!choice || choice.consented !== true)`,
		`if (CELL_WAKING_UI_ENABLED && preWakeChoice && preWakeChoice.enabled === true && preWakeChoice.consented !== true)`,
		`if (CELL_WAKING_UI_ENABLED && wakeChoice && wakeChoice.consented === true)`,
		`if (CELL_WAKING_UI_ENABLED && wakeChoice && wakeChoice.enabled === true && wakeChoice.consented !== true)`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing wake consent gating snippet: %s", want)
		}
	}
	// None of the callers should blindly call SetCellAutoWake(..., "on") on wakeChoice.enabled alone.
	if strings.Contains(js, `if (wakeChoice && wakeChoice.enabled === true)`) {
		t.Errorf("app.js still enables auto-wake on wakeChoice.enabled without checking wakeChoice.consented")
	}
}
