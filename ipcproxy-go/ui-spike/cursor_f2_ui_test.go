package main

import (
	"strings"
	"testing"
)

// TestAppJSCursorF2HonestPullOnlyNoBrokenWakeToggle verifies Streamline F2 for Cursor:
//  1. Cursor is pull-only ("Reads when asked") and NEVER exposes a broken wake toggle in the Inspector.
//  2. cursorAppOnlyNotice ALWAYS returns the honest pull-only sentence for Cursor
//     (even if agent_cli_found is true, since Cursor IDE chats do not wake).
func TestAppJSCursorF2HonestPullOnlyNoBrokenWakeToggle(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")

	_, afterCursorFn, ok0 := strings.Cut(src, "\nfunction cursorAppOnlyNotice(")
	cursorFnBody, _, ok0b := strings.Cut(afterCursorFn, "\nfunction detectedChatPrograms(")
	if !ok0 || !ok0b {
		t.Fatal("assets/app.js: cursorAppOnlyNotice not found")
	}

	_, afterHarness, ok1 := strings.Cut(src, "\nconst HARNESS = ")
	harnessBlock, _, ok2 := strings.Cut(afterHarness, "\n// SVG circular quota rings")
	if !ok1 || !ok2 {
		t.Fatal("assets/app.js: HARNESS block not found")
	}

	_, afterWakeKinds, ok3 := strings.Cut(src, "\nconst WAKE_SUPPORTED_KINDS = ")
	wakeKindsLine, _, ok4 := strings.Cut(afterWakeKinds, "\n")
	if !ok3 || !ok4 {
		t.Fatal("assets/app.js: WAKE_SUPPORTED_KINDS not found")
	}

	runPageCode(t, `
let hostSetupState = { harnesses: [{ id: "cursor", agent_cli_found: true }] };
let snap = null;

function cursorAppOnlyNotice(`+cursorFnBody+`
const HARNESS = `+harnessBlock+`
const WAKE_SUPPORTED_KINDS = `+wakeKindsLine+`

const eq = (label, got, want) => {
  if (got !== want) throw new Error(label + ": got " + JSON.stringify(got) + ", want " + JSON.stringify(want));
};

eq("wakeModeForKind(cursor)", wakeModeForKind("cursor"), "pull_only");
eq("wakeModeLabel(pull_only)", wakeModeLabel("pull_only"), "Reads when asked");
eq("WAKE_SUPPORTED_KINDS.has(cursor)", WAKE_SUPPORTED_KINDS.has("cursor"), false);
eq("WAKE_SUPPORTED_KINDS.has(codex)", WAKE_SUPPORTED_KINDS.has("codex"), true);
eq("WAKE_SUPPORTED_KINDS.has(grok)", WAKE_SUPPORTED_KINDS.has("grok"), true);
eq("WAKE_SUPPORTED_KINDS.has(opencode)", WAKE_SUPPORTED_KINDS.has("opencode"), true);
eq(
  "cursorAppOnlyNotice always honest even with agent_cli_found",
  cursorAppOnlyNotice("cursor", "Cursor"),
  "New messages wait here until you ask Cursor to read them."
);
eq("cursorAppOnlyNotice non-cursor empty", cursorAppOnlyNotice("codex", "Codex"), "");
`)
}
