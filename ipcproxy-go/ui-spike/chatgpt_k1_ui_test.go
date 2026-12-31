package main

import (
	"strings"
	"testing"
)

// TestAppJSChatGPTK1HonestPullOnlyAndSetupHint verifies the real assets/app.js
// functions for K1 ("ChatGPT for everybody"):
//  1. ChatGPT is pull-only ("Reads when asked") and NEVER exposes a broken wake toggle.
//  2. "+ Add a chat" copy for chatgpt-codex honestly states one chat = one cell and pull-only.
//  3. When a user adds a ChatGPT chat before setting up the plugin (mcp_config_installed === false),
//     finishAddChatAdded surfaces a clear setup hint pointing to Settings -> Check plugins.
//  4. Plugin setup/removal confirm copy and post-install hint work cleanly for ChatGPT
//     (including the Windows shared-with-Codex notice).
func TestAppJSChatGPTK1HonestPullOnlyAndSetupHint(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")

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

	_, afterWakeAsk, ok5 := strings.Cut(src, "\nconst WAKE_ASK_PROGRAMS = ")
	wakeAskBlock, _, ok6 := strings.Cut(afterWakeAsk, "\nfunction createWakeAskComponent(")
	if !ok5 || !ok6 {
		t.Fatal("assets/app.js: WAKE_ASK_PROGRAMS block not found")
	}

	_, afterNoteText, ok7 := strings.Cut(src, "\nfunction addChatNoteText(")
	addChatBlock, _, ok8 := strings.Cut(afterNoteText, "\nfunction addChatWaitingHint(")
	if !ok7 || !ok8 {
		t.Fatal("assets/app.js: addChatNoteText..finishAddChatAdded block not found")
	}

	_, afterPlug, ok9 := strings.Cut(src, "\n// plugin mutators confirm: begin\n")
	plugBlock, _, ok10 := strings.Cut(afterPlug, "\n// plugin mutators confirm: end")
	if !ok9 || !ok10 {
		t.Fatal("assets/app.js: plugin mutators confirm block not found")
	}

	runPageCode(t, `
const CELL_WAKING_UI_ENABLED = false;
const layout4Enabled = () => false;
let live = null;
let snap = null;
let info = { os: "windows" };
let accountsSnap = null;
let addChatAdded = new Set();
let addChatApproveSeq = 0;
let addChatApproveState = null;
function loadSnap() {}
function call() { return Promise.resolve({ ok: true }); }
function showToast() {}
function cursorAppOnlyNotice() { return ""; }
function domEl(tag, attrs, ...children) {
  return { tag, attrs: attrs || {}, children };
}
const els = {
  "#addchat-approve-wrap": { hidden: false },
  "#addchat-done": { hidden: true },
  "#addchat-done-msg": { textContent: "" },
  "#addchat-done-try": { textContent: "", hidden: true },
};
function $(sel) { return els[sel] || null; }

const HARNESS = `+harnessBlock+`
const WAKE_SUPPORTED_KINDS = `+wakeKindsLine+`
const WAKE_ASK_PROGRAMS = `+wakeAskBlock+`
function addChatNoteText(`+addChatBlock+`
`+plugBlock+`

const eq = (label, got, want) => {
  if (got !== want) throw new Error(label + ": got " + JSON.stringify(got) + ", want " + JSON.stringify(want));
};

// 1. Honest pull-only, no wake toggle
eq("wakeModeForKind(chatgpt)", wakeModeForKind("chatgpt"), "pull_only");
eq("wakeModeLabel(pull_only)", wakeModeLabel("pull_only"), "Reads when asked");
eq("WAKE_SUPPORTED_KINDS.has(chatgpt)", WAKE_SUPPORTED_KINDS.has("chatgpt"), false);
eq("wakeAskProgramSpec(chatgpt)", wakeAskProgramSpec("chatgpt"), null);
eq("wakeAskProgramSpec(chatgpt-codex)", wakeAskProgramSpec("chatgpt-codex"), null);

// 2. + Add a chat honest copy
eq(
  "addChatNoteText(chatgpt-codex)",
  addChatNoteText({ harness: "chatgpt-codex", program: "ChatGPT or Codex", note_code: "pull_inbox_mode" }),
  "This chat gets its own cell. New messages wait here until you ask it to read them."
);
eq(
  "addChatDoneMessage(chatgpt-codex)",
  addChatDoneMessage("my-chat", { harness: "chatgpt-codex" }, { note_code: "pull_inbox_mode" }),
  "“my-chat” is in your mesh. This chat gets its own cell."
);

// 3. finishAddChatAdded surfaces setup hint when mcp_config_installed === false
finishAddChatAdded(
  "k1",
  { textContent: "", classList: { remove() {}, add() {} }, disabled: false },
  { disabled: false },
  "msh_1",
  "my-chat",
  { harness: "chatgpt-codex", program: "ChatGPT or Codex", note_code: "pull_inbox_mode" },
  { ok: true, note_code: "pull_inbox_mode", mcp_config_installed: false },
  null
);
eq(
  "doneTry when mcp_config_installed=false",
  els["#addchat-done-try"].textContent,
  "Set up ChatGPT in Settings › Programs, then open a new chat."
);

// 4. Plugin confirm copy & post-install hint
const instCopy = pluginConfirmCopy("install", "chatgpt", { sharedWithCodex: true });
eq("install title", instCopy.title, "Set up ChatGPT?");
if (!instCopy.body.includes("A copy of the settings file is kept.")) {
  throw new Error("install body missing backup note: " + instCopy.body);
}
if (!instCopy.body.includes("ChatGPT and Codex use the same settings on Windows")) {
  throw new Error("install body missing Windows shared note: " + instCopy.body);
}
const rmCopy = pluginConfirmCopy("uninstall", "chatgpt", { sharedWithCodex: true });
eq("uninstall title", rmCopy.title, "Remove the a4sx plugin from ChatGPT?");
if (!rmCopy.body.includes("removes the plugin from both")) {
  throw new Error("uninstall body missing Windows shared note: " + rmCopy.body);
}
eq("pluginPostInstallHint(chatgpt)", pluginPostInstallHint("chatgpt"), "Open a new chat in ChatGPT to use it.");
`)
}
