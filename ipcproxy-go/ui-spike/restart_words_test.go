package main

import (
	"strings"
	"testing"
)

// What a cell's details say about a restart: a4sx opens no chat, and a ChatGPT or Codex cell isn't connected again.
func TestRestartWordsPromiseNoMoreThanHappens(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\nfunction rebootRecoveryLabel(cell) {")
	body, _, ok2 := strings.Cut(rest, "\n}\n")
	if !ok || !ok2 {
		t.Fatal("assets/app.js: rebootRecoveryLabel wasn't found")
	}
	runPageCode(t, `
function rebootRecoveryLabel(cell) {`+body+`
}
const chat = "Only once you open its chat again.", again = "Not by itself. Connect it again after a restart.";
const off = "No (turned off for this computer)", stopped = "No (you stopped it)", unknown = "Unknown (couldn't read the setting)";
for (const [kind, label, state, want] of [
  ["claude", "Claude Code", "yes", chat], ["agy", "Antigravity", "yes", chat], ["unknown", "—", "yes", chat],
  ["claude", "Claude Code", "watchdog_off", off], ["claude", "Claude Code", "stopped_by_user", stopped],
  ["claude", "Claude Code", "unknown", unknown], ["claude", "Claude Code", "", unknown],
  ["codex", "Codex", "yes", again], ["codex", "Codex", "watchdog_off", again], ["codex", "Codex", "stopped_by_user", stopped],
  ["chatgpt", "ChatGPT", "yes", again], ["chatgpt", "ChatGPT", "manual", again], ["chatgpt", "ChatGPT", "stopped_by_user", stopped],
  ["opencode", "OpenCode", "yes", again], ["opencode", "OpenCode", "stopped_by_user", stopped],
  ["cursor", "Cursor", "yes", again], ["cursor", "Cursor", "stopped_by_user", stopped],
  ["grok", "Grok Build", "yes", again], ["grok", "Grok Build", "stopped_by_user", stopped],
  ["unknown", "ChatGPT Desktop", "yes", again],
]) {
  const got = rebootRecoveryLabel({ harness_kind: kind, harness_label: label, reboot_recovery: state });
  if (got !== want) { console.log(kind, label, state, got); process.exit(1); }
}
if (rebootRecoveryLabel({ harness_kind: "unknown", harness_label: "—", wake_mode: "pull_only", reboot_recovery: "yes" }) !== again) {
  console.log("pull_only wake_mode failed");
  process.exit(1);
}
`)
}
