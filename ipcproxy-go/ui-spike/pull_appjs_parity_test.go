package main

import (
	"strings"
	"testing"
)

// TestAppJSPullHarnessBadgesWakeAndRestartText executes the real harness, wake-mode,
// and reboot-recovery functions from assets/app.js against the exact Snapshot shapes
// produced by ui-spike/status for all 5 pull-only harnesses (cursor, codex, opencode,
// chatgpt, grok).
func TestAppJSPullHarnessBadgesWakeAndRestartText(t *testing.T) {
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
	_, afterReboot, ok3 := strings.Cut(src, "\nfunction rebootRecoveryLabel(")
	rebootBlock, _, ok4 := strings.Cut(afterReboot, "\nconst MOVE_APP_FIRST")
	if !ok3 || !ok4 {
		t.Fatal("assets/app.js: rebootRecoveryLabel block not found")
	}
	_, afterAgain, ok5 := strings.Cut(src, "\nconst AGAIN_APPS = ")
	againLine, _, ok6 := strings.Cut(afterAgain, "\n")
	if !ok5 || !ok6 {
		t.Fatal("assets/app.js: AGAIN_APPS not found")
	}

	runPageCode(t, `
let live = null;
let accountsSnap = null;
function domEl(tag, attrs, ...children) {
  return { tag, attrs: attrs || {}, children };
}
const HARNESS = `+harnessBlock+`
function rebootRecoveryLabel(`+rebootBlock+`
const AGAIN_APPS = `+againLine+`

const eq = (label, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    console.error(label + ": got " + JSON.stringify(got) + ", want " + JSON.stringify(want));
    process.exit(1);
  }
};

const cases = [
  { harness: "cursor",   kind: "cursor",   icon: "cursor.svg",   tileKey: "cursor",   label: "Cursor" },
  { harness: "codex",    kind: "codex",    icon: "openai.svg",   tileKey: "codex",    label: "Codex" },
  { harness: "opencode", kind: "opencode", icon: "opencode.svg", tileKey: "opencode", label: "OpenCode" },
  { harness: "chatgpt",  kind: "chatgpt",  icon: "openai.svg",   tileKey: "codex",    label: "ChatGPT" },
  { harness: "grok",     kind: "grok",     icon: "grok.svg",     tileKey: "grok",     label: "Grok Build" },
];

for (const tc of cases) {
  const cellName = "work-cell";
  const snap = {
    proxies: { [cellName]: { harness: tc.harness, mcp_attach: true, wake_mode: "pull_only", reachable: true } },
    flows: { [cellName]: { harness: tc.harness, mcp_attach: true, wake_mode: "pull_only", state: "running" } },
    reboot_recovery: { [cellName]: "manual" },
  };
  const byCell = new Map([[cellName, [{ session_id: tc.harness + "-ins_1", cell: cellName, harness: tc.harness }]]]);
  const k = cellHarnessKind(cellName, snap, byCell, new Map());
  eq(tc.harness + ".kind", k, tc.kind);

  const badge = badgeEl(k);
  eq(tc.harness + ".badge.class", badge.attrs.class, "cs-prog-tile badge-icon is-" + tc.tileKey);
  eq(tc.harness + ".badge.title", badge.attrs.title, tc.label);
  eq(tc.harness + ".badge.ariaLabel", badge.attrs["aria-label"], tc.label);
  eq(tc.harness + ".badge.img.tag", badge.children[0] && badge.children[0].tag, "img");
  eq(tc.harness + ".badge.img.src", badge.children[0] && badge.children[0].attrs.src, "/icons/" + tc.icon);
  eq(tc.harness + ".harnessLabel", harnessLabel(k, snap.proxies[cellName].harness), tc.label);

  const wakeMode = snap.proxies[cellName].wake_mode || snap.flows[cellName].wake_mode || wakeModeForKind(k);
  eq(tc.harness + ".wakeMode", wakeMode, "pull_only");
  eq(tc.harness + ".wakeLabel", wakeModeLabel(wakeMode), "Reads when asked");

  const rr = rebootRecoveryLabel({
    harness_kind: k,
    harness_label: harnessLabel(k, snap.proxies[cellName].harness),
    wake_mode: wakeMode,
    reboot_recovery: snap.reboot_recovery[cellName],
  });
  eq(tc.harness + ".rebootRecovery", rr, "Not by itself. Connect it again after a restart.");
  eq(tc.harness + ".againApp", AGAIN_APPS[tc.harness], tc.label);
}
`)
}
