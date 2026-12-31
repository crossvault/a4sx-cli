package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCand3MissingFieldsSafeDefaults(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(raw)

	// 1. Discover visibility: missing -> "—" (never silently "private").
	if strings.Contains(js, `const vis = dm.visibility || "private";`) {
		t.Error(`assets/app.js still defaults missing dm.visibility to "private"`)
	}
	if !strings.Contains(js, `const vis = dm.visibility || "—";`) {
		t.Error(`assets/app.js must default missing dm.visibility to "—"`)
	}

	// 2. Mesh policy missing document AND grants/deny/blocks -> unavailable state, counts "—", controls off.
	//    Empty arrays [] still show "No active grants yet." / "No blocked pairs." and count "0".
	wantPolicy := []string{
		"const hasPolicyLists = !!(",
		`(data.document && typeof data.document === "object") ||`,
		`(data.policy && typeof data.policy === "object") ||`,
		`Array.isArray(data.grants) ||`,
		`Array.isArray(data.deny) ||`,
		`Array.isArray(data.blocks)`,
		`if (!hasPolicyLists) {`,
		`$("#grants-count").textContent = "—";`,
		`$("#blocks-count").textContent = "—";`,
		`if ($("#rule-apply")) $("#rule-apply").disabled = true;`,
		`text: "Traffic rules are unavailable right now."`,
		`text: "No active grants yet."`,
		`text: "No blocked pairs."`,
		`if ($("#rule-apply")) $("#rule-apply").disabled = rulesBusy;`,
	}
	for _, sub := range wantPolicy {
		if !strings.Contains(js, sub) {
			t.Errorf("assets/app.js missing mesh policy fallback snippet: %s", sub)
		}
	}

	// 3. Windows shared ChatGPT/Codex config sentence shown for both chatgpt and codex
	//    in both setup (install) and remove (uninstall) confirm dialogs.
	wantShared := []string{
		"function isSharedChatGPTCodexOnWindows(harness, opts) {",
		`if (opts && opts.sharedWithCodex) return true;`,
		`return osKey === "windows" && (id === "chatgpt" || id === "codex");`,
		`const sharedWithCodex = isSharedChatGPTCodexOnWindows(id, opts);`,
		"ChatGPT and Codex use the same settings on Windows, so this sets up both.",
		"ChatGPT and Codex use the same settings on Windows, so this removes the plugin from both.",
	}
	for _, sub := range wantShared {
		if !strings.Contains(js, sub) {
			t.Errorf("assets/app.js missing shared ChatGPT/Codex snippet: %s", sub)
		}
	}
}
