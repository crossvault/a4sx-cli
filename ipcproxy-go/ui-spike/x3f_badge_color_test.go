package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestX3fOneColorPerProgram(t *testing.T) {
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)

	harnessBlock := jsPart(t, js, "const HARNESS = {", "};")
	for _, want := range []string{
		`"claude": ["C", "#d97757", "Claude Code"],`,
		`"claude-vscode": ["C", "#d97757", "Claude Code (VS Code)"],`,
		`"chatgpt": ["Cg", "#10a37f", "ChatGPT"],`,
		`"codex": ["Cx", "#10a37f", "Codex"],`,
		`"grok": ["G", "#71717a", "Grok Build"],`,
		`"cursor": ["Cu", "#8b5cf6", "Cursor"],`,
		`"agy": ["A", "#3b82f6", "Antigravity"],`,
		`"opencode": ["O", "#14b8a6", "OpenCode"],`,
	} {
		if !strings.Contains(harnessBlock, want) {
			t.Errorf("HARNESS missing consistent program color entry: %s", want)
		}
	}
	for _, gone := range []string{"#2f80ed", "#059669"} {
		if strings.Contains(harnessBlock, gone) {
			t.Errorf("HARNESS still contains split program color %s", gone)
		}
	}

	addChatColorFn := jsPart(t, js, "function addChatBadgeColor(", "\n}")
	for _, want := range []string{
		`case "CC": return "#e08a5b";`,
		`case "CG": return "#74c7b8";`,
		`case "CX": return "#74c7b8";`,
	} {
		if !strings.Contains(addChatColorFn, want) {
			t.Errorf("addChatBadgeColor missing consistent color rule: %s", want)
		}
	}
}
