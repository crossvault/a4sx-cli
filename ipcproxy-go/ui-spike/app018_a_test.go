package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApp018A_ChatDetailBackupControlsGated(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	src := string(raw)

	start := strings.Index(src, "function renderChatDetail(")
	if start < 0 {
		t.Fatalf("renderChatDetail not found in sidebar.js")
	}
	end := strings.Index(src[start:], "\n  panel.replaceChildren(content);")
	if end < 0 {
		end = strings.Index(src[start:], "panel.replaceChildren(content);")
	}
	if end < 0 {
		t.Fatalf("end of renderChatDetail not found")
	}
	body := src[start : start+end]

	checks := []struct {
		label  string
		needle string
	}{
		{"switch local var", "const savedBackupOn = window.SAVED_BACKUP_UI_ENABLED === true;"},
		{"save now gated", "if (!chat.archived && savedBackupOn)"},
		{"save keeps full file gated", "savedBackupOn\n            ? \"In-chat search searches the loaded part only. Save keeps the full file.\"\n            : \"In-chat search searches the loaded part only.\""},
		{"backup block gated", "let backupBlock = null;\n    if (savedBackupOn)"},
	}
	for _, c := range checks {
		if !strings.Contains(body, c.needle) {
			t.Errorf("%s: expected renderChatDetail to contain %q", c.label, c.needle)
		}
	}
	if !strings.Contains(body, "Save now") || !strings.Contains(body, "Saved chats") || !strings.Contains(body, "Bring back a version") {
		t.Errorf("expected gated controls to still exist when savedBackupOn is true")
	}
}
