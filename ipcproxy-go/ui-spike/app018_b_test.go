package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApp018B_CellContextMenuAndPreventDefault(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	src := string(raw)

	checks := []struct {
		label  string
		needle string
	}{
		{"cell row ctxKind", "ctxKind: kind,"},
		{"cell row ctxId", "ctxId: item.name,"},
		{"shared tree row menu helper", "function openSidebarTreeRowMenu(treeRow, x, y, triggerEl = null)"},
		{"keyboard ContextMenu / Shift+F10", `if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10"))`},
		{"keyboard opens tree row menu", "openSidebarTreeRowMenu(row, rect.right - 8, rect.bottom + 2, row);"},
		{"editable exclusion on preventDefault", `targetEl.closest('input, textarea, [contenteditable]:not([contenteditable="false"])')`},
		{"preventDefault when not editable", "if (!inEditable) {\n    e.preventDefault();\n  }"},
		{"scope menu helper", "function openSidebarScopeMenu(scopeBtn, x, y, triggerEl = null)"},
		{"scope menu skips __local__", `if (!mid || mid === "__local__") return false;`},
		{"scope menu guards meshMenuItems", "const items = meshMenuItems(mid);"},
		{"scope menu returns false when no items", "if (!items) return false;"},
		{"scope menu opens meshMenuItems", "openCtxMenu(`Mesh · ${title}`, items, x, y, triggerEl);"},
		{"scope contextmenu selector", `targetEl.closest("#sidebar-scopes [data-scope-mesh]")`},
		{"scope keyboard ContextMenu / Shift+F10", `openSidebarScopeMenu(btn, rect.right - 8, rect.bottom + 2, btn);`},
	}
	for _, c := range checks {
		if !strings.Contains(src, c.needle) {
			t.Errorf("%s: expected app.js to contain %q", c.label, c.needle)
		}
	}

	sbRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	sbSrc := string(sbRaw)
	if count := strings.Count(sbSrc, `addEventListener("contextmenu"`); count < 2 {
		t.Errorf("expected at least 2 contextmenu handlers preserved in sidebar.js, got %d", count)
	}
}
