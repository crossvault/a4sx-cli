package main

import (
	"strings"
	"testing"
)

func TestCollapsedTreeGroupsPersistenceAndAutoOpen(t *testing.T) {
	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsRaw)

	// 1. Storage key, cap, safe load/save helpers, and startup hydration.
	for _, want := range []string{
		`const COLLAPSED_TREE_GROUPS_STORAGE_KEY = "a4sx_collapsed_tree_groups_v1";`,
		`const COLLAPSED_TREE_GROUPS_MAX = 500;`,
		`function loadCollapsedTreeGroups()`,
		`safeStorageGet(COLLAPSED_TREE_GROUPS_STORAGE_KEY)`,
		`Array.isArray(arr)`,
		`slice(0, COLLAPSED_TREE_GROUPS_MAX)`,
		`function saveCollapsedTreeGroups()`,
		`safeStorageSet(COLLAPSED_TREE_GROUPS_STORAGE_KEY, JSON.stringify(arr))`,
		`const collapsedTreeGroups = loadCollapsedTreeGroups();`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}

	// 2. Every mutation of collapsedTreeGroups saves back to localStorage.
	lines := strings.Split(js, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "collapsedTreeGroups.add(") && !strings.Contains(line, "collapsedTreeGroups.delete(") {
			continue
		}
		windowEnd := i + 5
		if windowEnd > len(lines) {
			windowEnd = len(lines)
		}
		window := strings.Join(lines[i:windowEnd], "\n")
		if !strings.Contains(window, "saveCollapsedTreeGroups();") {
			t.Errorf("assets/app.js:%d mutates collapsedTreeGroups without calling saveCollapsedTreeGroups()", i+1)
		}
	}

	// 3. Groups containing a newly selected cell auto-open once, and thereafter
	// renderSidebarTree strictly obeys collapsedTreeGroups so clicking the fold
	// arrow while that cell remains selected actually collapses the group.
	for _, want := range []string{
		`let lastAutoOpenedSelKey = "";`,
		`const selIsCell = !!(selectedItem && (selectedItem.kind === "cell" || selectedItem.kind === "peer") && selectedItem.id);`,
		`const selCellKey = selIsCell ? ` + "`${selectedItem.kind}:${selectedItem.meshID || \"\"}:${selectedItem.id}`" + ` : "";`,
		`if (selCellKey !== lastAutoOpenedSelKey) {`,
		`lastAutoOpenedSelKey = selCellKey;`,
		`if (collapsedTreeGroups.delete("group:" + groupMeta.key)) saveCollapsedTreeGroups();`,
		`const collapsed = !q && collapsedTreeGroups.has(groupKey);`,
		`if (selCellOnThis && collapsedTreeGroups.delete("group:this_computer")) saveCollapsedTreeGroups();`,
		`const collapsed = !layout4Enabled() && !q && collapsedTreeGroups.has("group:this_computer");`,
		`dataset: { toggleGroup: "group:this_computer" }`,
		`dataset: { toggleGroup: groupKey, cellGroupHead: groupMeta.key, meshId: mid }`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing auto-open-once guard %q", want)
		}
	}
	for _, bad := range []string{
		`const meshGroupCollapsed = !q && !selInAllMeshes && collapsedTreeGroups.has("__all_meshes__");`,
		`const collapsed = !q && !selCellInMesh(mid) && collapsedTreeGroups.has("mesh:" + mid);`,
		`const collapsed = !q && !selCellInStandalone && collapsedTreeGroups.has("standalone");`,
	} {
		if strings.Contains(js, bad) {
			t.Errorf("assets/app.js still overrides fold arrow while cell is selected: %q", bad)
		}
	}
}
