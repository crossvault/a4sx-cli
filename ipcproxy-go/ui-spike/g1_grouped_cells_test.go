package main

import (
	"strings"
	"testing"
)

func TestG1GroupedCells_Contract(t *testing.T) {
	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsRaw)

	// 1. Exact 4-group order.
	idxThis := strings.Index(js, `key: "this_computer", label: "This computer", cls: "is-this"`)
	idxOtherOwn := strings.Index(js, `key: "my_other", label: "My other computers", cls: "is-other-own"`)
	idxOtherMember := strings.Index(js, `key: "other_members", label: "Other people", cls: "is-other-member"`)
	idxOwnerUnknown := strings.Index(js, `key: "owner_unknown", label: "Owner unknown", cls: "is-owner-unknown"`)
	if idxThis < 0 || idxOtherOwn < 0 || idxOtherMember < 0 || idxOwnerUnknown < 0 {
		t.Fatalf("missing one or more MESH_CELL_GROUPS entries (this=%d, otherOwn=%d, otherMember=%d, ownerUnknown=%d)", idxThis, idxOtherOwn, idxOtherMember, idxOwnerUnknown)
	}
	if !(idxThis < idxOtherOwn && idxOtherOwn < idxOtherMember && idxOtherMember < idxOwnerUnknown) {
		t.Fatalf("MESH_CELL_GROUPS must be ordered: This computer, My other computers, Other people, Owner unknown")
	}

	// Owner unknown routing and icon.
	for _, want := range []string{
		`owner_unknown === true || item.own === null`,
		`return "owner_unknown";`,
		`if (groupKey === "owner_unknown")`,
		`merged.owner_unknown = true;`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing owner_unknown handling %q", want)
		}
	}

	// 2. Empty groups hidden, distinct icon, color class, online count.
	start := strings.Index(js, "function renderSidebarTree()")
	if start < 0 {
		t.Fatal("renderSidebarTree not found in assets/app.js")
	}
	end := strings.Index(js[start:], "// Standalone local cells")
	if end < 0 {
		t.Fatal("standalone section marker not found after renderSidebarTree")
	}
	meshLoop := js[start : start+end]

	for _, want := range []string{
		`if (!items || !items.length) continue;`,
		`meshCellGroupIconSVG(groupMeta.key)`,
		`tree-subgroup-head ${groupMeta.cls}`,
		"`${onlineItems.length} online`",
		`const autoExpanded = !!q;`,
		`const offlineExpanded = autoExpanded || isOfflineFoldExpanded(mid, groupMeta.key);`,
		"`${offlineItems.length} offline`",
		`toggleOfflineMesh: mid`,
		`toggleOfflineGroup: groupMeta.key`,
	} {
		if !strings.Contains(meshLoop, want) {
			t.Errorf("renderSidebarTree mesh loop missing %q", want)
		}
	}

	// 3. Exact un-prettified names and removed trailing badges.
	rowStart := strings.Index(meshLoop, "const renderSidebarMeshCellRow =")
	if rowStart < 0 {
		t.Fatal("renderSidebarMeshCellRow not found inside renderSidebarTree")
	}
	rowEnd := strings.Index(meshLoop[rowStart:], "const el = ")
	if rowEnd < 0 {
		t.Fatal("renderSidebarTree body marker not found after renderSidebarMeshCellRow")
	}
	rowFn := meshLoop[rowStart : rowStart+rowEnd]

	if !strings.Contains(rowFn, `const displayName = item.name;`) {
		t.Errorf("renderSidebarMeshCellRow must use exact un-prettified item.name")
	}
	if strings.Contains(rowFn, `replace(/[-_]+/g, " ")`) {
		t.Errorf("renderSidebarMeshCellRow must not prettify cell names")
	}
	for _, forbidden := range []string{
		`"tree-local-tag"`,
		`"tree-member-tag"`,
		`"Remote · Member"`,
		`text: "Local"`,
		`text: "Remote"`,
	} {
		if strings.Contains(rowFn, forbidden) {
			t.Errorf("renderSidebarMeshCellRow must not contain trailing badge %s", forbidden)
		}
	}
	for _, want := range []string{
		`cellTrouble(item.rec)`,
		`"dot warn"`,
		`st.dotClass`,
		`text: "Unknown"`,
		`"aria-label": desc`,
		`title: desc`,
	} {
		if !strings.Contains(rowFn, want) {
			t.Errorf("renderSidebarMeshCellRow missing %q", want)
		}
	}

	// 4. Offline fold persistence in localStorage keyed by mesh + group.
	for _, want := range []string{
		`const OFFLINE_FOLDS_STORAGE_KEY = "a4sx.offlineFolds";`,
		"function offlineFoldKey(meshID, groupKey)",
		"return `${meshID}:${groupKey}`;",
		`safeStorageGet(OFFLINE_FOLDS_STORAGE_KEY)`,
		`safeStorageSet(OFFLINE_FOLDS_STORAGE_KEY`,
		`toggleOfflineFold(mid, gk);`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing offline fold persistence token %q", want)
		}
	}

	// 5. CSS rules for group colors, status dots, unknown tag, offline fold, and overflow safety.
	cssRaw, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatalf("read assets/app.css: %v", err)
	}
	css := string(cssRaw)
	for _, want := range []string{
		`--this-computer-fg: #14b8a6;`,
		`--this-computer-fg: #0d9488;`,
		`.tree-subgroup-head.is-this { color: var(--this-computer-fg); }`,
		`.tree-subgroup-head.is-other-own { color: var(--accent-fg); }`,
		`.tree-subgroup-head.is-other-member { color: var(--member-fg); }`,
		`.tree-subgroup-head.is-owner-unknown { color: var(--muted); }`,
		`.cell-dot.is-online`,
		`.cell-dot.is-offline`,
		`.cell-dot.is-error`,
		`.cell-dot.is-unknown`,
		`.tree-unknown-tag`,
		`.tree-offline-fold`,
		`.tree-offline-chev.expanded`,
		`text-overflow: ellipsis;`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("assets/app.css missing %q", want)
		}
	}

	// 6. Parity with table dot rule: red=should-run-stopped, outline=stopped-by-user, green=online, amber=unknown/problem.
	for _, want := range []string{
		`cell-dot is-error`,
		`Stopped (should be running)`,
		`Stopped on purpose`,
		`shouldRunStopped`,
		`st.kind === "unknown" || st.kind === "error"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing dot parity token %q", want)
		}
	}
}
