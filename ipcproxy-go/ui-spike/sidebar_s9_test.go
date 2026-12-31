package main

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestSidebarS9SharedBackupMenuFailClosedAndLayout(t *testing.T) {
	indexBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	sidebarJSBytes, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	sidebarCSSBytes, err := assetsFS.ReadFile("assets/sidebar.css")
	if err != nil {
		t.Fatal(err)
	}
	appJSBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	html := string(indexBytes)
	sjs := string(sidebarJSBytes)
	scss := string(sidebarCSSBytes)
	ajs := string(appJSBytes)

	// 1. Preserved layout: Mesh cells (#sidebar-tree) above Chats (#chat-sidebar-tree) inside one scroll area,
	//    with Unattached as a filter select (#cs-chat-filter), NOT a third list.
	meshIdx := strings.Index(html, `id="sidebar-tree"`)
	chatsIdx := strings.Index(html, `id="chat-sidebar-tree"`)
	if meshIdx < 0 || chatsIdx < 0 || meshIdx >= chatsIdx {
		t.Fatalf("expected #sidebar-tree (%d) before #chat-sidebar-tree (%d)", meshIdx, chatsIdx)
	}
	for _, want := range []string{
		`id="cs-sidebar-scroll"`,
		`id="cs-chat-filter"`,
		`<option value="unattached" selected>Not in a mesh</option>`,
		`<option value="in_mesh">In a mesh</option>`,
		`<option value="all">All chats</option>`,
		`id="cs-chats-total"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	// 2. Shared ONE menu builder exported from sidebar.js and reused in all three places.
	for _, want := range []string{
		"function buildBackupGroup(target, opts)",
		"window.A4SXSidebarMenu = {",
		"Save now",
		"Bring back a version",
		"Save every day",
		"Save as a file…",
		"allVersions.slice(0, 5)",
		"Could not check saved versions.",
		"No saved versions yet. Choose Save now to make the first copy.",
		`label: "Retry"`,
		`target: "new_copy"`,
		"function findChatByBinding(binding)",
		`class: "cs-detail-btn is-danger-outline", text: "Stop"`,
		`shell.classList.add("cs-chat-detail-open")`,
		`shell.classList.remove("cs-chat-detail-open")`,
	} {
		if !strings.Contains(sjs, want) {
			t.Errorf("sidebar.js missing %q", want)
		}
	}
	for _, gone := range []string{"Local preview", "local preview"} {
		if strings.Contains(sjs, gone) {
			t.Errorf("sidebar.js still contains %q", gone)
		}
	}

	// 3. CSS hides right-hand Host inspector when a chat detail view is open and styles quiet red Stop + counterpart.
	for _, want := range []string{
		".app-shell.cs-chat-detail-open .inspector",
		".cs-detail-btn.is-danger-outline",
		".cs-row.is-counterpart",
		".tree-row.is-counterpart",
		".cs-row-mesh-tag",
	} {
		if !strings.Contains(scss, want) {
			t.Errorf("sidebar.css missing %q", want)
		}
	}

	// 4. app.js menu order, fail-closed locality, binding re-check, shared backup group, and no third list.
	for _, want := range []string{
		"function isConfirmedLocalCell(localRec, peerRec)",
		"function recheckActionBinding(expected, opts = {})",
		"menuApi.buildBackupGroup(chatObj,",
		`label: "Edit traffic rules"`,
		`...(backupEntries.length ? [null, ...backupEntries] : []),`,
		`label: "Diagnose cell"`,
		`label: "Launch as cell"`,
		`label: "Stop cell…"`,
		`label: "Forget cell…"`,
		`label: "Revoke cell…"`,
		"window.A4SXOpenBoundCellMenu =",
		"window.A4SXHighlightBoundCell =",
		`if (state.chatScope === "unattached")`,
	} {
		if !strings.Contains(ajs+sjs, want) {
			t.Errorf("app.js/sidebar.js missing %q", want)
		}
	}
	if strings.Contains(ajs, `dataset: { toggleGroup: "unattached" }`) {
		t.Errorf("app.js must not render a duplicate third unattached list inside #sidebar-tree")
	}

	editIdx := strings.Index(ajs, `label: "Edit traffic rules"`)
	backupIdx := strings.Index(ajs, `...(backupEntries.length ? [null, ...backupEntries] : []),`)
	diagIdx := strings.Index(ajs, `label: "Diagnose cell"`)
	stopIdx := strings.Index(ajs, `label: "Stop cell…"`)
	forgetIdx := strings.Index(ajs, `label: "Forget cell…"`)
	revokeIdx := strings.Index(ajs, `label: "Revoke cell…"`)
	if !(editIdx > 0 && editIdx < backupIdx && backupIdx < diagIdx && diagIdx < stopIdx && stopIdx < forgetIdx && forgetIdx < revokeIdx) {
		t.Errorf("unexpected cellMenuItems order: edit=%d backup=%d diag=%d stop=%d forget=%d revoke=%d",
			editIdx, backupIdx, diagIdx, stopIdx, forgetIdx, revokeIdx)
	}
}

func TestSidebarS9StrictBindingDoesNotMergeByName(t *testing.T) {
	u := newTestSidebarUI(t)
	u.snap = &status.Snapshot{
		Host: "workstation-1",
		Sessions: []status.Session{
			{
				SessionID:  "sess-local-1",
				Harness:    "codex",
				Name:       "Release notes",
				Cell:       "release-notes",
				Mesh:       "mesh-studio",
				InstanceID: "ins-local-1",
				Live:       true,
			},
		},
		Flows: map[string]status.Flow{
			"release-notes": {
				Mesh:    "mesh-other",
				Harness: "codex",
				State:   "online",
			},
		},
	}
	prevExtra := sidebarExtraChatsFn
	prevScan := sidebarScanLocalChatsFn
	prevOpen := discoverOpenChatsFn
	defer func() {
		sidebarExtraChatsFn = prevExtra
		sidebarScanLocalChatsFn = prevScan
		discoverOpenChatsFn = prevOpen
	}()
	sidebarScanLocalChatsFn = nil
	discoverOpenChatsFn = nil
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:             "chat:codex:remote-dup",
				Title:          "Release notes",
				Program:        sessionbackup.ProgramCodex,
				Harness:        "codex",
				IsCell:         true,
				CellName:       "release-notes",
				MeshID:         "mesh-studio",
				Host:           "workstation-3",
				InstanceID:     "ins-remote-9",
				LocalConfirmed: false,
			},
		}
	}

	items := u.collectSidebarChats(sidebarPrefs{})
	if len(items) != 3 {
		t.Fatalf("expected 3 distinct items (no name-based merge across hosts/meshes), got %d: %+v", len(items), items)
	}
	byID := map[string]SidebarChatItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if got := byID["cell:mesh-studio/release-notes"]; !got.LocalConfirmed || got.Host != "workstation-1" {
		t.Errorf("expected local cell to have LocalConfirmed=true and Host=workstation-1, got %+v", got)
	}
	if got := byID["chat:codex:remote-dup"]; got.LocalConfirmed || got.Host != "workstation-3" {
		t.Errorf("expected remote cell to remain LocalConfirmed=false and Host=workstation-3, got %+v", got)
	}
}
