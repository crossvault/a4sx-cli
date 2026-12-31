package main

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func findChatByID(tree SidebarTreeResponse, id string) (SidebarChatItem, bool) {
	search := func(items []SidebarChatItem) (SidebarChatItem, bool) {
		for _, it := range items {
			if it.ID == id {
				return it, true
			}
		}
		return SidebarChatItem{}, false
	}
	if it, ok := search(tree.Pinned); ok {
		return it, true
	}
	for _, f := range tree.Folders {
		if it, ok := search(f.Items); ok {
			return it, true
		}
	}
	if it, ok := search(tree.NoFolder); ok {
		return it, true
	}
	return SidebarChatItem{}, false
}

func TestSingleCellStatusSourceAcrossViews(t *testing.T) {
	// 1. Go sidebar tree must derive cell Live state from authoritative local cell/proxy/flow state,
	//    never letting a live chat session or stale flow PID latch a stopped cell as Running.
	prevExtra := sidebarExtraChatsFn
	prevDiscover := discoverOpenChatsFn
	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		discoverOpenChatsFn = prevDiscover
	})
	sidebarExtraChatsFn = nil
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }

	u := newTestSidebarUI(t)
	u.snap = &status.Snapshot{
		Host: "workstation-1",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "alpha",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "running"},
				},
				map[string]any{
					"name":    "beta",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "stopped"},
				},
				map[string]any{
					"name":    "gamma",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "stored"},
				},
				map[string]any{
					"name":    "Delta",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "stopped"},
				},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"gamma": {Reachable: true, Mesh: "stopped"},
			"delta": {Reachable: false, Mesh: "stopped"},
			"stale": {Reachable: false, MeshID: "mesh-1", InstanceID: "ins_stale"},
			"ghost": {Reachable: false, MeshID: "mesh-1", InstanceID: "ins_ghost"},
		},
		Flows: map[string]status.Flow{
			"beta":  {Harness: "claude", PID: 4242, State: "stale"},
			"stale": {Harness: "claude", PID: 9876, State: "stale"},
			"ghost": {Harness: "claude", PID: 5555, State: "unknown"},
		},
		Sessions: []status.Session{
			// Session is NOT live, but authoritative cell "alpha" IS running -> Live must be true.
			{SessionID: "s-alpha", Harness: "claude", Cell: "alpha", Mesh: "mesh-1", Live: false},
			// Session IS live (chat window open), but authoritative cell "beta" is stopped/stale -> Live must be false.
			{SessionID: "s-beta", Harness: "claude", Cell: "beta", Mesh: "mesh-1", Live: true},
			// Session IS live, proxy reachable but mesh stopped -> Live must be false.
			{SessionID: "s-gamma", Harness: "claude", Cell: "gamma", Mesh: "mesh-1", Live: true},
			// Case-different name ("delta" vs "Delta") and live session -> MUST still match stopped "Delta" -> Live must be false.
			{SessionID: "s-delta", Harness: "claude", Cell: "delta", Mesh: "mesh-1", Live: true},
		},
	}

	tree := u.GetSidebarTree()
	cases := []struct {
		id       string
		wantLive bool
		desc     string
	}{
		{"cell:mesh-1/alpha", true, "running cell stays Live even if session.Live is false"},
		{"cell:mesh-1/beta", false, "stopped cell with live session and stale flow PID must be stopped"},
		{"cell:mesh-1/gamma", false, "stored cell with reachable proxy whose mesh is stopped must be stopped"},
		{"cell:mesh-1/delta", false, "case-different cell name must match stopped Delta cell"},
		{"cell:mesh-1/stale", false, "stale flow with non-zero PID must fail closed to stopped"},
		{"cell:mesh-1/ghost", false, "unknown flow state with non-zero PID must fail closed to stopped"},
	}

	for _, tc := range cases {
		it, ok := findChatByID(tree, tc.id)
		if !ok {
			t.Errorf("%s: missing item %q in sidebar tree", tc.desc, tc.id)
			continue
		}
		if it.Live != tc.wantLive {
			t.Errorf("%s: %s got Live=%v, want %v", tc.desc, tc.id, it.Live, tc.wantLive)
		}
	}

	// 2. JS views (Chats list, Mesh cells tree, Local cells & sessions table) must share one source and fail closed.
	sjsBytes, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	ajsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	sjs := string(sjsBytes)
	ajs := string(ajsBytes)

	if strings.Contains(sjs, `chat.live === false ? "stopped" : "running"`) {
		t.Errorf("sidebar.js chatStatusKind still fails open on undefined/null chat.live")
	}
	for _, want := range []string{
		`window.A4SXLocalCellStatus`,
		`chat.live === true ? "running" : "stopped"`,
	} {
		if !strings.Contains(sjs, want) {
			t.Errorf("sidebar.js missing %q", want)
		}
	}
	for _, want := range []string{
		"function findByNameCI(",
		"function localCellState(",
		"window.A4SXLocalCellStatus =",
		`merged.presence = st.running ? "online" : "offline";`,
	} {
		if !strings.Contains(ajs, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}
