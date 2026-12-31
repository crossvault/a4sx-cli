package main

import (
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// TestG14_OnlineCellsNeverInDidntComeBackNotice verifies that cells already online
// by the left-tree green dot source (local.state=="running", proxy reachable & mesh!="stopped"
// even with bound==false as on 1.0.2-chatgpt-beta.1, or mesh_peers presence=="online")
// NEVER emit a "didn't come back" timeout notice, including on startup baseline.
func TestG14_OnlineCellsNeverInDidntComeBackNotice(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })

	snap := status.Snapshot{
		At:   now.Unix(),
		Host: "workstation-1",
		Me:   map[string]any{"ok": true, "user": map[string]any{"id": "u1"}},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "alpha", "mesh_id": "msh_Studio01", "instance_id": "ins_Alpha001", "harness": "chatgpt", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "beta", "mesh_id": "msh_Studio01", "instance_id": "ins_Beta0002", "harness": "chatgpt", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "gamma", "mesh_id": "msh_Studio01", "instance_id": "ins_Gamma003", "harness": "claude", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "epsilon", "mesh_id": "msh_Studio01", "instance_id": "ins_Epsil005", "harness": "grok", "local": map[string]any{"state": "stopped"}},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			// 1.0.2-chatgpt-beta.1 style: reachable=true, mesh="up", bound=false
			"alpha": {Cell: "alpha", InstanceID: "ins_Alpha001", MeshID: "msh_Studio01", Reachable: true, Bound: false, Mesh: "up", Harness: "chatgpt", Version: "1.0.2-chatgpt-beta.1"},
			"beta":  {Cell: "beta", InstanceID: "ins_Beta0002", MeshID: "msh_Studio01", Reachable: true, Bound: false, Mesh: "up", Harness: "chatgpt", Version: "1.0.2-chatgpt-beta.1"},
			// local.state=="running" with reachable=true, bound=false
			"gamma": {Cell: "gamma", InstanceID: "ins_Gamma003", MeshID: "msh_Studio01", Reachable: true, Bound: false, Mesh: "up", Harness: "claude"},
			// local.state=="running" with live session and no proxy entry yet
			// epsilon has mesh_peers presence=="online"
		},
		MeshPeers: map[string]any{
			"msh_Studio01": []any{
				map[string]any{"name": "epsilon", "instance_id": "ins_Epsil005", "presence": "online"},
			},
		},
		Sessions: []status.Session{
			{SessionID: "sess-d", Harness: "codex", Cell: "delta", Mesh: "msh_Studio01", InstanceID: "ins_Delta004", Live: true},
		},
	}

	// Baseline snapshot (cells were already running before app started).
	if n := w.Observe(snap); n != nil {
		t.Fatalf("baseline emitted unexpected notice: %+v", n)
	}
	// Advance past 60s timeout twice and verify ZERO timeout notices are emitted.
	for i := 0; i < 3; i++ {
		now = now.Add(45 * time.Second)
		snap.At = now.Unix()
		if n := w.Observe(snap); n != nil {
			t.Fatalf("tick %d: online cells emitted false notice: %+v", i, n)
		}
	}
	view := w.View()
	if view.ActiveNotice != nil {
		t.Fatalf("expected nil ActiveNotice for online cells, got %+v", view.ActiveNotice)
	}
	if view.NeedsYou != 0 {
		t.Fatalf("expected NeedsYou=0 for 4 online cells, got %d (cells=%+v)", view.NeedsYou, view.Cells)
	}
}

// TestG14_ReconnectCellNeverTouchesRunningCell verifies the fail-closed safety lock
// in UI.ReconnectCell refuses cleanly without calling reconnectCellFn or StartCells
// when the target cell is online/running by the left-tree green dot source.
func TestG14_ReconnectCellNeverTouchesRunningCell(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })

	called := false
	snap := status.Snapshot{
		At: now.Unix(),
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "alpha",
					"mesh_id":     "msh_Studio01",
					"instance_id": "ins_Alpha001",
					"harness":     "chatgpt",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"alpha": {
				Cell: "alpha", InstanceID: "ins_Alpha001", MeshID: "msh_Studio01",
				Reachable: true, Bound: false, Mesh: "up", Harness: "chatgpt", Version: "1.0.2-chatgpt-beta.1",
			},
		},
	}
	w.Observe(snap)

	u := &UI{
		prefsDir:  t.TempDir(),
		reconnect: w,
		snap:      &snap,
		reconnectCellFn: func(target status.CellTarget) status.ActionResult {
			called = true
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Cell: target.Name}
		},
	}

	res := u.ReconnectCell("alpha", "msh_Studio01", "ins_Alpha001")
	if called {
		t.Fatal("SAFETY VIOLATION: ReconnectCell invoked reconnectCellFn for an already-running cell!")
	}
	if res.OK {
		t.Fatalf("expected OK=false when refusing to reconnect a running cell, got %+v", res)
	}
	if !strings.Contains(res.Summary, "already running") || !strings.Contains(res.Summary, "nothing was changed") {
		t.Fatalf("expected plain-language refusal message, got %q", res.Summary)
	}
}

// TestG14_PageBelowReconnectBannerRemainsVisible verifies that #rc-banner-root is NOT
// inserted as a flex-row sibling inside .workspace-body before #main-canvas (which crushes
// #main-canvas to 0px width), and that .rc-banner-root has flex: 0 0 auto.
func TestG14_PageBelowReconnectBannerRemainsVisible(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/reconnect_banner.js")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/reconnect_banner.css")
	if err != nil {
		t.Fatal(err)
	}
	appCSSBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	css := string(cssBytes)
	appCSS := string(appCSSBytes)

	// Confirm .workspace-body is a horizontal flex row.
	if !strings.Contains(appCSS, ".workspace-body") {
		t.Fatal("app.css missing .workspace-body")
	}

	// #rc-banner-root MUST NOT be inserted directly before #main-canvas inside .workspace-body.
	if strings.Contains(js, "main.parentNode.insertBefore(root, main)") {
		t.Fatal("reconnect_banner.js inserts #rc-banner-root as a flex-row sibling inside .workspace-body before #main-canvas, crushing #main-canvas!")
	}
	if !strings.Contains(js, "workspace-body") {
		t.Fatal("reconnect_banner.js must insert #rc-banner-root inside .workspace before .workspace-body")
	}

	// .rc-banner-root must have flex: 0 0 auto so it never stretches or collapses the page below.
	if !strings.Contains(css, "flex: 0 0 auto") {
		t.Fatal("reconnect_banner.css .rc-banner-root must declare flex: 0 0 auto")
	}
}
