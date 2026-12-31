package main

import (
	"context"
	"slices"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW19FlowsOnlyCellDeleteAndRelaunch(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w19-flows-only.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
			{ID: "codex", Name: sessionbackup.ProgramCodex, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	item, ok := ui.findSidebarChat("cell:mesh-1/build-bot")
	if !ok {
		t.Fatal("findSidebarChat(cell:mesh-1/build-bot) returned ok=false")
	}
	if item.InstanceID != "ins_1" {
		t.Fatalf("InstanceID = %q, want ins_1", item.InstanceID)
	}
	if !item.Live {
		t.Fatalf("Live = false, want true")
	}

	// Verify SidebarLaunchAsCell with confirmed stop stops ins_1 and succeeds.
	var stoppedIDs []string
	ui.codexSessions = map[string]codexStdioSessionEntry{}
	oldFake := &fakeCodexStdioSession{threadID: "t-old"}
	ui.codexSessions["build-bot"] = codexStdioSessionEntry{
		session:    oldFake,
		meshID:     "mesh-1",
		instanceID: "ins_1",
	}
	ui.stopLiveCellFn = func(_ context.Context, _, cellName string) error {
		stoppedIDs = append(stoppedIDs, cellName)
		return nil
	}
	ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
		return nil
	}

	// Relaunch using the shown item's IDs and a snapshot history path via LaunchChatAsCell.
	launchRes := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                item.ID,
		Title:                 item.Title,
		HistoryPath:           histPath,
		WorkDir:               workDir,
		SourceProgram:         sessionbackup.ProgramClaudeCode,
		TargetProgram:         sessionbackup.ProgramCodex,
		CellName:              item.CellName,
		MeshID:                item.MeshID,
		InstanceID:            item.InstanceID,
		IsCell:                true,
		RunningHost:           "this computer",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if !launchRes.OK || !launchRes.OldCellStopped {
		t.Fatalf("LaunchChatAsCell failed: %+v", launchRes)
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "build-bot" {
		t.Fatalf("stopLiveCellFn called with %v, want [build-bot]", stoppedIDs)
	}

	// Also verify SidebarChatDelete stops ins_1 and hides the row.
	stoppedIDs = nil
	delRes := ui.SidebarChatDelete(item.ID, true, item.InstanceID)
	if !delRes.OK || !delRes.OldCellStopped {
		t.Fatalf("SidebarChatDelete failed: %+v", delRes)
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "build-bot" {
		t.Fatalf("delete stopLiveCellFn called with %v, want [build-bot]", stoppedIDs)
	}
	if !readHiddenSidebarChats(ui.statePrefsDir())[item.ID] {
		t.Fatalf("expected %s to be hidden after delete", item.ID)
	}
}

func TestW19FlowsOnlyCellReusedNameRefused(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w19-reused.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
			{ID: "codex", Name: sessionbackup.ProgramCodex, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	shown, ok := ui.findSidebarChat("cell:mesh-1/build-bot")
	if !ok || shown.InstanceID != "ins_1" {
		t.Fatalf("initial findSidebarChat = (%+v, %v), want instance_id=ins_1", shown, ok)
	}

	// Name is reused: snap.Cells now has ins_2.
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_2",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	stopCalled := false
	launchCalled := false
	ui.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalled = true
		return nil
	}
	ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
		launchCalled = true
		return nil
	}

	delRes := ui.SidebarChatDelete(shown.ID, true, shown.InstanceID)
	if delRes.OK || delRes.OldCellStopped {
		t.Fatalf("expected reused-name delete to be refused, got %+v", delRes)
	}
	if delRes.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("delete Detail = %q, want %q", delRes.Detail, SidebarDeleteCellNotFoundErr)
	}

	launchRes := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                shown.ID,
		HistoryPath:           histPath,
		WorkDir:               workDir,
		TargetProgram:         sessionbackup.ProgramCodex,
		MeshID:                shown.MeshID,
		InstanceID:            shown.InstanceID,
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if launchRes.OK || launchRes.OldCellStopped {
		t.Fatalf("expected reused-name relaunch to be refused, got %+v", launchRes)
	}
	if launchRes.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("relaunch Detail = %q, want %q", launchRes.Detail, SidebarDeleteCellNotFoundErr)
	}

	// Also confirm direct LaunchChatAsCell with explicit history/workdir refuses.
	directRes := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                shown.ID,
		Title:                 shown.Title,
		HistoryPath:           histPath,
		WorkDir:               workDir,
		SourceProgram:         sessionbackup.ProgramClaudeCode,
		TargetProgram:         sessionbackup.ProgramCodex,
		CellName:              shown.CellName,
		MeshID:                shown.MeshID,
		InstanceID:            shown.InstanceID,
		IsCell:                true,
		RunningHost:           "this computer",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if directRes.OK || directRes.OldCellStopped {
		t.Fatalf("expected direct reused-name LaunchChatAsCell to be refused, got %+v", directRes)
	}

	if stopCalled || launchCalled {
		t.Fatalf("stop/launch must NOT run on reused name (stop=%v launch=%v)", stopCalled, launchCalled)
	}
	if readHiddenSidebarChats(ui.statePrefsDir())[shown.ID] {
		t.Fatalf("row %s must remain unhidden on refusal", shown.ID)
	}
}

func TestW19SessionsAndFlowsAppearOnce(t *testing.T) {
	cases := []struct {
		name     string
		sessMesh string
		sessInst string
	}{
		{name: "session_without_instance_id", sessMesh: "mesh-1", sessInst: ""},
		{name: "session_with_instance_id", sessMesh: "mesh-1", sessInst: "ins_1"},
		{name: "session_without_mesh_or_instance_id", sessMesh: "", sessInst: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ui, _ := newTestSidebarLaunchUI(t)
			ui.snap = &status.Snapshot{
				Host: "this computer",
				Sessions: []status.Session{
					{
						Cell:       "build-bot",
						Mesh:       tc.sessMesh,
						InstanceID: tc.sessInst,
						Harness:    "claude",
						SessionID:  "sid-1",
						Live:       true,
					},
				},
				Flows: map[string]status.Flow{
					"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
				},
				Cells: map[string]any{
					"cells": []any{
						map[string]any{
							"name":        "build-bot",
							"mesh_id":     "mesh-1",
							"instance_id": "ins_1",
							"local":       map[string]any{"state": "running"},
						},
					},
				},
			}

			items := ui.collectSidebarChats(ui.loadSidebarPrefs())
			var matches []SidebarChatItem
			for _, it := range items {
				if it.CellName == "build-bot" {
					matches = append(matches, it)
				}
			}
			if len(matches) != 1 {
				t.Fatalf("got %d rows for build-bot, want 1: %+v", len(matches), matches)
			}
			got := matches[0]
			if got.ID != "cell:mesh-1/build-bot" {
				t.Fatalf("ID = %q, want cell:mesh-1/build-bot", got.ID)
			}
			if got.MeshID != "mesh-1" {
				t.Fatalf("MeshID = %q, want mesh-1", got.MeshID)
			}
			if got.InstanceID != "ins_1" {
				t.Fatalf("InstanceID = %q, want ins_1", got.InstanceID)
			}
			if !got.Live {
				t.Fatalf("Live = false, want true")
			}
		})
	}
}

func TestW19SameNameTwoMeshesFlowsOnlyGetsOwnID(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"dup-bot-1": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "dup-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_1",
					"local":       map[string]any{"state": "running"},
				},
				map[string]any{
					"name":        "dup-bot",
					"mesh_id":     "mesh-2",
					"instance_id": "ins_2",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	// Verify lookupUniqueSidebarCellIDs behavior directly for two meshes with same name:
	cells := extractLocalCells(ui.snap.Cells)
	if m1, i1, ok1 := lookupUniqueSidebarCellIDs(cells, "dup-bot", "mesh-1", ""); !ok1 || m1 != "mesh-1" || i1 != "ins_1" {
		t.Fatalf("mesh-1 lookup = (%q, %q, %v), want (mesh-1, ins_1, true)", m1, i1, ok1)
	}
	if m2, i2, ok2 := lookupUniqueSidebarCellIDs(cells, "dup-bot", "mesh-2", ""); !ok2 || m2 != "mesh-2" || i2 != "ins_2" {
		t.Fatalf("mesh-2 lookup = (%q, %q, %v), want (mesh-2, ins_2, true)", m2, i2, ok2)
	}
	if mA, iA, okA := lookupUniqueSidebarCellIDs(cells, "dup-bot", "", ""); okA || mA != "" || iA != "" {
		t.Fatalf("ambiguous lookup must fail closed, got (%q, %q, %v)", mA, iA, okA)
	}

	// Verify via collectSidebarChats: Flows-only in mesh-1 gets ins_1; Flows-only in mesh-2 gets ins_2.
	ui.snap.Flows = map[string]status.Flow{
		"dup-bot": {Mesh: "up", Harness: "claude", State: "live"},
	}
	ui.snap.Proxies = map[string]status.ProxyStatus{
		"dup-bot": {Cell: "dup-bot", MeshID: "mesh-1", InstanceID: "ins_1", Mesh: "up", Reachable: true},
	}
	it1, ok1 := ui.findSidebarChat("cell:mesh-1/dup-bot")
	if !ok1 || it1.InstanceID != "ins_1" || it1.MeshID != "mesh-1" {
		t.Fatalf("mesh-1 row = (%+v, %v), want mesh-1 / ins_1", it1, ok1)
	}

	ui.snap.Flows = map[string]status.Flow{
		"dup-bot": {Mesh: "up", Harness: "claude", State: "live"},
	}
	ui.snap.Proxies = map[string]status.ProxyStatus{
		"dup-bot": {Cell: "dup-bot", MeshID: "mesh-2", InstanceID: "ins_2", Mesh: "up", Reachable: true},
	}
	it2, ok2 := ui.findSidebarChat("cell:mesh-2/dup-bot")
	if !ok2 || it2.InstanceID != "ins_2" || it2.MeshID != "mesh-2" {
		t.Fatalf("mesh-2 row = (%+v, %v), want mesh-2 / ins_2", it2, ok2)
	}

	// Unknown mesh and two cells of the name: each has a row with its own ids, and no row stands for both.
	ui.snap.Flows = map[string]status.Flow{
		"dup-bot": {Mesh: "up", Harness: "claude", State: "live"},
	}
	ui.snap.Proxies = nil
	if it, ok := ui.findSidebarChat("cell:/dup-bot"); ok {
		t.Fatalf("a row without a mesh stands for two cells: %+v", it)
	}
	for mesh, inst := range map[string]string{"mesh-1": "ins_1", "mesh-2": "ins_2"} {
		if it, ok := ui.findSidebarChat("cell:" + mesh + "/dup-bot"); !ok || it.MeshID != mesh || it.InstanceID != inst {
			t.Fatalf("%s row = (%+v, %v), want %s / %s", mesh, it, ok, mesh, inst)
		}
	}
}

// What a real computer reports (seen in the trial of 26 Dec): Flow.Mesh is the state of the link and
// Session.Mesh the mesh's name. One cell must stay one row, under its real mesh id.
func TestRealSnapshotGivesOneRowPerCell(t *testing.T) {
	ui := newTestSidebarUI(t)
	prevOpen, prevScan := discoverOpenChatsFn, sidebarScanLocalChatsFn
	discoverOpenChatsFn, sidebarScanLocalChatsFn = nil, nil
	t.Cleanup(func() { discoverOpenChatsFn, sidebarScanLocalChatsFn = prevOpen, prevScan })
	cell := func(name, inst string) map[string]any {
		return map[string]any{"name": name, "mesh_id": "msh_1", "mesh_name": "home", "instance_id": inst, "local": map[string]any{"state": "running"}}
	}
	proxies := map[string]status.ProxyStatus{
		"one": {Cell: "one", MeshID: "msh_1", MeshName: "home", InstanceID: "ins_1", Mesh: "up", Reachable: true},
		"two": {Cell: "two", MeshID: "msh_1", MeshName: "home", InstanceID: "ins_2", Mesh: "up", Reachable: true},
	}
	for _, tc := range []struct {
		name    string
		proxies map[string]status.ProxyStatus
		inst    string
	}{{"proxy and session with instance id", proxies, "ins_1"}, {"session without instance id", proxies, ""}, {"no proxy answered", nil, ""}} {
		ui.snap = &status.Snapshot{
			Host:    "pc",
			Cells:   map[string]any{"cells": []any{cell("one", "ins_1"), cell("two", "ins_2")}},
			Proxies: tc.proxies,
			Flows: map[string]status.Flow{
				"one": {Mesh: "up", Harness: "claude", State: "running"},
				"two": {Mesh: "up", Harness: "claude", State: "running"},
			},
			Sessions: []status.Session{{SessionID: "s-1", Harness: "claude", Cell: "one", Mesh: "home", InstanceID: tc.inst, Live: true}},
		}
		var got []string
		for _, it := range ui.collectSidebarChats(sidebarPrefs{}) {
			got = append(got, it.ID+" "+it.MeshID+" "+it.InstanceID)
			if !it.Live {
				t.Errorf("%s: %s must be running", tc.name, it.ID)
			}
		}
		slices.Sort(got)
		want := []string{"cell:msh_1/one msh_1 ins_1", "cell:msh_1/two msh_1 ins_2"}
		if !slices.Equal(got, want) {
			t.Errorf("%s: rows = %v, want %v", tc.name, got, want)
		}
	}
}

func TestW19FlowsOnlyCellDeleteAndRelaunchClaudeCode(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w19-flows-only-claude.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	item, ok := ui.findSidebarChat("cell:mesh-1/build-bot")
	if !ok {
		t.Fatal("findSidebarChat(cell:mesh-1/build-bot) returned ok=false")
	}
	if item.InstanceID != "ins_1" {
		t.Fatalf("InstanceID = %q, want ins_1", item.InstanceID)
	}
	if !item.Live {
		t.Fatalf("Live = false, want true")
	}

	var stoppedIDs []string
	ui.stopLiveCellFn = func(_ context.Context, _, cellName string) error {
		stoppedIDs = append(stoppedIDs, cellName)
		return nil
	}
	ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
		return nil
	}

	launchRes := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                item.ID,
		Title:                 item.Title,
		HistoryPath:           histPath,
		WorkDir:               workDir,
		SourceProgram:         sessionbackup.ProgramClaudeCode,
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		CellName:              item.CellName,
		MeshID:                item.MeshID,
		InstanceID:            item.InstanceID,
		IsCell:                true,
		RunningHost:           "this computer",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if !launchRes.OK || !launchRes.OldCellStopped {
		t.Fatalf("LaunchChatAsCell failed: %+v", launchRes)
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "build-bot" {
		t.Fatalf("stopLiveCellFn called with %v, want [build-bot]", stoppedIDs)
	}

	stoppedIDs = nil
	delRes := ui.SidebarChatDelete(item.ID, true, item.InstanceID)
	if !delRes.OK || !delRes.OldCellStopped {
		t.Fatalf("SidebarChatDelete failed: %+v", delRes)
	}
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "build-bot" {
		t.Fatalf("delete stopLiveCellFn called with %v, want [build-bot]", stoppedIDs)
	}
	if !readHiddenSidebarChats(ui.statePrefsDir())[item.ID] {
		t.Fatalf("expected %s to be hidden after delete", item.ID)
	}
}

func TestW19FlowsOnlyCellReusedNameRefusedClaudeCode(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w19-reused-claude.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	shown, ok := ui.findSidebarChat("cell:mesh-1/build-bot")
	if !ok || shown.InstanceID != "ins_1" {
		t.Fatalf("initial findSidebarChat = (%+v, %v), want instance_id=ins_1", shown, ok)
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Flows: map[string]status.Flow{
			"build-bot": {Mesh: "mesh-1", Harness: "claude", State: "live"},
		},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_2",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	stopCalled := false
	launchCalled := false
	ui.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalled = true
		return nil
	}
	ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
		launchCalled = true
		return nil
	}

	delRes := ui.SidebarChatDelete(shown.ID, true, shown.InstanceID)
	if delRes.OK || delRes.OldCellStopped {
		t.Fatalf("expected reused-name delete to be refused, got %+v", delRes)
	}
	if delRes.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("delete Detail = %q, want %q", delRes.Detail, SidebarDeleteCellNotFoundErr)
	}

	launchRes := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                shown.ID,
		HistoryPath:           histPath,
		WorkDir:               workDir,
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		MeshID:                shown.MeshID,
		InstanceID:            shown.InstanceID,
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if launchRes.OK || launchRes.OldCellStopped {
		t.Fatalf("expected reused-name relaunch to be refused, got %+v", launchRes)
	}
	if launchRes.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("relaunch Detail = %q, want %q", launchRes.Detail, SidebarDeleteCellNotFoundErr)
	}

	directRes := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                shown.ID,
		Title:                 shown.Title,
		HistoryPath:           histPath,
		WorkDir:               workDir,
		SourceProgram:         sessionbackup.ProgramClaudeCode,
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		CellName:              shown.CellName,
		MeshID:                shown.MeshID,
		InstanceID:            shown.InstanceID,
		IsCell:                true,
		RunningHost:           "this computer",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if directRes.OK || directRes.OldCellStopped {
		t.Fatalf("expected direct reused-name LaunchChatAsCell to be refused, got %+v", directRes)
	}

	if stopCalled || launchCalled {
		t.Fatalf("stop/launch must NOT run on reused name (stop=%v launch=%v)", stopCalled, launchCalled)
	}
	if readHiddenSidebarChats(ui.statePrefsDir())[shown.ID] {
		t.Fatalf("row %s must remain unhidden on refusal", shown.ID)
	}
}
