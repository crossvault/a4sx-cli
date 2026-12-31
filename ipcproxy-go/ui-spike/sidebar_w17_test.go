package main

import (
	"context"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW17LaunchThenDeleteClosesStdioSession(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-codex-001.jsonl")
	workDir := t.TempDir()

	var started *fakeCodexStdioSession
	var seenReq SidebarCellExecRequest

	ui.codexBinaryFn = func() (string, error) { return "codex.exe", nil }
	ui.startCodexStdioFn = func(_ context.Context, _ harness.CodexStdioConfig) (codexStdioStarterSession, error) {
		started = &fakeCodexStdioSession{threadID: "thread-1"}
		return started, nil
	}
	ui.launchCellFn = func(ctx context.Context, req SidebarCellExecRequest) error {
		seenReq = req
		return ui.startSidebarCodexStdioCell(ctx, req)
	}
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "codex-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                   "cell:mesh-1/codex-bot",
		Title:                    "codex-bot",
		HistoryPath:              histPath,
		WorkDir:                  workDir,
		SourceProgram:            sessionbackup.ProgramClaudeCode,
		TargetProgram:            sessionbackup.ProgramCodex,
		CellName:                 "codex-bot",
		MeshID:                   "mesh-1",
		InstanceID:               "ins-1",
		AcceptFirstLaunchConsent: true,
	})
	if !res.OK {
		t.Fatalf("LaunchChatAsCell failed: %+v", res)
	}
	if seenReq.MeshID != "mesh-1" || seenReq.InstanceID != "ins-1" {
		t.Fatalf("SidebarCellExecRequest IDs = (%q, %q), want (mesh-1, ins-1)", seenReq.MeshID, seenReq.InstanceID)
	}
	if started == nil || started.closed {
		t.Fatalf("expected active stand-in codex session after launch, got %+v", started)
	}

	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:         "cell:mesh-1/codex-bot",
				Title:      "codex-bot",
				CellName:   "codex-bot",
				MeshID:     "mesh-1",
				InstanceID: "ins-1",
				IsCell:     true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	delRes := ui.SidebarChatDelete("cell:mesh-1/codex-bot", true, "ins-1")
	if !delRes.OK || !delRes.OldCellStopped {
		t.Fatalf("SidebarChatDelete = %+v, want OK=true OldCellStopped=true", delRes)
	}
	if !started.closed {
		t.Fatal("expected stand-in codex stdio session to be closed on delete")
	}
}

func TestW17RelaunchStopsPreviousStdioSessionWithIDs(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-grok-001.jsonl")
	workDir := t.TempDir()

	var sessions []*fakeGrokStdioSession
	var seenReqs []SidebarCellExecRequest

	ui.grokBinaryFn = func() (string, error) { return "grok.exe", nil }
	ui.startGrokStdioFn = func(_ context.Context, _ harness.GrokStdioConfig) (grokStdioStarterSession, error) {
		s := &fakeGrokStdioSession{sessionID: "ses-grok"}
		sessions = append(sessions, s)
		return s, nil
	}
	ui.launchCellFn = func(ctx context.Context, req SidebarCellExecRequest) error {
		seenReqs = append(seenReqs, req)
		return ui.startSidebarGrokStdioCell(ctx, req)
	}

	// First launch with mesh-1 / ins-1.
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "grok-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	r1 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                   "cell:mesh-1/grok-bot",
		Title:                    "grok-bot",
		HistoryPath:              histPath,
		WorkDir:                  workDir,
		SourceProgram:            sessionbackup.ProgramClaudeCode,
		TargetProgram:            sessionbackup.ProgramGrok,
		CellName:                 "grok-bot",
		MeshID:                   "mesh-1",
		InstanceID:               "ins-1",
		AcceptFirstLaunchConsent: true,
	})
	if !r1.OK {
		t.Fatalf("first LaunchChatAsCell failed: %+v", r1)
	}
	if len(sessions) != 1 || sessions[0].closed {
		t.Fatalf("expected 1 open session after first launch, got %+v", sessions)
	}

	// Relaunch (switching/replacing running cell with IsCell + ConfirmedStop).
	// Remove old ins-1 from snap.Cells so we don't accidentally backfill ins-1 onto the new session.
	ui.snap = &status.Snapshot{
		Host:  "this computer",
		Cells: map[string]any{"cells": []any{}},
	}
	r2 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "cell:mesh-1/grok-bot",
		Title:         "grok-bot",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramGrok,
		TargetProgram: sessionbackup.ProgramGrok,
		CellName:      "grok-bot",
		MeshID:        "mesh-1",
		InstanceID:    "ins-1",
		IsCell:        true,
		RunningHost:   "this computer",
		ConfirmedStop: true,
	})
	if !r2.OK || !r2.OldCellStopped {
		t.Fatalf("relaunch LaunchChatAsCell = %+v, want OK=true OldCellStopped=true", r2)
	}
	if !sessions[0].closed {
		t.Fatal("expected previous stand-in grok session to be closed before relaunch")
	}
	if len(sessions) != 2 || sessions[1].closed {
		t.Fatalf("expected new active grok session after relaunch, got %+v", sessions)
	}
	if seenReqs[1].MeshID != "mesh-1" || seenReqs[1].InstanceID != "" {
		t.Fatalf("relaunch SidebarCellExecRequest IDs = (%q, %q), want (mesh-1, \"\")", seenReqs[1].MeshID, seenReqs[1].InstanceID)
	}
}

func TestW17DeleteEmptyCellsClosesExactMatchingStdioSession(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	ocFake := &fakeOpenCodeStdioSession{sessionID: "oc-1"}
	ui.openCodeSessions = map[string]openCodeStdioSessionEntry{
		"oc-bot": {session: ocFake, meshID: "mesh-1", instanceID: "ins-7"},
	}
	ui.snap = &status.Snapshot{
		Host:  "this computer",
		Cells: map[string]any{"cells": []any{}},
	}

	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:         "cell:mesh-1/oc-bot",
				Title:      "oc-bot",
				CellName:   "oc-bot",
				MeshID:     "mesh-1",
				InstanceID: "ins-7",
				IsCell:     true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	stopCalled := false
	ui.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalled = true
		return nil
	}

	res := ui.SidebarChatDelete("cell:mesh-1/oc-bot", true, "ins-7")
	if !res.OK || !res.OldCellStopped {
		t.Fatalf("expected OK=true OldCellStopped=true, got %+v", res)
	}
	if stopCalled {
		t.Fatal("must NOT call StopCell / StopCellInMesh when snap.Cells is empty")
	}
	if !ocFake.closed {
		t.Fatal("expected exact matching direct stdio session to be closed when snap.Cells is empty")
	}
	if !readHiddenSidebarChats(ui.statePrefsDir())["cell:mesh-1/oc-bot"] {
		t.Fatal("expected deleted cell entry to be hidden/removed from sidebar")
	}
}

func TestW17StdioSessionEmptyIDsNotClosedOnGuess(t *testing.T) {
	t.Run("empty_cells_delete_does_not_close_idless_session", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		codexFake := &fakeCodexStdioSession{threadID: "t-idless"}
		ui.codexSessions = map[string]codexStdioSessionEntry{
			"idless-bot": {session: codexFake, meshID: "", instanceID: ""},
		}
		ui.snap = &status.Snapshot{
			Host:  "this computer",
			Cells: map[string]any{"cells": []any{}},
		}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:         "cell:mesh-1/idless-bot",
					Title:      "idless-bot",
					CellName:   "idless-bot",
					MeshID:     "mesh-1",
					InstanceID: "ins-1",
					IsCell:     true,
				},
			}
		}
		t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

		res := ui.SidebarChatDelete("cell:mesh-1/idless-bot", true, "ins-1")
		if !res.OK {
			t.Fatalf("expected empty-cells delete to remove entry, got %+v", res)
		}
		if res.OldCellStopped || codexFake.closed {
			t.Fatal("idless stdio session MUST NOT be closed on a guess")
		}
	})

	t.Run("ambiguous_cells_do_not_backfill_or_close_idless_session", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		grokFake := &fakeGrokStdioSession{sessionID: "g-idless"}
		ui.grokSessions = map[string]grokStdioSessionEntry{
			"dup-bot": {session: grokFake, meshID: "", instanceID: ""},
		}
		cells := extractLocalCells(map[string]any{
			"cells": []any{
				map[string]any{"name": "dup-bot", "mesh_id": "mesh-1", "instance_id": "ins-1", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "dup-bot", "mesh_id": "mesh-2", "instance_id": "ins-2", "local": map[string]any{"state": "running"}},
			},
		})
		ui.syncStdioSessionIDsFromCells(cells, ui.nextSnapSeq())
		if ui.grokSessions["dup-bot"].meshID != "" || ui.grokSessions["dup-bot"].instanceID != "" {
			t.Fatalf("must not backfill ambiguous cell IDs, got %+v", ui.grokSessions["dup-bot"])
		}
		if ui.stopSidebarGrokStdioCell("dup-bot", "mesh-1", "ins-1") || grokFake.closed {
			t.Fatal("idless stdio session MUST NOT be closed on a guess")
		}
	})

	t.Run("multiple_stdio_maps_same_name_do_not_backfill_on_guess", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		cFake := &fakeCodexStdioSession{threadID: "c1"}
		gFake := &fakeGrokStdioSession{sessionID: "g1"}
		ui.codexSessions = map[string]codexStdioSessionEntry{
			"same-bot": {session: cFake},
		}
		ui.grokSessions = map[string]grokStdioSessionEntry{
			"same-bot": {session: gFake},
		}
		cells := extractLocalCells(map[string]any{
			"cells": []any{
				map[string]any{"name": "same-bot", "mesh_id": "mesh-1", "instance_id": "ins-9", "local": map[string]any{"state": "running"}},
			},
		})
		ui.syncStdioSessionIDsFromCells(cells, ui.nextSnapSeq())
		if ui.codexSessions["same-bot"].meshID != "" || ui.grokSessions["same-bot"].meshID != "" {
			t.Fatalf("must not guess which stdio map owns cell when multiple share cell name")
		}
	})

	t.Run("unique_cell_backfills_ids_and_enables_exact_delete", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		cFake := &fakeCodexStdioSession{threadID: "c-late"}
		ui.codexSessions = map[string]codexStdioSessionEntry{
			"late-bot": {session: cFake},
		}
		cells := map[string]any{
			"cells": []any{
				map[string]any{"name": "late-bot", "mesh_id": "mesh-1", "instance_id": "ins-9", "local": map[string]any{"state": "running"}},
			},
		}
		ui.snap = &status.Snapshot{Host: "this computer", Cells: cells}
		ui.syncStdioSessionIDsFromCells(extractLocalCells(cells), ui.nextSnapSeq())
		if ui.codexSessions["late-bot"].meshID != "mesh-1" || ui.codexSessions["late-bot"].instanceID != "ins-9" {
			t.Fatalf("expected unique cell IDs to backfill, got %+v", ui.codexSessions["late-bot"])
		}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{ID: "cell:mesh-1/late-bot", Title: "late-bot", CellName: "late-bot", MeshID: "mesh-1", InstanceID: "ins-9", IsCell: true},
			}
		}
		t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

		delRes := ui.SidebarChatDelete("cell:mesh-1/late-bot", true, "ins-9")
		if !delRes.OK || !delRes.OldCellStopped || !cFake.closed {
			t.Fatalf("expected delete after unique backfill to close session, got res=%+v closed=%v", delRes, cFake.closed)
		}
	})
}
