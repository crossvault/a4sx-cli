package main

import (
	"context"
	"errors"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW2GR_AddOrMergeRegistersSecondaryKeys(t *testing.T) {
	u := newTestSidebarUI(t)
	u.snap = &status.Snapshot{
		Host: "MYHOST",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "worker",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "running"},
				},
			},
		},
	}
	prevExtra := sidebarExtraChatsFn
	prevDiscover := discoverOpenChatsFn
	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		discoverOpenChatsFn = prevDiscover
	})

	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	// Record 1: has InstanceID + SessionID (no cell binding yet).
	// Record 2: different ID, same InstanceID, adds CellName + MeshID.
	// Record 3: different ID, no InstanceID/SessionID, matches Record 2's Host+Mesh+CellName.
	// All three represent the same cell and must collapse into a single row.
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:         "chat:claude:s-1",
				Title:      "Worker cell",
				Program:    sessionbackup.ProgramClaudeCode,
				Harness:    "claude",
				Host:       "MYHOST",
				InstanceID: "inst-1",
				SessionID:  "s-1",
				UpdatedAt:  "2026-12-26T10:00:00Z",
			},
			{
				ID:         "chat:claude:s-1-dup",
				Title:      "Worker cell",
				Program:    sessionbackup.ProgramClaudeCode,
				Harness:    "claude",
				Host:       "MYHOST",
				InstanceID: "inst-1",
				IsCell:     true,
				MeshID:     "mesh-1",
				CellName:   "worker",
				UpdatedAt:  "2026-12-26T10:01:00Z",
			},
			{
				ID:        "cell:mesh-1/worker",
				Title:     "worker",
				Program:   sessionbackup.ProgramClaudeCode,
				Harness:   "claude",
				Host:      "MYHOST",
				IsCell:    true,
				MeshID:    "mesh-1",
				CellName:  "worker",
				Live:      true,
				UpdatedAt: "2026-12-26T10:02:00Z",
			},
		}
	}

	got := u.collectSidebarChats(u.loadSidebarPrefs())
	if len(got) != 1 {
		t.Fatalf("expected all 3 records for the same cell to merge into 1 row, got %d: %+v", len(got), got)
	}
	if !got[0].IsCell || !got[0].Live || got[0].CellName != "worker" {
		t.Fatalf("expected merged item to keep cell+live fields, got %+v", got[0])
	}
}

func TestW2GR_MergeAndSortRFC3339FractionalSeconds(t *testing.T) {
	older := "2026-12-26T10:00:00Z"
	newer := "2026-12-26T10:00:00.500Z"

	merged := mergeSidebarItems(
		SidebarChatItem{ID: "a", UpdatedAt: older},
		SidebarChatItem{ID: "a", UpdatedAt: newer},
	)
	if merged.UpdatedAt != newer {
		t.Fatalf("mergeSidebarItems picked %q over newer %q", merged.UpdatedAt, newer)
	}

	items := []SidebarChatItem{
		{ID: "older", Title: "A", UpdatedAt: older},
		{ID: "newer", Title: "B", UpdatedAt: newer},
	}
	sortSidebarChats(items)
	if items[0].ID != "newer" {
		t.Fatalf("sortSidebarChats put %q first instead of newer %q", items[0].ID, "newer")
	}
}

func TestW2GR_DeleteSidebarChatDoesNotHideCellWhenStopFails(t *testing.T) {
	u := newTestSidebarUI(t)
	u.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "busy",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "running"},
				},
			},
		},
	}
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "cell:mesh-1/busy", Title: "busy", CellName: "busy", IsCell: true},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })
	u.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		return errors.New("cell process did not exit")
	}

	res := u.DeleteSidebarChat("cell:mesh-1/busy", "busy", true, true)
	if res.OK || res.Deleted {
		t.Fatalf("expected DeleteSidebarChat to refuse hiding a cell when stopping it fails, got %+v", res)
	}
	hidden := readHiddenSidebarChats(u.statePrefsDir())
	if hidden["cell:mesh-1/busy"] {
		t.Fatalf("cell was hidden from sidebar even though stopping it failed")
	}
}
