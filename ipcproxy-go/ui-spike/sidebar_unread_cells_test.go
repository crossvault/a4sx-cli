package main

import (
	"context"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// A list that couldn't be read is empty too. It must not count as "the cell is gone".
func TestUnreadCellListStopsAndRemovesNothing(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	if !cellLaunchSupportedOnOS("codex", runtime.GOOS) {
		t.Skipf("codex cell launch not supported on %s", runtime.GOOS)
	}
	for name, snap := range map[string]*status.Snapshot{
		"read failed":     {Host: "this computer", Errors: map[string]string{"cells": "timed out"}},
		"failed, old way": {Host: "this computer", Cells: map[string]any{"cells": []any{}}, Errors: map[string]string{"cells": "timed out"}},
		"strange answer":  {Host: "this computer", Cells: map[string]any{"error": "x"}},
		"nothing read":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			ui, _ := newTestSidebarLaunchUI(t)
			installTestSidebarLaunchers(t, ui, true, true)
			ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
				return []status.HarnessInfo{
					{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
					{ID: "codex", Name: sessionbackup.ProgramCodex, Installed: true},
				}
			}
			ui.snap = snap
			hist, _ := writeTestClaudeHistory(t, t.TempDir(), "unread.jsonl")
			item := SidebarChatItem{
				ID: "cell:mesh-1/build-bot", Title: "build-bot", CellName: "build-bot", IsCell: true,
				Program: sessionbackup.ProgramClaudeCode, Harness: "claude",
				MeshID: "mesh-1", InstanceID: "ins-7", HistoryPath: hist, Folder: t.TempDir(),
			}
			prev := sidebarExtraChatsFn
			sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem { return []SidebarChatItem{item} }
			t.Cleanup(func() { sidebarExtraChatsFn = prev })
			ran := false
			ui.stopLiveCellFn = func(_ context.Context, _, _ string) error { ran = true; return nil }
			ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error { ran = true; return nil }
			direct := &fakeCodexStdioSession{threadID: "t"}
			ui.codexSessions = map[string]codexStdioSessionEntry{
				"build-bot": {session: direct, meshID: "mesh-1", instanceID: "ins-7"},
			}

			del := ui.SidebarChatDelete(item.ID, true, "ins-7")
			if del.OK || del.Detail != SidebarCellListUnreadErr {
				t.Errorf("delete: %+v", del)
			}
			if readHiddenSidebarChats(ui.statePrefsDir())[item.ID] {
				t.Error("the entry was removed from the sidebar")
			}
			again := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
				ChatID: item.ID, TargetProgram: sessionbackup.ProgramCodex, MeshID: "mesh-1", InstanceID: "ins-7",
				ConsentAccepted: true, StopExistingConfirmed: true,
			})
			if again.OK || again.Detail != SidebarCellListUnreadErr {
				t.Errorf("start again: %+v", again)
			}
			if ran || direct.closed {
				t.Errorf("something was stopped or started: ran=%v closed=%v", ran, direct.closed)
			}
		})
	}
}

func TestUnreadCellListStopsAndRemovesNothingClaudeCode(t *testing.T) {
	for name, snap := range map[string]*status.Snapshot{
		"read failed":     {Host: "this computer", Errors: map[string]string{"cells": "timed out"}},
		"failed, old way": {Host: "this computer", Cells: map[string]any{"cells": []any{}}, Errors: map[string]string{"cells": "timed out"}},
		"strange answer":  {Host: "this computer", Cells: map[string]any{"error": "x"}},
		"nothing read":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			ui, _ := newTestSidebarLaunchUI(t)
			installTestSidebarLaunchers(t, ui, true, true)
			ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
				return []status.HarnessInfo{
					{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
				}
			}
			ui.snap = snap
			hist, _ := writeTestClaudeHistory(t, t.TempDir(), "unread-claude.jsonl")
			item := SidebarChatItem{
				ID: "cell:mesh-1/build-bot", Title: "build-bot", CellName: "build-bot", IsCell: true,
				Program: sessionbackup.ProgramClaudeCode, Harness: "claude",
				MeshID: "mesh-1", InstanceID: "ins-7", HistoryPath: hist, Folder: t.TempDir(),
			}
			prev := sidebarExtraChatsFn
			sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem { return []SidebarChatItem{item} }
			t.Cleanup(func() { sidebarExtraChatsFn = prev })
			ran := false
			ui.stopLiveCellFn = func(_ context.Context, _, _ string) error { ran = true; return nil }
			ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error { ran = true; return nil }

			del := ui.SidebarChatDelete(item.ID, true, "ins-7")
			if del.OK || del.Detail != SidebarCellListUnreadErr {
				t.Errorf("delete: %+v", del)
			}
			if readHiddenSidebarChats(ui.statePrefsDir())[item.ID] {
				t.Error("the entry was removed from the sidebar")
			}
			again := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
				ChatID: item.ID, TargetProgram: sessionbackup.ProgramClaudeCode, MeshID: "mesh-1", InstanceID: "ins-7",
				ConsentAccepted: true, StopExistingConfirmed: true,
			})
			if again.OK || (again.Detail != SidebarCellListUnreadErr && again.Code != "not_local") {
				t.Errorf("start again: %+v", again)
			}
			if ran {
				t.Errorf("something was stopped or started: ran=%v", ran)
			}
		})
	}
}
