package main

import (
	"context"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// TestLaunchChatAsCellCursorRefusedWithoutStoppingRunningCell covers finding 05(a):
// Cursor is read-only; attempting "Launch as cell" with a Cursor target MUST fail
// BEFORE stopping any running cell.
func TestLaunchChatAsCellCursorRefusedWithoutStoppingRunningCell(t *testing.T) {
	stopCalled := false
	launchCalled := false
	snap := status.Snapshot{
		Host: "workstation-1",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "coder",
					"mesh_id":     "msh_Studio01",
					"instance_id": "ins_Coder001",
					"harness":     "claude",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	ui := &UI{
		prefsDir: t.TempDir(),
		snap:     &snap,
		stopLiveCellFn: func(context.Context, string, string) error {
			stopCalled = true
			return nil
		},
		launchCellFn: func(context.Context, SidebarCellExecRequest) error {
			launchCalled = true
			return nil
		},
	}

	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                   "chat-1",
		Title:                    "Coder",
		CellName:                 "coder",
		MeshID:                   "msh_Studio01",
		InstanceID:               "ins_Coder001",
		SourceProgram:            sessionbackup.ProgramClaudeCode,
		TargetProgram:            sessionbackup.ProgramCursor,
		IsCell:                   true,
		ConfirmedStop:            true,
		AcceptFirstLaunchConsent: true,
		Turns: []sessionbackup.ConversationTurn{
			{Role: "user", Text: "hello"},
		},
	})
	if res.OK {
		t.Fatalf("expected LaunchChatAsCell with Cursor target to fail, got %+v", res)
	}
	if !res.OldChatPreserved {
		t.Fatalf("expected OldChatPreserved=true, got %+v", res)
	}
	if stopCalled {
		t.Fatal("SAFETY VIOLATION: stopLiveCellFn was called for read-only Cursor target!")
	}
	if launchCalled {
		t.Fatal("SAFETY VIOLATION: launchCellFn was called for read-only Cursor target!")
	}
}
