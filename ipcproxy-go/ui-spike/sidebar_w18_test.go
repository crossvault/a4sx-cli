package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW18RelaunchRefusesReusedName(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w18-reused.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
			{ID: "codex", Name: sessionbackup.ProgramCodex, Installed: true},
		}
	}

	// User saw build-bot with ins-OLD; live snapshot now has a replacement build-bot with ins-NEW.
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-NEW",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:          "cell:mesh-1/build-bot",
				Title:       "build-bot",
				Program:     sessionbackup.ProgramClaudeCode,
				Harness:     "claude",
				CellName:    "build-bot",
				MeshID:      "mesh-1",
				InstanceID:  "ins-NEW",
				HistoryPath: histPath,
				Folder:      workDir,
				IsCell:      true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	oldFake := &fakeCodexStdioSession{threadID: "t-old"}
	newFake := &fakeCodexStdioSession{threadID: "t-new"}
	ui.codexSessions = map[string]codexStdioSessionEntry{
		"build-bot": {session: newFake, meshID: "mesh-1", instanceID: "ins-NEW"},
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

	res := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:mesh-1/build-bot",
		TargetProgram:         sessionbackup.ProgramCodex,
		MeshID:                "mesh-1",
		InstanceID:            "ins-OLD",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if res.OK || res.OldCellStopped {
		t.Fatalf("expected reused-name relaunch to be refused, got %+v", res)
	}
	if res.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("Detail = %q, want %q", res.Detail, SidebarDeleteCellNotFoundErr)
	}
	if stopCalled || launchCalled {
		t.Fatalf("stop/launch must NOT run on reused name (stop=%v launch=%v)", stopCalled, launchCalled)
	}
	if oldFake.closed || newFake.closed {
		t.Fatalf("neither old nor new stdio session may be closed on refusal (old=%v new=%v)", oldFake.closed, newFake.closed)
	}
}

func TestW18RelaunchRefusesEmptyShownIDWhenLiveHasID(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w18-empty-shown.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
			{ID: "codex", Name: sessionbackup.ProgramCodex, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-LIVE",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	// Even though the refreshed sidebar row now carries ins-LIVE, the request
	// came from a dialog showing empty instance_id.
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:          "cell:mesh-1/build-bot",
				Title:       "build-bot",
				Program:     sessionbackup.ProgramClaudeCode,
				Harness:     "claude",
				CellName:    "build-bot",
				MeshID:      "mesh-1",
				InstanceID:  "ins-LIVE",
				HistoryPath: histPath,
				Folder:      workDir,
				IsCell:      true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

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

	res := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:mesh-1/build-bot",
		TargetProgram:         sessionbackup.ProgramCodex,
		MeshID:                "mesh-1",
		InstanceID:            "",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if res.OK || res.OldCellStopped {
		t.Fatalf("expected empty shown instance_id to be refused when live cell has one, got %+v", res)
	}
	if res.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("Detail = %q, want %q", res.Detail, SidebarDeleteCellNotFoundErr)
	}
	if stopCalled || launchCalled {
		t.Fatalf("stop/launch must NOT run (stop=%v launch=%v)", stopCalled, launchCalled)
	}
}

func TestW18RelaunchBackfillOnlyFromNewSnapshot(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w18-backfill.jsonl")
	workDir := t.TempDir()

	var sessions []*fakeCodexStdioSession
	ui.codexBinaryFn = func() (string, error) { return "codex.exe", nil }
	ui.startCodexStdioFn = func(_ context.Context, _ harness.CodexStdioConfig) (codexStdioStarterSession, error) {
		s := &fakeCodexStdioSession{threadID: "t-w18"}
		sessions = append(sessions, s)
		return s, nil
	}
	ui.launchCellFn = func(ctx context.Context, req SidebarCellExecRequest) error {
		return ui.startSidebarCodexStdioCell(ctx, req)
	}

	// Gate an in-flight snapshot started BEFORE relaunch that still contains ins-OLD.
	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})
	updateDone := make(chan status.Snapshot, 1)
	nextSnap := make(chan status.Snapshot, 1)

	snapCall := 0
	ui.takeFn = func(_ status.Amdx) status.Snapshot {
		snapCall++
		if snapCall == 1 {
			close(inFlightStarted)
			<-releaseInFlight
			return status.Snapshot{
				Host: "this computer",
				Cells: map[string]any{
					"cells": []any{
						map[string]any{
							"name":        "codex-bot",
							"mesh_id":     "mesh-1",
							"instance_id": "ins-OLD",
							"local":       map[string]any{"state": "running"},
						},
					},
				},
			}
		}
		return <-nextSnap
	}
	ui.onUpdate = func(s status.Snapshot) {
		select {
		case updateDone <- s:
		default:
		}
	}

	// Seed active old session with ins-OLD and snapshot still showing ins-OLD.
	oldSnap := status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "codex-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-OLD",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	ui.snap = &oldSnap
	oldSess := &fakeCodexStdioSession{threadID: "t-old"}
	ui.codexSessions = map[string]codexStdioSessionEntry{
		"codex-bot": {session: oldSess, meshID: "mesh-1", instanceID: "ins-OLD"},
	}

	// Start the pre-launch snapshot so it is in flight when the relaunch runs.
	ui.refresh()
	select {
	case <-inFlightStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight snapshot to start")
	}

	// Relaunch while ins-OLD is still in ui.snap and in-flight refresh is running.
	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                   "cell:mesh-1/codex-bot",
		Title:                    "codex-bot",
		HistoryPath:              histPath,
		WorkDir:                  workDir,
		SourceProgram:            sessionbackup.ProgramCodex,
		TargetProgram:            sessionbackup.ProgramCodex,
		CellName:                 "codex-bot",
		MeshID:                   "mesh-1",
		InstanceID:               "ins-OLD",
		IsCell:                   true,
		RunningHost:              "this computer",
		AcceptFirstLaunchConsent: true,
		ConfirmedStop:            true,
	})
	if !res.OK || !res.OldCellStopped {
		t.Fatalf("relaunch failed: %+v", res)
	}
	if !oldSess.closed {
		t.Fatal("expected old session to be closed on relaunch")
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 new session, got %d", len(sessions))
	}

	// Immediately after launch, the new session MUST NOT have ins-OLD.
	if got := ui.codexSessions["codex-bot"]; got.instanceID != "" {
		t.Fatalf("new session was polluted with old instance_id immediately after launch: %+v", got)
	}

	// Now let the pre-launch in-flight snapshot (containing ins-OLD) complete.
	// Prepare a second snapshot (started strictly after launch) with ins-NEW.
	nextSnap <- status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "codex-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-NEW",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	close(releaseInFlight)

	// Wait for the stale in-flight snapshot to finish and the coalesced new snapshot to finish.
	for i := 0; i < 2; i++ {
		select {
		case <-updateDone:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for snapshot update %d", i+1)
		}
	}

	// Verify the new session received ins-NEW (never ins-OLD).
	got := ui.codexSessions["codex-bot"]
	if got.meshID != "mesh-1" || got.instanceID != "ins-NEW" {
		t.Fatalf("new session IDs = (%q, %q), want (mesh-1, ins-NEW)", got.meshID, got.instanceID)
	}

	// Delete with ins-NEW must close the new session.
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:         "cell:mesh-1/codex-bot",
				Title:      "codex-bot",
				CellName:   "codex-bot",
				MeshID:     "mesh-1",
				InstanceID: "ins-NEW",
				IsCell:     true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	delRes := ui.SidebarChatDelete("cell:mesh-1/codex-bot", true, "ins-NEW")
	if !delRes.OK || !delRes.OldCellStopped || !sessions[0].closed {
		t.Fatalf("expected delete with ins-NEW to close new session, got res=%+v closed=%v", delRes, sessions[0].closed)
	}
}

func TestW18SidebarJSPassesShownIDsThroughDialogs(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	src := string(b)
	if !strings.Contains(src, "mesh_id: chat.mesh_id || \"\"") {
		t.Fatal("executeLaunchAsCell must pass mesh_id: chat.mesh_id || \"\"")
	}
	if !strings.Contains(src, "instance_id: chat.instance_id || \"\"") {
		t.Fatal("executeLaunchAsCell must pass instance_id: chat.instance_id || \"\"")
	}
	if !strings.Contains(src, "confirmFirstLaunchConsent(chat, targetProgram, stopExistingConfirmed)") {
		t.Fatal("consent dialog must preserve chat")
	}
	if !strings.Contains(src, "confirmStopAndRelaunch(chat, targetProgram, consentAccepted)") {
		t.Fatal("stop dialog must preserve chat")
	}
}

func TestW18RelaunchRefusesReusedNameClaudeCode(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w18-reused-claude.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-NEW",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:          "cell:mesh-1/build-bot",
				Title:       "build-bot",
				Program:     sessionbackup.ProgramClaudeCode,
				Harness:     "claude",
				CellName:    "build-bot",
				MeshID:      "mesh-1",
				InstanceID:  "ins-NEW",
				HistoryPath: histPath,
				Folder:      workDir,
				IsCell:      true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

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

	res := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:mesh-1/build-bot",
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		MeshID:                "mesh-1",
		InstanceID:            "ins-OLD",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if res.OK || res.OldCellStopped {
		t.Fatalf("expected reused-name relaunch to be refused, got %+v", res)
	}
	if res.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("Detail = %q, want %q", res.Detail, SidebarDeleteCellNotFoundErr)
	}
	if stopCalled || launchCalled {
		t.Fatalf("stop/launch must NOT run on reused name (stop=%v launch=%v)", stopCalled, launchCalled)
	}
}

func TestW18RelaunchRefusesEmptyShownIDWhenLiveHasIDClaudeCode(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "w18-empty-shown-claude.jsonl")
	workDir := t.TempDir()

	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: sessionbackup.ProgramClaudeCode, Installed: true},
		}
	}

	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-LIVE",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}

	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:          "cell:mesh-1/build-bot",
				Title:       "build-bot",
				Program:     sessionbackup.ProgramClaudeCode,
				Harness:     "claude",
				CellName:    "build-bot",
				MeshID:      "mesh-1",
				InstanceID:  "ins-LIVE",
				HistoryPath: histPath,
				Folder:      workDir,
				IsCell:      true,
			},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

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

	res := ui.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:mesh-1/build-bot",
		TargetProgram:         sessionbackup.ProgramClaudeCode,
		MeshID:                "mesh-1",
		InstanceID:            "",
		ConsentAccepted:       true,
		StopExistingConfirmed: true,
	})
	if res.OK || res.OldCellStopped {
		t.Fatalf("expected empty shown instance_id to be refused when live cell has one, got %+v", res)
	}
	if res.Detail != SidebarDeleteCellNotFoundErr {
		t.Fatalf("Detail = %q, want %q", res.Detail, SidebarDeleteCellNotFoundErr)
	}
	if stopCalled || launchCalled {
		t.Fatalf("stop/launch must NOT run (stop=%v launch=%v)", stopCalled, launchCalled)
	}
}
