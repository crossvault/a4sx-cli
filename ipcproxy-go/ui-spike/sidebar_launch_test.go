package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func writeTestClaudeHistory(t *testing.T, dir, name string) (string, []byte) {
	t.Helper()
	path := filepath.Join(dir, name)
	content := strings.Join([]string{
		`{"type":"user","message":{"role":"user","content":"Audit the sidebar launch flow"},"timestamp":"2026-12-26T09:00:00Z"}`,
		`{"type":"assistant","message":{"role":"assistant","content":"Checked consent, stop-before-switch, and fresh session IDs."},"timestamp":"2026-12-26T09:00:05Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write test history: %v", err)
	}
	return path, []byte(content)
}

func newTestSidebarLaunchUI(t *testing.T) (*UI, sessionbackup.HarnessPaths) {
	t.Helper()
	root := t.TempDir()
	paths := sessionbackup.HarnessPaths{
		ClaudeDir:             filepath.Join(root, "claude"),
		CodexHome:             filepath.Join(root, "codex"),
		OpenCodeDataDir:       filepath.Join(root, "opencode"),
		GrokHome:              filepath.Join(root, "grok"),
		AntigravityRestoreDir: filepath.Join(root, "antigravity"),
		StateDir:              filepath.Join(root, "state"),
	}
	ui := &UI{
		prefsDir:         filepath.Join(root, "prefs"),
		savedNowFn:       func() time.Time { return time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC) },
		restorePathsFn:   func() sessionbackup.HarnessPaths { return paths },
		activeSessionsFn: func() []string { return []string{"orig-running-chat-001"} },
	}
	return ui, paths
}

func TestSidebarLaunchFirstLaunchConsent(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, origBytes := writeTestClaudeHistory(t, t.TempDir(), "orig-running-chat-001.jsonl")
	workDir := t.TempDir()

	launchCalls := 0
	ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
		launchCalls++
		return nil
	}

	// 1. First attempt without consent must pause with plain explanation and touch nothing.
	res1 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "orig-running-chat-001",
		Title:         "Sidebar Audit",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramClaudeCode,
		CellName:      "sidebar-audit",
	})
	if res1.OK {
		t.Fatalf("expected first launch without consent to fail, got OK")
	}
	if !res1.NeedsFirstLaunchConsent {
		t.Fatalf("expected NeedsFirstLaunchConsent=true, got %+v", res1)
	}
	if res1.FirstLaunchConsentTitle == "" || res1.FirstLaunchConsentBody == "" {
		t.Fatalf("expected plain consent title and body, got title=%q body=%q", res1.FirstLaunchConsentTitle, res1.FirstLaunchConsentBody)
	}
	if !strings.Contains(strings.ToLower(res1.FirstLaunchConsentBody), "cell") {
		t.Fatalf("consent explanation should explain what a cell may do: %q", res1.FirstLaunchConsentBody)
	}
	if launchCalls != 0 {
		t.Fatalf("launchCellFn must not be called before consent, got %d calls", launchCalls)
	}
	if ui.HasCellLaunchConsent() {
		t.Fatalf("consent should not be persisted before user accepts")
	}

	// 2. Accepting consent persists it and completes the launch.
	res2 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:                   "orig-running-chat-001",
		Title:                    "Sidebar Audit",
		HistoryPath:              histPath,
		WorkDir:                  workDir,
		SourceProgram:            sessionbackup.ProgramClaudeCode,
		TargetProgram:            sessionbackup.ProgramClaudeCode,
		CellName:                 "sidebar-audit",
		AcceptFirstLaunchConsent: true,
	})
	if !res2.OK {
		t.Fatalf("expected launch after consent to succeed, got error: %q", res2.Error)
	}
	if !ui.HasCellLaunchConsent() {
		t.Fatalf("expected consent to be persisted after accepting")
	}
	if launchCalls != 1 {
		t.Fatalf("expected 1 launchCellFn call, got %d", launchCalls)
	}

	// 3. Subsequent launch WITHOUT AcceptFirstLaunchConsent must succeed (asked once!).
	res3 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "orig-running-chat-001",
		Title:         "Sidebar Audit",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramClaudeCode,
		CellName:      "sidebar-audit",
	})
	if !res3.OK || res3.NeedsFirstLaunchConsent {
		t.Fatalf("second launch should not re-ask consent: ok=%v needs=%v err=%q", res3.OK, res3.NeedsFirstLaunchConsent, res3.Error)
	}
	if launchCalls != 2 {
		t.Fatalf("expected 2 launchCellFn calls, got %d", launchCalls)
	}

	// Original history file must remain byte-for-byte untouched.
	afterBytes, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("read original history: %v", err)
	}
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("original chat history was modified")
	}
}

func TestSidebarLaunchSameProgram(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	histPath, origBytes := writeTestClaudeHistory(t, t.TempDir(), "orig-running-chat-001.jsonl")
	workDir := t.TempDir()

	var captured SidebarCellExecRequest
	ui.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		captured = req
		return nil
	}

	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "orig-running-chat-001",
		Title:         "Release Check",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramClaudeCode,
		CellName:      "release-check",
	})
	if !res.OK {
		t.Fatalf("same-program launch failed: %q", res.Error)
	}
	if res.Mode != string(sessionbackup.RestoreModeCell) {
		t.Fatalf("mode = %q, want %q", res.Mode, sessionbackup.RestoreModeCell)
	}
	if res.Program != sessionbackup.ProgramClaudeCode || res.HarnessKey != "claude" {
		t.Fatalf("program/harness = %q/%q, want Claude Code/claude", res.Program, res.HarnessKey)
	}
	if res.CrossProgram {
		t.Fatalf("expected CrossProgram=false for same-program launch")
	}
	if res.SessionID == "" || res.SessionID == "orig-running-chat-001" {
		t.Fatalf("expected fresh non-conflicting session ID, got %q", res.SessionID)
	}
	if res.TurnsRestored != 2 {
		t.Fatalf("TurnsRestored = %d, want 2", res.TurnsRestored)
	}
	if !res.OldChatPreserved {
		t.Fatalf("expected OldChatPreserved=true")
	}
	if _, err := os.Stat(res.RestoredPath); err != nil {
		t.Fatalf("restored session file missing at %q: %v", res.RestoredPath, err)
	}
	if _, err := os.Stat(filepath.Join(res.CellSlotDir, "restore_slot.json")); err != nil {
		t.Fatalf("restore_slot.json missing in %q: %v", res.CellSlotDir, err)
	}
	cmdStr := strings.Join(captured.LaunchCommand, " ")
	if !strings.Contains(cmdStr, "a4sx launch --cell release-check") || !strings.Contains(cmdStr, res.SessionID) {
		t.Fatalf("unexpected launch command: %q", cmdStr)
	}

	afterBytes, _ := os.ReadFile(histPath)
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("original history file must remain untouched")
	}
}

func TestSidebarLaunchCrossProgramClaudeToCodex(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, paths := newTestSidebarLaunchUI(t)
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	histPath, origBytes := writeTestClaudeHistory(t, t.TempDir(), "orig-running-chat-001.jsonl")
	workDir := t.TempDir()

	var captured SidebarCellExecRequest
	ui.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		captured = req
		return nil
	}

	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "orig-running-chat-001",
		Title:         "Cross Program Migration",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramCodex,
		CellName:      "cross-prog",
	})
	if !res.OK {
		t.Fatalf("cross-program Claude->Codex launch failed: %q", res.Error)
	}
	if !res.CrossProgram {
		t.Fatalf("expected CrossProgram=true for Claude -> Codex")
	}
	if res.Program != sessionbackup.ProgramCodex || res.HarnessKey != "codex" {
		t.Fatalf("program/harness = %q/%q, want Codex/codex", res.Program, res.HarnessKey)
	}
	if res.SessionID == "" || res.SessionID == "orig-running-chat-001" {
		t.Fatalf("expected fresh non-conflicting session ID, got %q", res.SessionID)
	}
	if res.TurnsRestored != 2 {
		t.Fatalf("TurnsRestored = %d, want 2", res.TurnsRestored)
	}
	if !strings.HasPrefix(res.RestoredPath, paths.CodexHome) {
		t.Fatalf("restored path %q should be inside CodexHome %q", res.RestoredPath, paths.CodexHome)
	}
	restoredBytes, err := os.ReadFile(res.RestoredPath)
	if err != nil {
		t.Fatalf("read restored Codex file: %v", err)
	}
	if !strings.Contains(string(restoredBytes), "Audit the sidebar launch flow") ||
		!strings.Contains(string(restoredBytes), "Checked consent, stop-before-switch, and fresh session IDs.") {
		t.Fatalf("restored Codex session missing carried-over turns: %s", string(restoredBytes))
	}
	cmdStr := strings.Join(captured.LaunchCommand, " ")
	if !strings.Contains(cmdStr, "a4sx launch --cell cross-prog --harness codex -- resume "+res.SessionID) {
		t.Fatalf("unexpected Codex cell launch command: %q", cmdStr)
	}

	afterBytes, _ := os.ReadFile(histPath)
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("original Claude history file was modified during cross-program carry-over")
	}
}

func TestSidebarLaunchAlreadyCellStopConfirmThenSwitch(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "cell-live-001.jsonl")
	workDir := t.TempDir()

	var events []string
	ui.stopLiveCellFn = func(_ context.Context, host, cellName string) error {
		events = append(events, "stop:"+host+":"+cellName)
		return nil
	}
	ui.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		events = append(events, "launch:"+req.HarnessKey+":"+req.CellName)
		return nil
	}

	// 1. Without ConfirmedStop: must refuse, name the running cell & host, and neither stop nor launch.
	res1 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "cell-live-001",
		Title:         "Ops Helper",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramCodex,
		CellName:      "ops-helper",
		IsCell:        true,
		RunningHost:   "Studio-Mac",
		ConfirmedStop: false,
	})
	if res1.OK {
		t.Fatalf("expected already-a-cell switch without ConfirmedStop to require confirmation")
	}
	if !res1.NeedsStopConfirm {
		t.Fatalf("expected NeedsStopConfirm=true, got %+v", res1)
	}
	if res1.RunningCellName != "ops-helper" || res1.RunningHost != "Studio-Mac" {
		t.Fatalf("running cell/host = %q/%q, want ops-helper/Studio-Mac", res1.RunningCellName, res1.RunningHost)
	}
	if !strings.Contains(res1.Error, "ops-helper") || !strings.Contains(res1.Error, "Studio-Mac") {
		t.Fatalf("stop confirmation error must name cell and host, got: %q", res1.Error)
	}
	if len(events) != 0 {
		t.Fatalf("expected zero side effects before stop confirmation, got %v", events)
	}

	// 2. With ConfirmedStop: must stop old cell BEFORE launching in target program.
	ui.snap = &status.Snapshot{
		Host: "Studio-Mac",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "ops-helper",
					"mesh_id":     "mesh-1",
					"instance_id": "ins-ops-1",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	res2 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "cell-live-001",
		Title:         "Ops Helper",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramCodex,
		CellName:      "ops-helper",
		MeshID:        "mesh-1",
		InstanceID:    "ins-ops-1",
		IsCell:        true,
		RunningHost:   "Studio-Mac",
		ConfirmedStop: true,
	})
	if !res2.OK {
		t.Fatalf("confirmed cell switch failed: %q", res2.Error)
	}
	if !res2.OldCellStopped || !res2.CrossProgram {
		t.Fatalf("expected OldCellStopped=true and CrossProgram=true, got %+v", res2)
	}
	wantEvents := []string{"stop:Studio-Mac:ops-helper", "launch:codex:ops-helper"}
	if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("event order = %v, want %v", events, wantEvents)
	}

	// 3. If stopping the old cell fails, launchCellFn must NOT be called.
	events = nil
	ui.stopLiveCellFn = func(_ context.Context, host, cellName string) error {
		events = append(events, "stop-fail:"+cellName)
		return errors.New("host unreachable")
	}
	res3 := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "cell-live-001",
		Title:         "Ops Helper",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramCodex,
		CellName:      "ops-helper",
		MeshID:        "mesh-1",
		InstanceID:    "ins-ops-1",
		IsCell:        true,
		RunningHost:   "Studio-Mac",
		ConfirmedStop: true,
	})
	if res3.OK {
		t.Fatalf("expected switch to fail when old cell stop fails")
	}
	if len(events) != 1 || events[0] != "stop-fail:ops-helper" {
		t.Fatalf("launch must not run if stop failed; events=%v", events)
	}
}

func TestSidebarLaunchOpenChatPlain(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, paths := newTestSidebarLaunchUI(t)
	histPath, origBytes := writeTestClaudeHistory(t, t.TempDir(), "orig-running-chat-001.jsonl")
	workDir := t.TempDir()

	cellLaunchCalls := 0
	ui.launchCellFn = func(_ context.Context, _ SidebarCellExecRequest) error {
		cellLaunchCalls++
		return nil
	}
	var capturedPlain SidebarPlainExecRequest
	plainCalls := 0
	ui.openPlainFn = func(_ context.Context, req SidebarPlainExecRequest) error {
		plainCalls++
		capturedPlain = req
		return nil
	}

	// Plain open must NOT require cell consent and must NOT start a cell.
	res := ui.OpenChatPlain("orig-running-chat-001", histPath, workDir, sessionbackup.ProgramCodex)
	if !res.OK {
		t.Fatalf("OpenChatPlain failed: %q", res.Error)
	}
	if res.Mode != string(sessionbackup.RestoreModeProgram) {
		t.Fatalf("mode = %q, want %q", res.Mode, sessionbackup.RestoreModeProgram)
	}
	if res.Program != sessionbackup.ProgramCodex || res.HarnessKey != "codex" {
		t.Fatalf("program/harness = %q/%q, want Codex/codex", res.Program, res.HarnessKey)
	}
	if res.SessionID == "" || res.SessionID == "orig-running-chat-001" {
		t.Fatalf("expected fresh non-conflicting session ID, got %q", res.SessionID)
	}
	if res.CellSlotDir != "" {
		t.Fatalf("plain open must not create a cell slot, got %q", res.CellSlotDir)
	}
	if cellLaunchCalls != 0 {
		t.Fatalf("plain open must not call launchCellFn, got %d calls", cellLaunchCalls)
	}
	if plainCalls != 1 {
		t.Fatalf("expected 1 openPlainFn call, got %d", plainCalls)
	}
	cmdStr := strings.Join(capturedPlain.LaunchCommand, " ")
	if cmdStr != "codex resume "+res.SessionID {
		t.Fatalf("plain launch command = %q, want %q", cmdStr, "codex resume "+res.SessionID)
	}
	if !strings.HasPrefix(res.RestoredPath, paths.CodexHome) {
		t.Fatalf("restored path %q should be in CodexHome %q", res.RestoredPath, paths.CodexHome)
	}

	afterBytes, _ := os.ReadFile(histPath)
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("original history file must remain untouched")
	}
}

func TestSidebarLaunchDeleteSidebarChat(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	histPath, origBytes := writeTestClaudeHistory(t, t.TempDir(), "chat-del-001.jsonl")

	// 1. Unconfirmed delete of a regular chat must refuse and state what goes & what stays.
	res1 := ui.DeleteSidebarChat("chat-del-001", "Design Notes", false, false)
	if res1.OK || res1.Deleted {
		t.Fatalf("unconfirmed delete must fail: %+v", res1)
	}
	if !res1.NeedsConfirm {
		t.Fatalf("expected NeedsConfirm=true")
	}
	if res1.WhatGoes == "" || res1.WhatStays == "" {
		t.Fatalf("expected non-empty WhatGoes and WhatStays, got %+v", res1)
	}
	if !strings.Contains(res1.ConfirmBody, "Design Notes") ||
		!strings.Contains(res1.ConfirmBody, res1.WhatGoes) ||
		!strings.Contains(res1.ConfirmBody, res1.WhatStays) {
		t.Fatalf("ConfirmBody must name title, what goes, and what stays: %q", res1.ConfirmBody)
	}

	// 2. Unconfirmed delete of a cell must also refuse and mention stopping the cell.
	res2 := ui.DeleteSidebarChat("cell-del-002", "Build Bot", true, false)
	if res2.OK || !res2.NeedsConfirm {
		t.Fatalf("unconfirmed cell delete must require confirm: %+v", res2)
	}
	if !strings.Contains(strings.ToLower(res2.WhatGoes), "stopped") {
		t.Fatalf("cell delete WhatGoes should mention stopping the cell: %q", res2.WhatGoes)
	}
	if !strings.Contains(strings.ToLower(res2.WhatStays), "untouched") {
		t.Fatalf("cell delete WhatStays should reassure local files stay untouched: %q", res2.WhatStays)
	}

	// 3. Confirmed delete of a regular chat persists hidden ID and leaves history untouched.
	res3 := ui.DeleteSidebarChat("chat-del-001", "Design Notes", false, true)
	if !res3.OK || !res3.Deleted {
		t.Fatalf("confirmed chat delete failed: %+v", res3)
	}
	hiddenRaw, err := os.ReadFile(filepath.Join(ui.prefsDir, sidebarHiddenFilename))
	if err != nil {
		t.Fatalf("read sidebar-hidden.json: %v", err)
	}
	var hidden sidebarHiddenState
	if err := json.Unmarshal(hiddenRaw, &hidden); err != nil {
		t.Fatalf("unmarshal sidebar-hidden.json: %v", err)
	}
	if len(hidden.ChatIDs) != 1 || hidden.ChatIDs[0] != "chat-del-001" {
		t.Fatalf("hidden chat IDs = %v, want [chat-del-001]", hidden.ChatIDs)
	}
	afterBytes, _ := os.ReadFile(histPath)
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("local chat history file must remain untouched on sidebar delete")
	}

	// 4. Confirmed delete of a cell stops the cell and removes it from sidebar.
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "Build Bot",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "running"},
				},
			},
		},
	}
	prevExtraDel := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "cell-del-002", Title: "Build Bot", CellName: "Build Bot", IsCell: true},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtraDel })
	stoppedCell := ""
	ui.stopLiveCellFn = func(_ context.Context, _, cellName string) error {
		stoppedCell = cellName
		return nil
	}
	res4 := ui.DeleteSidebarChat("cell-del-002", "Build Bot", true, true)
	if !res4.OK || !res4.Deleted || !res4.CellStopped {
		t.Fatalf("confirmed cell delete failed: %+v", res4)
	}
	if stoppedCell != "Build Bot" {
		t.Fatalf("stoppedCell = %q, want %q", stoppedCell, "Build Bot")
	}
}

func TestW13DeleteSidebarChatNotFoundRefusesWithoutTitleFallback(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	stopCalled := false
	ui.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalled = true
		return nil
	}
	res := ui.DeleteSidebarChat("cell:missing/gone", "Dangerous Display Title", true, true)
	if res.OK || res.Deleted || res.CellStopped {
		t.Fatalf("expected missing cell delete to be refused, got %+v", res)
	}
	if stopCalled {
		t.Fatalf("must NOT call stopLiveCellFn with Title/ID fallback when cell is not found")
	}
	want := "Couldn't find this cell any more, so nothing was stopped or removed."
	if res.Error != want {
		t.Fatalf("Error = %q, want %q", res.Error, want)
	}
	if readHiddenSidebarChats(ui.statePrefsDir())["cell:missing/gone"] {
		t.Fatalf("missing cell must not be hidden when not found")
	}
}

func TestW15DeleteSidebarChatReusedNameDifferentInstanceID(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "build-bot",
					"mesh_id":     "mesh-1",
					"instance_id": "ins_NEW",
					"local":       map[string]any{"state": "running"},
				},
			},
		},
	}
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:         "cell:mesh-1/build-bot",
				Title:      "build-bot",
				CellName:   "build-bot",
				MeshID:     "mesh-1",
				InstanceID: "ins_OLD",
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

	res := ui.DeleteSidebarChat("cell:mesh-1/build-bot", "build-bot", true, true)
	if res.OK || res.Deleted || res.CellStopped {
		t.Fatalf("expected reused cell name with different instance_id to be refused, got %+v", res)
	}
	if stopCalled {
		t.Fatalf("must NOT stop replacement cell with a different instance_id")
	}
	want := "Couldn't find this cell any more, so nothing was stopped or removed."
	if res.Error != want {
		t.Fatalf("Error = %q, want %q", res.Error, want)
	}
	if readHiddenSidebarChats(ui.statePrefsDir())["cell:mesh-1/build-bot"] {
		t.Fatalf("cell must not be hidden when instance_id mismatched")
	}
}

func TestW15DeleteSidebarChatSameNameDifferentMeshes(t *testing.T) {
	wantErr := "Couldn't find this cell any more, so nothing was stopped or removed."
	twoMeshes := map[string]any{
		"cells": []any{
			map[string]any{
				"name":        "dup-bot",
				"mesh_id":     "mesh-1",
				"instance_id": "ins_M1",
				"local":       map[string]any{"state": "running"},
			},
			map[string]any{
				"name":        "dup-bot",
				"mesh_id":     "mesh-2",
				"instance_id": "ins_M2",
				"local":       map[string]any{"state": "running"},
			},
		},
	}

	// (a) No instance_id recorded on sidebar entry and two meshes share the same name -> refuse.
	uiA, _ := newTestSidebarLaunchUI(t)
	uiA.snap = &status.Snapshot{Host: "this computer", Cells: twoMeshes}
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "cell:dup-bot", Title: "dup-bot", CellName: "dup-bot", IsCell: true},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	stopCalledA := false
	uiA.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalledA = true
		return nil
	}
	resA := uiA.DeleteSidebarChat("cell:dup-bot", "dup-bot", true, true)
	if resA.OK || resA.Deleted || resA.CellStopped || stopCalledA || resA.Error != wantErr {
		t.Fatalf("expected ambiguous same-name-across-meshes delete to be refused with %q, got %+v (stopCalled=%v)", wantErr, resA, stopCalledA)
	}
	if readHiddenSidebarChats(uiA.statePrefsDir())["cell:dup-bot"] {
		t.Fatalf("ambiguous cell must not be hidden")
	}

	// (b) Exact instance_id present in mesh-1 while mesh-2 shares the name -> stop ONLY mesh-1's cell.
	uiB, _ := newTestSidebarLaunchUI(t)
	uiB.snap = &status.Snapshot{Host: "this computer", Cells: twoMeshes}
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "cell:mesh-1/dup-bot", Title: "dup-bot", CellName: "dup-bot", MeshID: "mesh-1", InstanceID: "ins_M1", IsCell: true},
		}
	}
	meshID, found, ok := matchSidebarCellForDelete(extractLocalCells(uiB.snap.Cells), SidebarChatItem{
		ID:         "cell:mesh-1/dup-bot",
		CellName:   "dup-bot",
		MeshID:     "mesh-1",
		InstanceID: "ins_M1",
		IsCell:     true,
	})
	if !ok || !found || meshID != "mesh-1" {
		t.Fatalf("matchSidebarCellForDelete = (%q, %v, %v), want (%q, true, true)", meshID, found, ok, "mesh-1")
	}
	// If the sidebar entry points at ins_GONE while ins_M1 and ins_M2 are running, refuse honestly.
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "cell:mesh-1/dup-bot", Title: "dup-bot", CellName: "dup-bot", MeshID: "mesh-1", InstanceID: "ins_GONE", IsCell: true},
		}
	}
	stopCalledB := false
	uiB.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalledB = true
		return nil
	}
	resB := uiB.DeleteSidebarChat("cell:mesh-1/dup-bot", "dup-bot", true, true)
	if resB.OK || resB.Deleted || resB.CellStopped || stopCalledB || resB.Error != wantErr {
		t.Fatalf("expected missing instance_id with same-name cells in two meshes to be refused, got %+v (stopCalled=%v)", resB, stopCalledB)
	}
}

func TestW12Review8_DeleteSidebarChatExactCellNameAndErrors(t *testing.T) {
	// 1. Stop a cell by its exact CellName, NOT its display Title.
	ui, _ := newTestSidebarLaunchUI(t)
	ui.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "build-bot-real",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "running"},
				},
			},
		},
	}
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "cell:mesh-1/build-bot-real", Title: "Friendly Display Title", CellName: "build-bot-real", IsCell: true},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })
	stoppedCell := ""
	ui.stopLiveCellFn = func(_ context.Context, _, cellName string) error {
		stoppedCell = cellName
		return nil
	}
	res := ui.DeleteSidebarChat("cell:mesh-1/build-bot-real", "Friendly Display Title", true, true)
	if !res.OK || !res.Deleted || !res.CellStopped {
		t.Fatalf("expected cell delete OK, got %+v", res)
	}
	if stoppedCell != "build-bot-real" {
		t.Fatalf("stoppedCell=%q, want exact CellName %q (not display title)", stoppedCell, "build-bot-real")
	}

	// 2. If a4sx is missing/unavailable for a live cell so nothing was stopped, do NOT claim Removed.
	ui2, _ := newTestSidebarLaunchUI(t)
	ui2.snap = &status.Snapshot{
		Host: "this computer",
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "orphan",
					"mesh_id": "mesh-1",
					"local":   map[string]any{"state": "running"},
				},
			},
		},
	}
	res2 := ui2.DeleteSidebarChat("cell:mesh-1/orphan", "orphan", true, true)
	if res2.OK || res2.Deleted || strings.Contains(res2.Summary, "Removed") {
		t.Fatalf("expected honest error when a4sx is unavailable, got %+v", res2)
	}

	// 3. If sidebar-hidden.json is over 64 KB, refuse with an explicit error and do NOT overwrite it.
	ui3, _ := newTestSidebarLaunchUI(t)
	if err := os.MkdirAll(ui3.statePrefsDir(), 0o700); err != nil {
		t.Fatalf("mkdir statePrefsDir: %v", err)
	}
	hiddenPath := filepath.Join(ui3.statePrefsDir(), sidebarHiddenFilename)
	oversize := make([]byte, sidebarStateMaxBytes+1024)
	for i := range oversize {
		oversize[i] = ' '
	}
	if err := os.WriteFile(hiddenPath, oversize, 0o600); err != nil {
		t.Fatalf("write oversize hidden list: %v", err)
	}
	res3 := ui3.DeleteSidebarChat("chat-over-1", "Over Chat", false, true)
	if res3.OK || res3.Deleted {
		t.Fatalf("expected error on oversize sidebar-hidden.json, got %+v", res3)
	}
	fi, err := os.Stat(hiddenPath)
	if err != nil {
		t.Fatalf("stat hidden file after refused write: %v", err)
	}
	if fi.Size() != int64(len(oversize)) {
		t.Fatalf("oversize sidebar-hidden.json was overwritten: size=%d, want %d", fi.Size(), len(oversize))
	}
}

type fakeLauncherRecord struct {
	Exe  string   `json:"exe"`
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
	PID  int      `json:"pid"`
}

func writeTestMCPConfig(t *testing.T, prefsDir, pyExe, scriptPath string) {
	t.Helper()
	mcpDir := filepath.Join(prefsDir, "claude-code-plugin", "a4sx-mesh")
	if err := os.MkdirAll(mcpDir, 0o700); err != nil {
		t.Fatalf("mkdir mcp dir: %v", err)
	}
	doc := map[string]any{
		"mcpServers": map[string]any{
			"a4sx_mesh": map[string]any{
				"command": pyExe,
				"args":    []string{scriptPath},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal .mcp.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mcpDir, ".mcp.json"), raw, 0o600); err != nil {
		t.Fatalf("write .mcp.json: %v", err)
	}
}

var (
	winFakeNativeOnce sync.Once
	winFakeNativeData []byte
	winFakeNativeErr  error
)

func buildWinFakeNativeStub() ([]byte, error) {
	winFakeNativeOnce.Do(func() {
		tmp, err := os.MkdirTemp("", "a4sx-fake-native-*")
		if err != nil {
			winFakeNativeErr = err
			return
		}
		defer os.RemoveAll(tmp)
		src := filepath.Join(tmp, "main.go")
		out := filepath.Join(tmp, "a4sx.exe")
		code := `package main
import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)
func main() {
	dir := filepath.Dir(os.Args[0])
	logPathBytes, err := os.ReadFile(filepath.Join(dir, "logpath.txt"))
	if err == nil {
		logPath := strings.TrimSpace(string(logPathBytes))
		cwd, _ := os.Getwd()
		rec := map[string]any{"exe": "native", "argv": os.Args[1:], "cwd": cwd, "pid": os.Getpid()}
		b, _ := json.Marshal(rec)
		if f, oerr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); oerr == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
	if out := os.Getenv("FAKE_CLI_STDOUT"); out != "" {
		_, _ = os.Stdout.WriteString(out + "\n")
	}
	if e := os.Getenv("FAKE_CLI_STDERR"); e != "" {
		_, _ = os.Stderr.WriteString(e + "\n")
	}
	if ms, _ := strconv.Atoi(os.Getenv("FAKE_CLI_SLEEP_MS")); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	rc, _ := strconv.Atoi(os.Getenv("FAKE_CLI_EXIT"))
	os.Exit(rc)
}
`
		if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
			winFakeNativeErr = err
			return
		}
		cmd := exec.Command("go", "build", "-o", out, src)
		if b, err := cmd.CombinedOutput(); err != nil {
			winFakeNativeErr = errors.New("build fake native stub: " + err.Error() + ": " + string(b))
			return
		}
		winFakeNativeData, winFakeNativeErr = os.ReadFile(out)
	})
	return winFakeNativeData, winFakeNativeErr
}

// installTestSidebarLaunchers installs real executable stub scripts for native a4sx and/or
// Python amdx.py (wired via <prefsDir>/claude-code-plugin/a4sx-mesh/.mcp.json) that append
// JSONL invocation records to logPath.
func installTestSidebarLaunchers(t *testing.T, ui *UI, withNative, withPython bool) (nativeBin, pyBin, scriptPath, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "invocations.jsonl")
	stubScript := func(kind string) string {
		return "#!/usr/bin/env python3\n" +
			"import json, os, sys\n" +
			"with open(" + jsonQuoteString(logPath) + ", 'a', encoding='utf-8') as f:\n" +
			"    f.write(json.dumps({'exe': " + jsonQuoteString(kind) + ", 'argv': sys.argv[1:], 'cwd': os.getcwd()}) + '\\n')\n" +
			"out = os.environ.get('FAKE_CLI_STDOUT', '')\n" +
			"if out:\n" +
			"    sys.stdout.write(out + '\\n')\n" +
			"    sys.stdout.flush()\n" +
			"err = os.environ.get('FAKE_CLI_STDERR', '')\n" +
			"if err:\n" +
			"    sys.stderr.write(err + '\\n')\n" +
			"    sys.stderr.flush()\n" +
			"sys.exit(int(os.environ.get('FAKE_CLI_EXIT', '0')))\n"
	}
	if ui.prefsDir == "" {
		ui.prefsDir = t.TempDir()
	}
	if withNative {
		if runtime.GOOS == "windows" {
			privDir := filepath.Join(dir, "priv")
			if err := pf.MkdirPrivate(privDir); err != nil {
				t.Fatalf("mkdir private fake native dir: %v", err)
			}
			stubData, err := buildWinFakeNativeStub()
			if err != nil {
				t.Fatalf("build fake native stub: %v", err)
			}
			nativeBin = filepath.Join(privDir, "a4sx.exe")
			f, err := createPrivateTestFile(nativeBin)
			if err != nil {
				t.Fatalf("create private fake native a4sx: %v", err)
			}
			if _, err := f.Write(stubData); err != nil {
				_ = f.Close()
				t.Fatalf("write fake native a4sx: %v", err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("close fake native a4sx: %v", err)
			}
			if err := os.WriteFile(filepath.Join(privDir, "logpath.txt"), []byte(logPath), 0o600); err != nil {
				t.Fatalf("write fake native logpath: %v", err)
			}
		} else {
			nativeBin = filepath.Join(dir, "a4sx")
			if err := os.WriteFile(nativeBin, []byte(stubScript("native")), 0o700); err != nil {
				t.Fatalf("write fake native a4sx: %v", err)
			}
		}
		ui.amdx = status.NewNativeCLI(nativeBin)
		if !ui.amdx.IsNative() {
			t.Fatalf("expected fake native a4sx %q to pass NewNativeCLI", nativeBin)
		}
	}
	if withPython {
		scriptPath = filepath.Join(dir, "amdx.py")
		stubScript = func(kind string) string {
			return "#!/usr/bin/env python3\n" +
				"import json, os, sys, time\n" +
				"with open(" + jsonQuoteString(logPath) + ", 'a', encoding='utf-8') as f:\n" +
				"    f.write(json.dumps({'exe': " + jsonQuoteString(kind) + ", 'argv': sys.argv[1:], 'cwd': os.getcwd(), 'pid': os.getpid()}) + '\\n')\n" +
				"out = os.environ.get('FAKE_CLI_STDOUT', '')\n" +
				"if out:\n" +
				"    sys.stdout.write(out + '\\n')\n" +
				"    sys.stdout.flush()\n" +
				"err = os.environ.get('FAKE_CLI_STDERR', '')\n" +
				"if err:\n" +
				"    sys.stderr.write(err + '\\n')\n" +
				"    sys.stderr.flush()\n" +
				"ms = int(os.environ.get('FAKE_CLI_SLEEP_MS', '0'))\n" +
				"if ms > 0:\n" +
				"    time.sleep(ms / 1000.0)\n" +
				"sys.exit(int(os.environ.get('FAKE_CLI_EXIT', '0')))\n"
		}
		if runtime.GOOS == "windows" {
			var err error
			pyBin, err = exec.LookPath("python")
			if err != nil {
				pyBin, err = exec.LookPath("python3")
			}
			if err != nil {
				t.Fatalf("find python.exe on windows: %v", err)
			}
			if err := os.WriteFile(scriptPath, []byte(stubScript("python")), 0o600); err != nil {
				t.Fatalf("write fake amdx.py: %v", err)
			}
			// On Windows, cross-OS mock tests override ui.goosFn to "linux"/"darwin"
			// while pointing at a real Windows python.exe (which lacks POSIX 0o111 bits).
			// Use a test-only seam so production resolveSidebarPythonExecutable stays strict.
			wantPy := filepath.Clean(pyBin)
			ui.resolvePyExecFn = func(candidate, goos string) (string, bool) {
				if strings.EqualFold(filepath.Clean(candidate), wantPy) {
					return resolveSidebarPythonExecutable(candidate, "windows")
				}
				return resolveSidebarPythonExecutable(candidate, goos)
			}
		} else {
			pyBin = filepath.Join(dir, "fake-python3")
			if err := os.WriteFile(pyBin, []byte(stubScript("python")), 0o700); err != nil {
				t.Fatalf("write fake python: %v", err)
			}
			if err := os.WriteFile(scriptPath, []byte("# fake amdx.py\n"), 0o600); err != nil {
				t.Fatalf("write fake amdx.py: %v", err)
			}
		}
		writeTestMCPConfig(t, ui.prefsDir, pyBin, scriptPath)
		if !withNative {
			ui.amdx = status.Amdx{Python: pyBin, Script: scriptPath, Origin: status.CLIOriginPython}
		}
	}
	return nativeBin, pyBin, scriptPath, logPath
}

func jsonQuoteString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func readLauncherRecords(t *testing.T, logPath string) []fakeLauncherRecord {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read launcher log: %v", err)
	}
	var out []fakeLauncherRecord
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec fakeLauncherRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal launcher record %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestSidebarLaunchRealFiveProgramDispatch(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "linux" }
	ui.openTerminalFn = func(dir, exe string, args []string) error {
		cmd := exec.Command(exe, args...)
		cmd.Dir = dir
		return cmd.Run()
	}
	ui.pollCellRunningFn = func(string, time.Time) bool { return true }
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	_, _, scriptPath, logPath := installTestSidebarLaunchers(t, ui, true, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-running-chat-001.jsonl")
	workDir := t.TempDir()

	cases := []struct {
		program  string
		cellName string
		wantExe  string
		wantArgv func(sessionID string) []string
	}{
		{
			program:  sessionbackup.ProgramClaudeCode,
			cellName: "c-claude",
			wantExe:  "native",
			wantArgv: func(sid string) []string {
				return []string{"launch", "--cell", "c-claude", "--", "--resume", sid}
			},
		},
		{
			program:  sessionbackup.ProgramCodex,
			cellName: "c-codex",
			wantExe:  "python",
			wantArgv: func(_ string) []string {
				return []string{"-I", scriptPath, "launch", "--cell", "c-codex", "--harness", "codex"}
			},
		},
		{
			program:  sessionbackup.ProgramOpenCode,
			cellName: "c-opencode",
			wantExe:  "python",
			wantArgv: func(_ string) []string {
				return []string{"-I", scriptPath, "launch", "--cell", "c-opencode", "--harness", "opencode"}
			},
		},
		{
			program:  sessionbackup.ProgramGrok,
			cellName: "c-grok",
			wantExe:  "python",
			wantArgv: func(_ string) []string {
				return []string{"-I", scriptPath, "launch", "--cell", "c-grok", "--harness", "grok"}
			},
		},
		{
			program:  sessionbackup.ProgramAntigravity,
			cellName: "c-agy",
			wantExe:  "python",
			wantArgv: func(_ string) []string {
				return []string{"-I", scriptPath, "launch", "--cell", "c-agy", "--harness", "agy"}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.program, func(t *testing.T) {
			_ = os.Remove(logPath)
			res := ui.LaunchChatAsCell(SidebarLaunchRequest{
				ChatID:        "orig-running-chat-001",
				Title:         tc.program + " Test",
				HistoryPath:   histPath,
				WorkDir:       workDir,
				SourceProgram: sessionbackup.ProgramClaudeCode,
				TargetProgram: tc.program,
				CellName:      tc.cellName,
			})
			if !res.OK {
				t.Fatalf("LaunchChatAsCell(%s) failed: %q", tc.program, res.Error)
			}
			recs := readLauncherRecords(t, logPath)
			if len(recs) != 1 {
				t.Fatalf("expected 1 launcher invocation for %s, got %d: %+v", tc.program, len(recs), recs)
			}
			wantArgv := tc.wantArgv(res.SessionID)
			if runtime.GOOS == "windows" && tc.wantExe == "python" && len(wantArgv) >= 2 && wantArgv[0] == "-I" {
				// On Windows, Python executes scriptPath directly so sys.argv[1:] excludes "-I", scriptPath.
				wantArgv = wantArgv[2:]
			}
			if recs[0].Exe != tc.wantExe {
				t.Fatalf("%s exe = %q, want %q (argv=%v)", tc.program, recs[0].Exe, tc.wantExe, recs[0].Argv)
			}
			if !reflect.DeepEqual(recs[0].Argv, wantArgv) {
				t.Fatalf("%s argv = %#v, want %#v", tc.program, recs[0].Argv, wantArgv)
			}
			if recs[0].Cwd != workDir {
				t.Fatalf("%s cwd = %q, want %q", tc.program, recs[0].Cwd, workDir)
			}
		})
	}

	// Claude Code falls back to Python amdx.py when native a4sx is unavailable.
	t.Run("claude_python_fallback", func(t *testing.T) {
		pyUI, _ := newTestSidebarLaunchUI(t)
		pyUI.goosFn = func() string { return "linux" }
		pyUI.openTerminalFn = func(dir, exe string, args []string) error {
			cmd := exec.Command(exe, args...)
			cmd.Dir = dir
			return cmd.Run()
		}
		pyUI.pollCellRunningFn = func(string, time.Time) bool { return true }
		if err := pyUI.AcceptCellLaunchConsent(); err != nil {
			t.Fatalf("accept consent: %v", err)
		}
		_, _, pyScript, pyLog := installTestSidebarLaunchers(t, pyUI, false, true)
		res := pyUI.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "orig-running-chat-001",
			Title:         "Claude Fallback",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: sessionbackup.ProgramClaudeCode,
			CellName:      "c-claude-py",
		})
		if !res.OK {
			t.Fatalf("Claude python fallback failed: %q", res.Error)
		}
		var recs []fakeLauncherRecord
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			recs = readLauncherRecords(t, pyLog)
			if len(recs) > 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		want := []string{"-I", pyScript, "launch", "--cell", "c-claude-py", "--", "--resume", res.SessionID}
		if runtime.GOOS == "windows" {
			want = want[2:]
		}
		if len(recs) != 1 || recs[0].Exe != "python" || !reflect.DeepEqual(recs[0].Argv, want) {
			t.Fatalf("unexpected Claude python fallback invocation: %+v, want python %#v", recs, want)
		}
	})
}

func TestSidebarLaunchMissingLauncherRefusesBeforeStoppingCell(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "live-cell.jsonl")
	workDir := t.TempDir()

	// Native a4sx present, Python amdx.py absent -> non-Claude cells refuse cleanly BEFORE stopping old cell.
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "linux" }
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	installTestSidebarLaunchers(t, ui, true, false)

	stopCalls := 0
	ui.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalls++
		return nil
	}

	for _, prog := range []string{
		sessionbackup.ProgramCodex,
		sessionbackup.ProgramOpenCode,
		sessionbackup.ProgramGrok,
		sessionbackup.ProgramAntigravity,
	} {
		res := ui.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "live-cell",
			Title:         "Ops Cell",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: prog,
			CellName:      "ops-cell",
			IsCell:        true,
			RunningHost:   "local",
			ConfirmedStop: true,
		})
		if res.OK {
			t.Fatalf("expected %s launch without amdx.py to fail", prog)
		}
		if res.OldCellStopped || !res.OldChatPreserved {
			t.Fatalf("%s failure must not stop old cell or drop old chat: %+v", prog, res)
		}
		if !strings.Contains(res.Error, "amdx.py") {
			t.Fatalf("%s error should honestly mention missing amdx.py: %q", prog, res.Error)
		}
	}
	if stopCalls != 0 {
		t.Fatalf("stopLiveCellFn must not be called when launcher is unavailable, got %d calls", stopCalls)
	}

	// Neither native nor Python present -> Claude Code also fails cleanly.
	emptyUI, _ := newTestSidebarLaunchUI(t)
	emptyUI.goosFn = func() string { return "linux" }
	if err := emptyUI.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	res := emptyUI.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "live-cell",
		Title:         "Claude Cell",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramClaudeCode,
		CellName:      "claude-cell",
	})
	if res.OK || !strings.Contains(res.Error, "amdx.py") {
		t.Fatalf("expected honest missing-launcher error for Claude Code, got %+v", res)
	}
}

func TestSidebarLaunchMissingLauncherRefusesBeforeStoppingCellClaudeCode(t *testing.T) {
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "live-cell-claude.jsonl")
	workDir := t.TempDir()

	// Neither native nor Python present -> Claude Code refuses cleanly BEFORE stopping old cell.
	emptyUI, _ := newTestSidebarLaunchUI(t)
	if err := emptyUI.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	stopCalls := 0
	emptyUI.stopLiveCellFn = func(_ context.Context, _, _ string) error {
		stopCalls++
		return nil
	}
	res := emptyUI.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "live-cell",
		Title:         "Claude Cell",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramClaudeCode,
		CellName:      "claude-cell",
		IsCell:        true,
		RunningHost:   "local",
		ConfirmedStop: true,
	})
	if res.OK || !strings.Contains(res.Error, "amdx.py") {
		t.Fatalf("expected honest missing-launcher error for Claude Code, got %+v", res)
	}
	if res.OldCellStopped || !res.OldChatPreserved {
		t.Fatalf("Claude Code missing-launcher failure must not stop old cell or drop old chat: %+v", res)
	}
	if stopCalls != 0 {
		t.Fatalf("stopLiveCellFn must not be called when launcher is unavailable, got %d calls", stopCalls)
	}
}

func TestSidebarLaunchNonZeroExitWithStdoutSurfacesError(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "linux" }
	ui.launchWaitTimeout = 150 * time.Millisecond
	ui.launchPollInterval = 15 * time.Millisecond
	ui.openTerminalFn = func(dir, exe string, args []string) error {
		cmd := exec.Command(exe, args...)
		cmd.Dir = dir
		go func() { _ = cmd.Run() }()
		return nil
	}
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	installTestSidebarLaunchers(t, ui, false, true)
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-running-chat-001.jsonl")
	workDir := t.TempDir()

	t.Setenv("FAKE_CLI_EXIT", "2")
	t.Setenv("FAKE_CLI_STDOUT", "codex is not installed here")
	t.Setenv("FAKE_CLI_STDERR", "")

	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "orig-running-chat-001",
		Title:         "Codex Fail",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramCodex,
		CellName:      "codex-fail",
	})
	if res.OK {
		t.Fatalf("expected non-zero exit in terminal without running record to fail")
	}
	if res.Error != SidebarLaunchNotStartedErr {
		t.Fatalf("expected honest not-started message directing user to window, got %q", res.Error)
	}
}

func TestSidebarLaunchRejectsUnsafeArgsAndSlugifiesTitle(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "linux" }
	ui.openTerminalFn = func(dir, exe string, args []string) error {
		cmd := exec.Command(exe, args...)
		cmd.Dir = dir
		return cmd.Run()
	}
	ui.pollCellRunningFn = func(string, time.Time) bool { return true }
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	_, _, _, logPath := installTestSidebarLaunchers(t, ui, true, true)

	for _, badCell := range []string{"", "--evil", "../escape", "a;b", "bad cell"} {
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   badCell,
			HarnessKey: "codex",
		}); err == nil {
			t.Fatalf("expected unsafe cell name %q to be rejected", badCell)
		}
	}
	for _, badSID := range []string{"--resume", "bad\nid"} {
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   "safe-cell",
			HarnessKey: "claude",
			SessionID:  badSID,
		}); err == nil {
			t.Fatalf("expected unsafe session id %q to be rejected", badSID)
		}
	}

	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "title-slug.jsonl")
	workDir := t.TempDir()
	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "title-slug",
		Title:         "Release Check!",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramClaudeCode,
	})
	if !res.OK {
		t.Fatalf("LaunchChatAsCell with title-derived name failed: %q", res.Error)
	}
	recs := readLauncherRecords(t, logPath)
	if len(recs) != 1 || recs[0].Argv[2] != "release-check" {
		t.Fatalf("expected slugified cell name release-check, got %+v", recs)
	}
}

func TestSidebarLaunchOSGatingHonestRefusal(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	installTestSidebarLaunchers(t, ui, false, true)

	ui.goosFn = func() string { return "windows" }
	for _, hk := range []string{"codex", "opencode", "grok"} {
		if cellLaunchSupportedOnOS(hk, "windows") {
			t.Fatalf("windows must report %s cell launch disabled (unwired proxy/mesh)", hk)
		}
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   "win-test",
			HarnessKey: hk,
		}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
			t.Fatalf("windows should refuse %s launch without proxy/mesh wiring, got err=%v", hk, err)
		}
	}
	if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "win-test",
		HarnessKey: "antigravity",
	}); err == nil || !strings.Contains(err.Error(), "on Windows need a4sx.exe") {
		t.Fatalf("windows should honestly refuse antigravity launch without native a4sx, got err=%v", err)
	}

	ui.goosFn = func() string { return "darwin" }
	for _, hk := range []string{"opencode", "antigravity"} {
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   "mac-test",
			HarnessKey: hk,
		}); err == nil || !strings.Contains(err.Error(), "on macOS yet") {
			t.Fatalf("darwin should honestly refuse %s launch, got err=%v", hk, err)
		}
	}
}

func TestSidebarLaunchWindowsAntigravityNativeAttach(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "windows" }
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "priv")
	if err := pf.MkdirPrivate(dir); err != nil {
		t.Fatalf("mkdir private: %v", err)
	}
	fakeNativeName := "a4sx"
	if runtime.GOOS == "windows" {
		fakeNativeName = "a4sx.exe"
	}
	fakeNative := filepath.Join(dir, fakeNativeName)
	f, err := createPrivateTestFile(fakeNative)
	if err != nil {
		t.Fatalf("create private fake native binary: %v", err)
	}
	if _, err := f.Write([]byte("MZ")); err != nil {
		_ = f.Close()
		t.Fatalf("write fake native binary: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close fake native binary: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(fakeNative, 0o700); err != nil {
			t.Fatalf("chmod fake native binary: %v", err)
		}
	}
	ui.amdx = status.NewNativeCLI(fakeNative)
	if !ui.amdx.IsNative() {
		t.Fatalf("expected fake native %q to pass NewNativeCLI", fakeNative)
	}

	// Invalid conversation ID must be refused before invoking the binary.
	for _, badConv := range []string{"--evil", "../escape", "has spaces", "a;b"} {
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   "win-agy",
			HarnessKey: "antigravity",
			SessionID:  badConv,
		}); err == nil {
			t.Fatalf("expected invalid conversation id %q to be refused", badConv)
		}
	}

	plan, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "win-agy",
		HarnessKey: "antigravity",
		SessionID:  "12345678-1234-4123-8123-123456789abc",
	})
	if err != nil {
		t.Fatalf("planSidebarCellLaunch(antigravity/windows) failed: %v", err)
	}
	wantPlan := []string{"agy-plugin", "attach", "--cell", "win-agy", "--conversation", "12345678-1234-4123-8123-123456789abc", "--json"}
	if plan.Kind != "native" || strings.Join(plan.Args, " ") != strings.Join(wantPlan, " ") {
		t.Fatalf("unexpected plan: kind=%q args=%v want=%v", plan.Kind, plan.Args, wantPlan)
	}

	// Also verify end-to-end LaunchChatAsCell carries over history with a fresh session ID.
	var captured SidebarCellExecRequest
	ui.launchCellFn = func(_ context.Context, req SidebarCellExecRequest) error {
		captured = req
		return nil
	}
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-win-agy.jsonl")
	workDir := t.TempDir()
	res := ui.LaunchChatAsCell(SidebarLaunchRequest{
		ChatID:        "orig-win-agy",
		Title:         "Win Agy",
		HistoryPath:   histPath,
		WorkDir:       workDir,
		SourceProgram: sessionbackup.ProgramClaudeCode,
		TargetProgram: sessionbackup.ProgramAntigravity,
		CellName:      "win-agy",
	})
	if !res.OK {
		t.Fatalf("LaunchChatAsCell(Antigravity on windows with native a4sx) failed: %q", res.Error)
	}
	if captured.SessionID == "" || captured.SessionID == "orig-win-agy" {
		t.Fatalf("expected fresh restored session id, got %q", captured.SessionID)
	}
	// Re-plan the captured exec request to verify exact native argv with the real restored UUID.
	realPlan, err := ui.planSidebarCellLaunch(captured)
	if err != nil {
		t.Fatalf("planSidebarCellLaunch(captured) failed: %v", err)
	}
	wantReal := []string{"agy-plugin", "attach", "--cell", "win-agy", "--conversation", captured.SessionID, "--json"}
	if realPlan.Kind != "native" || strings.Join(realPlan.Args, " ") != strings.Join(wantReal, " ") {
		t.Fatalf("unexpected real plan: kind=%q args=%v want=%v", realPlan.Kind, realPlan.Args, wantReal)
	}
}

func TestW12Fix1WindowsHidesAndRefusesCodexOpenCodeGrok(t *testing.T) {
	ui, _ := newTestSidebarLaunchUI(t)
	ui.goosFn = func() string { return "windows" }
	if err := ui.AcceptCellLaunchConsent(); err != nil {
		t.Fatalf("accept consent: %v", err)
	}
	fakeBin := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(fakeBin, []byte("MZ"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Even when all CLI binaries are installed and discoverable on Windows,
	// codex, opencode, and grok must NOT be offered or launched as cells yet.
	ui.codexBinaryFn = func() (string, error) { return fakeBin, nil }
	ui.openCodeBinaryFn = func() (string, error) { return fakeBin, nil }
	ui.grokBinaryFn = func() (string, error) { return fakeBin, nil }
	ui.detectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{ID: "claude-code", Name: "Claude Code", Installed: true},
			{ID: "codex", Name: "Codex", Installed: true},
			{ID: "opencode", Name: "OpenCode", Installed: true},
			{ID: "grok", Name: "Grok", Installed: true},
		}
	}

	menu := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
	seenDisabled := map[string]bool{}
	for _, opt := range menu.Programs {
		switch opt.HarnessKey {
		case "codex", "opencode", "grok":
			if !allowNonClaudeCellLaunch {
				t.Fatalf("ListLaunchProgramsForChat on Windows must hide %q when !allowNonClaudeCellLaunch, got %+v", opt.Program, opt)
			}
			if !opt.Disabled || opt.CanCarryOver || opt.DisabledReason == "" {
				t.Fatalf("ListLaunchProgramsForChat on Windows must mark %q disabled with reason line, got %+v", opt.Program, opt)
			}
			wantReason := fmt.Sprintf(SidebarLaunchUnsupportedOSFmt, opt.Program, "Windows")
			if opt.DisabledReason != wantReason {
				t.Fatalf("DisabledReason for %q = %q, want %q", opt.Program, opt.DisabledReason, wantReason)
			}
			seenDisabled[opt.HarnessKey] = true
		}
	}
	if allowNonClaudeCellLaunch {
		for _, hk := range []string{"codex", "opencode", "grok"} {
			if !seenDisabled[hk] {
				t.Fatalf("expected %q to appear as disabled with quiet reason line on Windows, got %+v", hk, menu.Programs)
			}
		}
	}

	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-win-stdio.jsonl")
	workDir := t.TempDir()
	for _, tc := range []struct {
		program string
		key     string
	}{
		{program: sessionbackup.ProgramCodex, key: "codex"},
		{program: sessionbackup.ProgramOpenCode, key: "opencode"},
		{program: sessionbackup.ProgramGrok, key: "grok"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			if cellLaunchSupportedOnOS(tc.key, "windows") {
				t.Fatalf("cellLaunchSupportedOnOS(%q, windows) must be false (unwired proxy/mesh)", tc.key)
			}
			res := ui.LaunchChatAsCell(SidebarLaunchRequest{
				ChatID:        "orig-win-stdio",
				Title:         "Win " + tc.program,
				HistoryPath:   histPath,
				WorkDir:       workDir,
				SourceProgram: sessionbackup.ProgramClaudeCode,
				TargetProgram: tc.program,
				CellName:      "win-" + tc.key,
			})
			if res.OK {
				t.Fatalf("LaunchChatAsCell(%s on windows) must refuse, got OK summary=%q", tc.program, res.Summary)
			}
			if strings.Contains(res.Summary, "Launched") || strings.Contains(res.Summary, "as a cell") {
				t.Fatalf("refusal must not claim cell was launched: summary=%q", res.Summary)
			}
			if !strings.Contains(res.Error, "on Windows yet") {
				t.Fatalf("refusal error should explain unsupported Windows launch honestly, got %q", res.Error)
			}
			if !res.OldChatPreserved {
				t.Fatalf("OldChatPreserved must remain true on refusal")
			}
		})
	}

	// With native a4sx.exe present and zero amdx.py, Claude is enabled and plans natively
	// on Windows, while codex, opencode, and grok remain disabled with honest OS refusal
	// until their proxy/mesh wiring exists.
	installTestSidebarLaunchers(t, ui, true, false)
	nativeMenu := ui.ListLaunchProgramsForChat(sessionbackup.ProgramClaudeCode)
	seenClaudeEnabled := false
	seenStillDisabled := map[string]bool{}
	for _, opt := range nativeMenu.Programs {
		switch opt.HarnessKey {
		case "claude":
			if opt.Disabled || !opt.CanCarryOver || opt.DisabledReason != "" {
				t.Fatalf("ListLaunchProgramsForChat on Windows with native a4sx must enable %q without amdx.py, got %+v", opt.Program, opt)
			}
			seenClaudeEnabled = true
		case "codex", "opencode", "grok":
			if !allowNonClaudeCellLaunch {
				t.Fatalf("ListLaunchProgramsForChat on Windows with native a4sx must hide %q when !allowNonClaudeCellLaunch, got %+v", opt.Program, opt)
			}
			wantReason := fmt.Sprintf(SidebarLaunchUnsupportedOSFmt, opt.Program, "Windows")
			if !opt.Disabled || opt.CanCarryOver || opt.DisabledReason != wantReason {
				t.Fatalf("ListLaunchProgramsForChat on Windows with native a4sx must keep %q disabled with reason %q, got %+v", opt.Program, wantReason, opt)
			}
			seenStillDisabled[opt.HarnessKey] = true
		}
	}
	if !seenClaudeEnabled {
		t.Fatalf("expected claude enabled on Windows with native a4sx and zero amdx.py, got %+v", nativeMenu.Programs)
	}
	plan, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
		CellName:   "win-claude",
		HarnessKey: "claude",
	})
	if err != nil || plan.Kind != "native" {
		t.Fatalf("planSidebarCellLaunch(claude, windows) with native a4sx must plan natively without amdx.py, got plan=%+v err=%v", plan, err)
	}
	for _, hk := range []string{"codex", "opencode", "grok"} {
		if allowNonClaudeCellLaunch && !seenStillDisabled[hk] {
			t.Fatalf("expected %q to remain disabled on Windows with native a4sx and zero amdx.py, got %+v", hk, nativeMenu.Programs)
		}
		if _, err := ui.planSidebarCellLaunch(SidebarCellExecRequest{
			CellName:   "win-" + hk,
			HarnessKey: hk,
		}); err == nil || !strings.Contains(err.Error(), "on Windows yet") {
			t.Fatalf("planSidebarCellLaunch(%q, windows) with native a4sx must refuse honestly, got err=%v", hk, err)
		}
	}
}

func writeFakeCellRunningRecord(t *testing.T, a4sxDir, cellName, instanceID string, startedAt time.Time, pid int) {
	t.Helper()
	dir := filepath.Join(a4sxDir, "attach", "cells")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir attach/cells: %v", err)
	}
	rec := map[string]any{
		"v":           1,
		"pid":         pid,
		"port":        0,
		"cell":        cellName,
		"instance_id": instanceID,
		"started_at":  startedAt.UTC().Format(time.RFC3339Nano),
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal running record: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, instanceID+".json"), b, 0o600); err != nil {
		t.Fatalf("write running record: %v", err)
	}
}

func TestW12Fix2OpenTerminalFourCases(t *testing.T) {
	histPath, _ := writeTestClaudeHistory(t, t.TempDir(), "orig-win-launch.jsonl")
	workDir := t.TempDir()

	newUI := func(t *testing.T) (*UI, string, string) {
		t.Helper()
		ui, _ := newTestSidebarLaunchUI(t)
		if err := ui.AcceptCellLaunchConsent(); err != nil {
			t.Fatalf("accept consent: %v", err)
		}
		nativeBin, _, _, _ := installTestSidebarLaunchers(t, ui, true, false)
		return ui, ui.statePrefsDir(), nativeBin
	}

	// (i) OpenTerminal receives real dir, exe, and argv (no piped bytes.Buffer).
	t.Run("i_openterminal_receives_real_argv_no_pipes", func(t *testing.T) {
		ui, prefsDir, nativeBin := newUI(t)
		ui.launchWaitTimeout = 200 * time.Millisecond
		ui.launchPollInterval = 15 * time.Millisecond

		var gotDir, gotExe string
		var gotArgs []string
		ui.openTerminalFn = func(dir, exe string, args []string) error {
			gotDir, gotExe = dir, exe
			gotArgs = append([]string(nil), args...)
			// Simulate the cell starting after click and writing its own running record.
			go func() {
				time.Sleep(25 * time.Millisecond)
				writeFakeCellRunningRecord(t, prefsDir, "ot-argv-cell", "iid-argv", time.Now().Add(time.Millisecond), os.Getpid())
			}()
			return nil
		}

		res := ui.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "orig-win-launch",
			Title:         "OT Argv Cell",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: sessionbackup.ProgramClaudeCode,
			CellName:      "ot-argv-cell",
		})
		if !res.OK {
			t.Fatalf("expected OK=true when running record appears, got error: %q", res.Error)
		}
		if gotDir != workDir {
			t.Fatalf("OpenTerminal dir = %q, want %q", gotDir, workDir)
		}
		if gotExe != nativeBin {
			t.Fatalf("OpenTerminal exe = %q, want %q", gotExe, nativeBin)
		}
		wantArgs := []string{"launch", "--cell", "ot-argv-cell", "--", "--resume", res.SessionID}
		if !reflect.DeepEqual(gotArgs, wantArgs) {
			t.Fatalf("OpenTerminal args = %#v, want %#v", gotArgs, wantArgs)
		}
	})

	// (ii) stand-in fails after delay without writing running record -> honest not-started error.
	t.Run("ii_fails_after_delay_no_running_record", func(t *testing.T) {
		ui, _, _ := newUI(t)
		ui.launchWaitTimeout = 150 * time.Millisecond
		ui.launchPollInterval = 15 * time.Millisecond
		done := make(chan struct{})
		ui.openTerminalFn = func(dir, exe string, args []string) error {
			go func() {
				defer close(done)
				time.Sleep(50 * time.Millisecond)
				// Exits with failure in its own console; never writes running record.
			}()
			return nil
		}

		res := ui.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "orig-win-launch",
			Title:         "Failing Stand-In",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: sessionbackup.ProgramClaudeCode,
			CellName:      "ot-fail-delay",
		})
		<-done
		if res.OK {
			t.Fatalf("expected OK=false when no running record written, got Summary=%q", res.Summary)
		}
		if strings.Contains(res.Summary, "Launched") {
			t.Fatalf("must never say Launched without running record, got Summary=%q", res.Summary)
		}
		if res.Error != SidebarLaunchNotStartedErr {
			t.Fatalf("Error = %q, want %q", res.Error, SidebarLaunchNotStartedErr)
		}
	})

	// (iii) stand-in exits immediately with code 0 (no running record) -> honest not-started error.
	t.Run("iii_exits_zero_immediately_no_running_record", func(t *testing.T) {
		ui, _, _ := newUI(t)
		ui.launchWaitTimeout = 120 * time.Millisecond
		ui.launchPollInterval = 15 * time.Millisecond
		ui.openTerminalFn = func(dir, exe string, args []string) error {
			return nil
		}

		res := ui.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "orig-win-launch",
			Title:         "Exit Zero Stand-In",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: sessionbackup.ProgramClaudeCode,
			CellName:      "ot-exit-zero",
		})
		if res.OK {
			t.Fatalf("expected OK=false on immediate exit 0 with no running record, got Summary=%q", res.Summary)
		}
		if strings.Contains(res.Summary, "Launched") {
			t.Fatalf("must never say Launched on exit 0 without running record, got Summary=%q", res.Summary)
		}
		if res.Error != SidebarLaunchNotStartedErr {
			t.Fatalf("Error = %q, want %q", res.Error, SidebarLaunchNotStartedErr)
		}
	})

	// (iv) stand-in writes a running record newer than clickedAt -> returns Launched / OK: true.
	t.Run("iv_writes_newer_running_record_returns_launched", func(t *testing.T) {
		ui, prefsDir, _ := newUI(t)
		ui.launchWaitTimeout = 500 * time.Millisecond
		ui.launchPollInterval = 15 * time.Millisecond

		// Pre-seed a stale record from before clickedAt with a distinct live PID (parent); must NOT count.
		staleTime := time.Now().Add(-1 * time.Minute)
		writeFakeCellRunningRecord(t, prefsDir, "ot-live-cell", "iid-stale", staleTime, os.Getppid())

		var sawStaleIgnored bool
		ui.openTerminalFn = func(dir, exe string, args []string) error {
			sawStaleIgnored = !status.CellStartedAfter(prefsDir, "ot-live-cell", time.Now())
			go func() {
				time.Sleep(40 * time.Millisecond)
				writeFakeCellRunningRecord(t, prefsDir, "ot-live-cell", "iid-fresh", time.Now().Add(time.Millisecond), os.Getpid())
			}()
			return nil
		}

		res := ui.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "orig-win-launch",
			Title:         "Live Stand-In",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: sessionbackup.ProgramClaudeCode,
			CellName:      "ot-live-cell",
		})
		if !sawStaleIgnored {
			t.Fatalf("stale running record older than clickedAt must not satisfy CellStartedAfter")
		}
		if !res.OK {
			t.Fatalf("expected OK=true once fresh running record appeared, got Error=%q", res.Error)
		}
		if !strings.HasPrefix(res.Summary, "Launched ") {
			t.Fatalf("expected Summary starting with 'Launched ', got %q", res.Summary)
		}
	})

	// (v) stale running record alone (no new record) -> honest not-started error.
	t.Run("v_stale_running_record_alone_is_not_launched", func(t *testing.T) {
		ui, prefsDir, _ := newUI(t)
		ui.launchWaitTimeout = 120 * time.Millisecond
		ui.launchPollInterval = 15 * time.Millisecond
		writeFakeCellRunningRecord(t, prefsDir, "ot-stale-only", "iid-old", time.Now().Add(-5*time.Minute), os.Getpid())
		ui.openTerminalFn = func(dir, exe string, args []string) error {
			return nil
		}

		res := ui.LaunchChatAsCell(SidebarLaunchRequest{
			ChatID:        "orig-win-launch",
			Title:         "Stale Only Cell",
			HistoryPath:   histPath,
			WorkDir:       workDir,
			SourceProgram: sessionbackup.ProgramClaudeCode,
			TargetProgram: sessionbackup.ProgramClaudeCode,
			CellName:      "ot-stale-only",
		})
		if res.OK {
			t.Fatalf("expected OK=false when only stale record exists, got Summary=%q", res.Summary)
		}
		if res.Error != SidebarLaunchNotStartedErr {
			t.Fatalf("Error = %q, want %q", res.Error, SidebarLaunchNotStartedErr)
		}
	})
}

func TestW16DeleteCellChecks(t *testing.T) {
	const wantRefused = "Couldn't find this cell any more, so nothing was stopped or removed."

	// (a) Name reused between showing and clicking, sent through SidebarChatDelete:
	// even though findSidebarChat NOW returns ins_NEW, shownInstanceID is ins_OLD -> refused, not stopped, not hidden.
	t.Run("a_reused_name_between_showing_and_clicking_via_SidebarChatDelete", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		ui.snap = &status.Snapshot{
			Host: "this computer",
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":        "build-bot",
						"mesh_id":     "mesh-1",
						"instance_id": "ins_NEW",
						"local":       map[string]any{"state": "running"},
					},
				},
			},
		}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:         "cell:mesh-1/build-bot",
					Title:      "build-bot",
					CellName:   "build-bot",
					MeshID:     "mesh-1",
					InstanceID: "ins_NEW", // refreshed sidebar already shows the new cell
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

		res := ui.SidebarChatDelete("cell:mesh-1/build-bot", true, "ins_OLD")
		if res.OK {
			t.Fatalf("expected reused cell name via SidebarChatDelete to be refused, got %+v", res)
		}
		if res.Detail != wantRefused {
			t.Fatalf("Detail = %q, want %q", res.Detail, wantRefused)
		}
		if stopCalled {
			t.Fatalf("must NOT stop replacement cell with a different instance_id")
		}
		if readHiddenSidebarChats(ui.statePrefsDir())["cell:mesh-1/build-bot"] {
			t.Fatalf("cell must not be hidden when instance_id mismatched")
		}
	})

	// (b) Shown empty instance_id while live cell now has one -> refused, not stopped, not hidden.
	t.Run("b_shown_empty_instance_id_while_live_cell_has_one", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		ui.snap = &status.Snapshot{
			Host: "this computer",
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":        "build-bot",
						"mesh_id":     "mesh-1",
						"instance_id": "ins_LIVE",
						"local":       map[string]any{"state": "running"},
					},
				},
			},
		}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:         "cell:mesh-1/build-bot",
					Title:      "build-bot",
					CellName:   "build-bot",
					MeshID:     "mesh-1",
					InstanceID: "ins_LIVE",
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

		res := ui.SidebarChatDelete("cell:mesh-1/build-bot", true, "")
		if res.OK {
			t.Fatalf("expected delete with empty shownInstanceID while live cell has one to be refused, got %+v", res)
		}
		if res.Detail != wantRefused {
			t.Fatalf("Detail = %q, want %q", res.Detail, wantRefused)
		}
		if stopCalled {
			t.Fatalf("must NOT stop live cell when shownInstanceID was empty")
		}
		if readHiddenSidebarChats(ui.statePrefsDir())["cell:mesh-1/build-bot"] {
			t.Fatalf("cell must not be hidden when refused")
		}
	})

	// (c) Empty snap.Cells -> nothing stopped, entry removed.
	t.Run("c_empty_snap_cells_removes_without_stopping", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		ui.snap = &status.Snapshot{Host: "this computer", Cells: map[string]any{"cells": []any{}}}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:         "cell:mesh-1/gone-bot",
					Title:      "gone-bot",
					CellName:   "gone-bot",
					MeshID:     "mesh-1",
					InstanceID: "ins_OLD",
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

		res := ui.SidebarChatDelete("cell:mesh-1/gone-bot", true, "ins_OLD")
		if !res.OK {
			t.Fatalf("expected delete of gone cell with empty snap.Cells to succeed, got %+v", res)
		}
		if stopCalled {
			t.Fatalf("must NOT call stop when snap.Cells is empty")
		}
		if !readHiddenSidebarChats(ui.statePrefsDir())["cell:mesh-1/gone-bot"] {
			t.Fatalf("gone cell should be hidden/removed from sidebar")
		}
	})

	// (d) Cell really gone from non-empty snap.Cells -> nothing stopped, entry removed.
	t.Run("d_cell_gone_from_nonempty_snap_cells_removes_without_stopping", func(t *testing.T) {
		ui, _ := newTestSidebarLaunchUI(t)
		ui.snap = &status.Snapshot{
			Host: "this computer",
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":        "other-bot",
						"mesh_id":     "mesh-1",
						"instance_id": "ins_OTHER",
						"local":       map[string]any{"state": "running"},
					},
				},
			},
		}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{
					ID:         "cell:mesh-1/gone-bot",
					Title:      "gone-bot",
					CellName:   "gone-bot",
					MeshID:     "mesh-1",
					InstanceID: "ins_OLD",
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

		res := ui.SidebarChatDelete("cell:mesh-1/gone-bot", true, "ins_OLD")
		if !res.OK {
			t.Fatalf("expected delete of gone cell from non-empty snap.Cells to succeed, got %+v", res)
		}
		if stopCalled {
			t.Fatalf("must NOT call stop when cell is gone from snap.Cells")
		}
		if !readHiddenSidebarChats(ui.statePrefsDir())["cell:mesh-1/gone-bot"] {
			t.Fatalf("gone cell should be hidden/removed from sidebar")
		}
	})

	// (e) Same name in two meshes: ambiguous refused; exact match stops only that mesh.
	t.Run("e_same_name_two_meshes_ambiguous_refused_exact_stops_only_that_mesh", func(t *testing.T) {
		twoMeshes := map[string]any{
			"cells": []any{
				map[string]any{"name": "dup-bot", "mesh_id": "mesh-1", "instance_id": "ins_M1", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "dup-bot", "mesh_id": "mesh-2", "instance_id": "ins_M2", "local": map[string]any{"state": "running"}},
			},
		}

		ui, _ := newTestSidebarLaunchUI(t)
		ui.snap = &status.Snapshot{Host: "this computer", Cells: twoMeshes}
		prevExtra := sidebarExtraChatsFn
		sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
			return []SidebarChatItem{
				{ID: "cell:mesh-1/dup-bot", Title: "dup-bot", CellName: "dup-bot", MeshID: "mesh-1", InstanceID: "ins_M1", IsCell: true},
			}
		}
		t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

		// Ambiguous (empty shownInstanceID) -> refused.
		stopCalled := false
		ui.stopLiveCellFn = func(_ context.Context, _, _ string) error {
			stopCalled = true
			return nil
		}
		resAmb := ui.SidebarChatDelete("cell:mesh-1/dup-bot", true, "")
		if resAmb.OK || stopCalled || resAmb.Detail != wantRefused {
			t.Fatalf("expected ambiguous delete refused, got %+v (stopCalled=%v)", resAmb, stopCalled)
		}

		// Exact match via matchSidebarCellForDelete resolves mesh-1 only.
		meshID, found, ok := matchSidebarCellForDelete(extractLocalCells(twoMeshes), SidebarChatItem{
			CellName:   "dup-bot",
			MeshID:     "mesh-1",
			InstanceID: "ins_M1",
		})
		if !ok || !found || meshID != "mesh-1" {
			t.Fatalf("matchSidebarCellForDelete = (%q, %v, %v), want (mesh-1, true, true)", meshID, found, ok)
		}
	})

	// (f) Stdio cell mesh+instance mismatch does not stop it.
	t.Run("f_stdio_cell_mesh_and_instance_mismatch_does_not_stop", func(t *testing.T) {
		codexFake := &fakeCodexStdioSession{threadID: "t1"}
		openCodeFake := &fakeOpenCodeStdioSession{sessionID: "o1"}
		grokFake := &fakeGrokStdioSession{sessionID: "g1"}
		ui := &UI{
			codexSessions: map[string]codexStdioSessionEntry{
				"shared-cell": {session: codexFake, meshID: "mesh-1", instanceID: "ins-1"},
			},
			openCodeSessions: map[string]openCodeStdioSessionEntry{
				"shared-cell": {session: openCodeFake, meshID: "mesh-1", instanceID: "ins-1"},
			},
			grokSessions: map[string]grokStdioSessionEntry{
				"shared-cell": {session: grokFake, meshID: "mesh-1", instanceID: "ins-1"},
			},
		}

		// Wrong mesh -> must not stop.
		if ui.stopSidebarCodexStdioCell("shared-cell", "mesh-2", "ins-1") || codexFake.closed {
			t.Fatalf("codex session stopped on mesh mismatch")
		}
		if ui.stopSidebarOpenCodeStdioCell("shared-cell", "mesh-2", "ins-1") || openCodeFake.closed {
			t.Fatalf("opencode session stopped on mesh mismatch")
		}
		if ui.stopSidebarGrokStdioCell("shared-cell", "mesh-2", "ins-1") || grokFake.closed {
			t.Fatalf("grok session stopped on mesh mismatch")
		}

		// Wrong instance_id -> must not stop.
		if ui.stopSidebarCodexStdioCell("shared-cell", "mesh-1", "ins-2") || codexFake.closed {
			t.Fatalf("codex session stopped on instance_id mismatch")
		}
		if ui.stopSidebarOpenCodeStdioCell("shared-cell", "mesh-1", "ins-2") || openCodeFake.closed {
			t.Fatalf("opencode session stopped on instance_id mismatch")
		}
		if ui.stopSidebarGrokStdioCell("shared-cell", "mesh-1", "ins-2") || grokFake.closed {
			t.Fatalf("grok session stopped on instance_id mismatch")
		}

		// Empty mesh+instance -> must not stop by name alone when session has mesh+instance.
		if ui.stopSidebarCodexStdioCell("shared-cell", "", "") || codexFake.closed {
			t.Fatalf("codex session stopped by name alone")
		}
		if ui.stopSidebarOpenCodeStdioCell("shared-cell", "", "") || openCodeFake.closed {
			t.Fatalf("opencode session stopped by name alone")
		}
		if ui.stopSidebarGrokStdioCell("shared-cell", "", "") || grokFake.closed {
			t.Fatalf("grok session stopped by name alone")
		}

		// Exact match -> stops all three cleanly.
		if !ui.stopSidebarCodexStdioCell("shared-cell", "mesh-1", "ins-1") || !codexFake.closed {
			t.Fatalf("codex session did not stop on exact match")
		}
		if !ui.stopSidebarOpenCodeStdioCell("shared-cell", "mesh-1", "ins-1") || !openCodeFake.closed {
			t.Fatalf("opencode session did not stop on exact match")
		}
		if !ui.stopSidebarGrokStdioCell("shared-cell", "mesh-1", "ins-1") || !grokFake.closed {
			t.Fatalf("grok session did not stop on exact match")
		}
	})
}

// Delete of a cell that doesn't run only takes it out of the list: a4sx refuses to stop a cell that isn't running, and the
// cell then couldn't be removed at all. A cell in no mesh has an instance id too.
func TestDeleteOfAStoppedCellStopsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		cell    map[string]any
		id      string
		running bool
	}{
		"stopped":             {map[string]any{"name": "old", "mesh_id": "mesh-1", "instance_id": "ins_1", "local": map[string]any{"state": "stopped"}}, "cell:mesh-1/old", false},
		"running":             {map[string]any{"name": "old", "mesh_id": "mesh-1", "instance_id": "ins_1", "local": map[string]any{"state": "running"}}, "cell:mesh-1/old", true},
		"in no mesh, stopped": {map[string]any{"name": "old", "standalone": true, "instance_id": "ins_1", "local": map[string]any{"state": "stopped"}}, "cell:/old", false},
		"in no mesh, running": {map[string]any{"name": "old", "standalone": true, "instance_id": "ins_1", "local": map[string]any{"state": "running"}}, "cell:/old", true},
	} {
		t.Run(name, func(t *testing.T) {
			u, _ := newTestSidebarLaunchUI(t)
			u.snap = &status.Snapshot{
				Host:  "this computer",
				Cells: map[string]any{"cells": []any{tc.cell}},
				Flows: map[string]status.Flow{"old": {Harness: "claude", State: "stale"}},
			}
			stops := 0
			u.stopLiveCellFn = func(context.Context, string, string) error {
				stops++
				if !tc.running {
					return errors.New("old isn't running on this host")
				}
				return nil
			}
			item, ok := u.findSidebarChat(tc.id)
			if !ok || item.InstanceID != "ins_1" {
				t.Fatalf("listed: %v, instance id %q", ok, item.InstanceID)
			}
			res := u.SidebarChatDelete(tc.id, true, item.InstanceID)
			if !res.OK {
				t.Fatalf("delete: %+v", res)
			}
			if want := map[bool]int{true: 1}[tc.running]; stops != want {
				t.Fatalf("%d stops, want %d", stops, want)
			}
			if !readHiddenSidebarChats(u.statePrefsDir())[tc.id] {
				t.Fatal("not hidden")
			}
		})
	}
}

// A removed chat stays away when it is closed or opened: its id changes with that.
func TestARemovedChatStaysRemoved(t *testing.T) {
	const sid = "0b7c1f7e-1111-4222-8333-444455556666"
	open := SidebarChatItem{ID: "chat:claude:" + sid, SessionID: sid, Harness: "claude"}
	closed := SidebarChatItem{ID: sid, SessionID: sid, Harness: "claude"}
	other := SidebarChatItem{ID: "chat:claude:other", SessionID: "other", Harness: "claude"}
	for _, removed := range []SidebarChatItem{open, closed} {
		list := map[string]bool{removed.ID: true}
		if !sidebarHides(open, list) || !sidebarHides(closed, nil, list) {
			t.Errorf("removed as %q, it comes back", removed.ID)
		}
		if sidebarHides(other, list) || sidebarHides(SidebarChatItem{ID: "cell:m/x", IsCell: true, SessionID: sid}, list) {
			t.Error("something else is hidden too")
		}
	}
}

// Two cells of one name, one in a mesh and one in no mesh: whether this one runs is what its own entry says.
func TestAStoppedNamesakeDoesntCountAsStopped(t *testing.T) {
	cell := func(mesh, inst, state string) map[string]any {
		m := map[string]any{"name": "old", "instance_id": inst, "local": map[string]any{"state": state}}
		if mesh == "" {
			m["standalone"] = true
		} else {
			m["mesh_id"] = mesh
		}
		return m
	}
	for _, tc := range []struct {
		alone, inMesh   string
		mesh, inst      string
		stopped         bool
	}{
		{alone: "stored", inMesh: "running", mesh: "mesh-1", inst: "ins_2"},
		{alone: "running", inMesh: "stored", mesh: "", inst: "ins_1"},
		{alone: "stored", inMesh: "stored", mesh: "mesh-1", inst: "ins_2", stopped: true},
		{alone: "stored", inMesh: "", mesh: "mesh-1", inst: "ins_2"},
		{alone: "stored", inMesh: "stored", mesh: "mesh-1", inst: "ins_9"},
	} {
		cells := []map[string]any{cell("", "ins_1", tc.alone), cell("mesh-1", "ins_2", tc.inMesh)}
		snap := &status.Snapshot{Cells: map[string]any{"cells": []any{cells[0], cells[1]}}}
		if got := sidebarCellIsStopped(snap, cells, "old", tc.mesh, tc.inst); got != tc.stopped {
			t.Errorf("%+v: stopped %v", tc, got)
		}
	}
}

// Two cells of one name in two meshes: the row of the running one names its mesh and shows it running, and if none runs,
// each has a row of its own. It was one row without a mesh, shown as stopped, with the other cell behind its menu.
func TestTwoCellsOfOneNameInTheChatList(t *testing.T) {
	cell := func(mesh, inst, state string) any {
		return map[string]any{"name": "alice", "mesh_id": mesh, "instance_id": inst, "local": map[string]any{"state": state}}
	}
	for _, tc := range []struct {
		first, second string
		want          map[string]bool // id -> running
	}{
		{"stored", "running", map[string]bool{"cell:mesh-2/alice": true}},
		{"running", "stored", map[string]bool{"cell:mesh-1/alice": true}},
		{"stored", "stored", map[string]bool{"cell:mesh-1/alice": false, "cell:mesh-2/alice": false}},
	} {
		u, _ := newTestSidebarLaunchUI(t)
		u.snap = &status.Snapshot{
			Host:  "this computer",
			Cells: map[string]any{"cells": []any{cell("mesh-1", "ins_1", tc.first), cell("mesh-2", "ins_2", tc.second)}},
			Flows: map[string]status.Flow{"alice": {Harness: "claude", State: "live"}},
		}
		got := map[string]bool{}
		for _, it := range u.collectSidebarChats(sidebarPrefs{}) {
			if it.CellName == "alice" {
				got[it.ID] = it.Live
				if want := "ins_" + strings.TrimPrefix(it.MeshID, "mesh-"); it.InstanceID != want {
					t.Errorf("%s has the instance id %q, want %q", it.ID, it.InstanceID, want)
				}
			}
		}
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s/%s: %v, want %v", tc.first, tc.second, got, tc.want)
		}
	}
}
