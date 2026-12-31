package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestRestoreDialogOptionsAndEndToEndBringBack(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 15, 0, 0, time.UTC)

	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = dir
	ui.savedNowFn = func() time.Time { return now }

	harnessRoot := t.TempDir()
	paths := sessionbackup.HarnessPaths{
		ClaudeDir:             filepath.Join(harnessRoot, "claude"),
		CodexHome:             filepath.Join(harnessRoot, "codex"),
		OpenCodeDataDir:       filepath.Join(harnessRoot, "opencode"),
		GrokHome:              filepath.Join(harnessRoot, "grok"),
		AntigravityRestoreDir: filepath.Join(harnessRoot, "antigravity"),
		StateDir:              filepath.Join(harnessRoot, "state"),
	}
	ui.restorePathsFn = func() sessionbackup.HarnessPaths { return paths }

	runningID := "live-running-chat-999"
	ui.activeSessionsFn = func() []string { return []string{runningID} }
	ui.programAvailableFn = func(string) (bool, string) { return true, "" }

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "release-notes.jsonl")
	snapBody := "{\"role\":\"user\",\"text\":\"Write release notes for v1.1\"}\n{\"role\":\"assistant\",\"text\":\"Drafted v1.1 release notes with 3 highlights.\"}\n"
	if err := os.WriteFile(snapPath, []byte(snapBody), 0o600); err != nil {
		t.Fatal(err)
	}

	item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "v1.1 release notes",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramGrok,
		SavedAt:      now.Add(-10 * time.Minute),
		SizeBytes:    int64(len(snapBody)),
		ComputerName: "work-laptop",
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. GetRestoreDialog defaults to original program and returns all 5 programs + limitation notes.
	dlg := ui.GetRestoreDialog(item.ID)
	if !dlg.OK || dlg.Item == nil {
		t.Fatalf("GetRestoreDialog failed: %+v", dlg)
	}
	if dlg.DefaultProgram != sessionbackup.ProgramGrok {
		t.Fatalf("DefaultProgram=%q, want %q", dlg.DefaultProgram, sessionbackup.ProgramGrok)
	}
	if dlg.CellModeLabel != RestoreDialogCellModeLabel {
		t.Fatalf("CellModeLabel=%q, want %q", dlg.CellModeLabel, RestoreDialogCellModeLabel)
	}
	if dlg.ProgramModeLabel != "Open plainly in Grok" {
		t.Fatalf("ProgramModeLabel=%q, want %q", dlg.ProgramModeLabel, "Open plainly in Grok")
	}
	if len(dlg.Programs) != 5 {
		t.Fatalf("expected 5 programs, got %d", len(dlg.Programs))
	}
	defaultCount := 0
	for _, p := range dlg.Programs {
		if p.Default {
			defaultCount++
			if p.Program != sessionbackup.ProgramGrok {
				t.Fatalf("wrong default program: %+v", p)
			}
			if p.LimitationNote != sessionbackup.LimitationNoteGrok {
				t.Fatalf("expected Grok limitation note, got %q", p.LimitationNote)
			}
		}
	}
	if defaultCount != 1 {
		t.Fatalf("expected exactly 1 default program, got %d", defaultCount)
	}

	// 2. End-to-end BringBackSavedItem via newUI's wired bringBackFn works for all 5 programs in both modes.
	workDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, prog := range sessionbackup.SupportedPrograms {
		if prog == sessionbackup.ProgramCursor {
			continue // Cursor discovery is read-only in the Chats tree (no native restore writer yet).
		}
		for _, mode := range []string{"cell", "program"} {
			res := ui.BringBackSavedItem(SavedBringBackRequest{
				ID:            item.ID,
				Mode:          mode,
				TargetProgram: prog,
				WorkDir:       workDir,
				Confirmed:     true,
			})
			if !res.OK {
				t.Fatalf("BringBackSavedItem(%s, %s) failed: %+v", prog, mode, res)
			}
			if res.Program != prog || res.Mode != mode || res.SessionID == "" || res.SessionID == runningID {
				t.Fatalf("unexpected BringBackSavedItem result for %s/%s: %+v", prog, mode, res)
			}
			if res.TurnsRestored != 2 {
				t.Fatalf("TurnsRestored=%d, want 2", res.TurnsRestored)
			}
			raw, err := os.ReadFile(res.RestoredPath)
			if err != nil {
				t.Fatalf("read restored file for %s/%s: %v", prog, mode, err)
			}
			if !strings.Contains(string(raw), "Write release notes for v1.1") {
				t.Fatalf("restored %s/%s file missing earlier turn", prog, mode)
			}
		}
	}

	// 3. Refuses to overwrite a running chat.
	refused := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:              item.ID,
		Mode:            "program",
		TargetProgram:   sessionbackup.ProgramClaudeCode,
		WorkDir:         workDir,
		TargetSessionID: runningID,
		AllowOverwrite:  true,
		Confirmed:       true,
	})
	if refused.OK || refused.Error != RestoreDialogRunningChatRefusedErr {
		t.Fatalf("expected running chat refusal, got %+v", refused)
	}

	// 4. Refuses to overwrite an existing non-running session without AllowOverwrite.
	first := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:              item.ID,
		Mode:            "program",
		TargetProgram:   sessionbackup.ProgramClaudeCode,
		WorkDir:         workDir,
		TargetSessionID: "stopped-existing-01",
		Confirmed:       true,
	})
	if !first.OK {
		t.Fatalf("initial restore failed: %+v", first)
	}
	second := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:              item.ID,
		Mode:            "program",
		TargetProgram:   sessionbackup.ProgramClaudeCode,
		WorkDir:         workDir,
		TargetSessionID: "stopped-existing-01",
		AllowOverwrite:  false,
		Confirmed:       true,
	})
	if second.OK || !second.NeedsOverwriteConfirm || second.Error != RestoreDialogOverwriteConfirmErr {
		t.Fatalf("expected overwrite confirmation prompt, got %+v", second)
	}
}

func TestRestoreDialogModalAssetsWiring(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	for _, want := range []string{
		`id="saved-bb-program"`,
		`id="saved-bb-limitation"`,
		`Bring back as a cell`,
		`Open plainly in the program`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`call("GetRestoreDialog"`,
		`target_program: targetProgram`,
		`Open plainly in ${prog}`,
		`#saved-bb-limitation`,
		`#saved-bb-detach-unreachable`,
		`detach_unreachable`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestCheckProgramAvailableUsesDetectHarnesses(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	workDir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 30, 0, 0, time.UTC)

	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = dir
	ui.savedNowFn = func() time.Time { return now }
	ui.activeSessionsFn = func() []string { return nil }
	ui.restorePathsFn = func() sessionbackup.HarnessPaths {
		return sessionbackup.HarnessPaths{
			ClaudeDir: filepath.Join(dir, "claude"),
			CodexHome: filepath.Join(dir, "codex"),
			StateDir:  dir,
		}
	}
	// Wire a real status.HarnessDetector where Claude Code is installed and Codex is NOT installed.
	// Crucially, ui.programAvailableFn is nil so we exercise the real production fallback!
	ui.harnesses = &status.HarnessDetector{
		GOOS:    "linux",
		HomeDir: filepath.Join(dir, "empty-home"),
		A4SXDir: filepath.Join(dir, "a4sx"),
		Getenv:  func(string) string { return "" },
		LookPath: func(bin string) (string, error) {
			if bin == "claude" {
				return "/usr/local/bin/claude", nil
			}
			return "", errors.New("not found")
		},
		Stat:    func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		ReadDir: func(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist },
		RunVersionFn: func(context.Context, string, ...string) (string, error) {
			return "1.0.0", nil
		},
	}

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "codex-check.jsonl")
	if err := os.WriteFile(snapPath, []byte(`{"role":"user","text":"hello"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Codex Check",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramCodex,
		SavedAt:      now,
		SizeBytes:    128,
		ComputerName: "work-box",
		SourcePath:   workDir,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Codex is NOT installed -> GetRestoreDialog marks ProgramOK=false and CanRestore=false.
	dlg := ui.GetRestoreDialog(item.ID)
	if !dlg.OK || dlg.Preflight == nil || dlg.Preflight.ProgramOK || dlg.CanRestore {
		t.Fatalf("expected Codex missing in preflight, got dlg=%+v preflight=%+v", dlg, dlg.Preflight)
	}
	// BringBackSavedItem for Codex blocks with ProgramMissing=true.
	blocked := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramCodex,
		WorkDir:       workDir,
		Confirmed:     true,
	})
	if blocked.OK || !blocked.ProgramMissing {
		t.Fatalf("expected ProgramMissing for uninstalled Codex, got %+v", blocked)
	}

	// 2. Claude Code IS installed -> BringBackSavedItem succeeds.
	okRes := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir:       workDir,
		Confirmed:     true,
	})
	if !okRes.OK {
		t.Fatalf("expected installed Claude Code to succeed, got %+v", okRes)
	}

	// 3. When u.harnesses == nil, checkProgramAvailable falls back to detectHarnessesFn (status.DetectHarnesses).
	origDetect := detectHarnessesFn
	t.Cleanup(func() { detectHarnessesFn = origDetect })
	calledDetect := false
	detectHarnessesFn = func(context.Context, bool) []status.HarnessInfo {
		calledDetect = true
		return []status.HarnessInfo{
			{ID: "grok", Name: "Grok Build", Installed: false},
			{ID: "opencode", Name: "OpenCode", Installed: true},
		}
	}
	bareUI := &UI{}
	if ok, _ := bareUI.checkProgramAvailable(sessionbackup.ProgramGrok); ok || !calledDetect {
		t.Fatalf("expected bareUI Grok check to call detectHarnessesFn and report missing (ok=%v called=%v)", ok, calledDetect)
	}
	if ok, msg := bareUI.checkProgramAvailable(sessionbackup.ProgramOpenCode); !ok || msg != "" {
		t.Fatalf("expected bareUI OpenCode installed=true, got ok=%v msg=%q", ok, msg)
	}
}

func TestUnreachableMachineADetachEscapeHatch(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	workDir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 45, 0, 0, time.UTC)

	stopCalls := 0
	detachCalls := 0
	detachedHost := ""
	detachedCell := ""

	ui := &UI{
		prefsDir:           dir,
		savedNowFn:         func() time.Time { return now },
		programAvailableFn: func(string) (bool, string) { return true, "" },
		restorePathsFn: func() sessionbackup.HarnessPaths {
			return sessionbackup.HarnessPaths{
				ClaudeDir: filepath.Join(dir, "claude"),
				StateDir:  dir,
			}
		},
		liveCellStatusFn: func(context.Context, sessionbackup.SavedItem) LiveCellStatus {
			return LiveCellStatus{
				Checked:   true,
				Running:   true,
				Reachable: false,
				LiveHost:  "Lost Laptop",
			}
		},
		stopLiveCellFn: func(context.Context, string, string) error {
			stopCalls++
			return nil
		},
		detachUnreachableCellFn: func(_ context.Context, host, cell string) error {
			detachCalls++
			detachedHost = host
			detachedCell = cell
			return nil
		},
	}
	ui.bringBackFn = ui.defaultBringBackHandler

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "lost-laptop.jsonl")
	if err := os.WriteFile(snapPath, []byte(`{"role":"user","text":"Continue on Machine B"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Field Cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now,
		SizeBytes:    256,
		ComputerName: "Lost Laptop",
		SourcePath:   workDir,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Without DetachUnreachable, returns StopUnconfirmed with both "Check again" and "Detach unreachable cell".
	blocked := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "cell",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir:       workDir,
		StopConfirmed: true,
		Confirmed:     true,
	})
	if blocked.OK || !blocked.StopUnconfirmed || stopCalls != 0 || detachCalls != 0 {
		t.Fatalf("expected StopUnconfirmed without detach, got %+v", blocked)
	}
	if len(blocked.UnreachableActions) != 2 ||
		blocked.UnreachableActions[0] != RestoreDialogCheckAgainAction ||
		blocked.UnreachableActions[1] != RestoreDialogDetachUnreachableAction {
		t.Fatalf("UnreachableActions=%v, want [%q, %q]", blocked.UnreachableActions, RestoreDialogCheckAgainAction, RestoreDialogDetachUnreachableAction)
	}

	// 2. With DetachUnreachable=true, invokes detachUnreachableCellFn (not stopLiveCellFn) and restores with fresh keys.
	res := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:                item.ID,
		Mode:              "cell",
		TargetProgram:     sessionbackup.ProgramClaudeCode,
		WorkDir:           workDir,
		StopConfirmed:     true,
		DetachUnreachable: true,
		Confirmed:         true,
	})
	if !res.OK || !res.DetachedUnreachable || res.SessionID == "" {
		t.Fatalf("expected DetachUnreachable bring-back to succeed, got %+v", res)
	}
	if stopCalls != 0 || detachCalls != 1 || detachedHost != "Lost Laptop" || detachedCell != "Field Cell" {
		t.Fatalf("unexpected stop/detach calls: stop=%d detach=%d host=%q cell=%q", stopCalls, detachCalls, detachedHost, detachedCell)
	}
}

func TestCheckRestoreOwnershipSignedOutAndMismatch(t *testing.T) {
	t.Parallel()

	item := sessionbackup.SavedItem{Name: "my-cell"}

	// (a) Signed-out person bringing back their own chat -> ALLOWED.
	signedOutUI := &UI{
		snap: &status.Snapshot{
			Me: nil,
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":     "my-cell",
						"owner_id": "acct-bob",
					},
				},
			},
		},
	}
	if err := signedOutUI.checkRestoreOwnership(t.Context(), item); err != nil {
		t.Fatalf("signed-out restore should be allowed, got %v", err)
	}

	// (b) Signed-in different account -> REFUSED.
	mismatchUI := &UI{
		snap: &status.Snapshot{
			Me: map[string]any{"account_id": "acct-alice"},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":     "my-cell",
						"owner_id": "acct-bob",
					},
				},
			},
		},
	}
	if err := mismatchUI.checkRestoreOwnership(t.Context(), item); err == nil {
		t.Fatal("signed-in account mismatch should be refused")
	}

	// (c) Signed-in matching account -> ALLOWED.
	matchingUI := &UI{
		snap: &status.Snapshot{
			Me: map[string]any{"account_id": "acct-alice"},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":     "my-cell",
						"owner_id": "acct-alice",
					},
				},
			},
		},
	}
	if err := matchingUI.checkRestoreOwnership(t.Context(), item); err != nil {
		t.Fatalf("signed-in matching account should be allowed, got %v", err)
	}
}
