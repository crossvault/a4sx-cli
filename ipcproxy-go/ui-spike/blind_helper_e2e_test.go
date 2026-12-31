package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestBlindHelperOneMinuteEndToEndT1T2T3(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	start := time.Now()

	tmp := t.TempDir()
	now := time.Date(2026, 12, 26, 8, 35, 0, 0, time.UTC)

	// 1. Simulated running cell conversation with 3 turns + planted secret tokens.
	runningSessionID := "live-running-atlas-session-001"
	plantedSecret1 := "sk-ant-api03-PLANTED_SECRET_TOKEN_9876543210abcdef"
	plantedSecret2 := "PLANTED_BEARER_SECRET_XYZ123"

	liveDir := filepath.Join(tmp, "live-claude-chat")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	liveChatFile := filepath.Join(liveDir, runningSessionID+".jsonl")
	liveChatContent := strings.Join([]string{
		`{"role":"user","text":"Turn 1: Check the build pipeline status for atlas."}`,
		`{"role":"assistant","text":"Turn 2: Pipeline is green; auth header Bearer ` + plantedSecret2 + ` and key ` + plantedSecret1 + ` checked."}`,
		`{"role":"user","text":"Turn 3: Great, now prepare the v1.1 release checklist."}`,
	}, "\n") + "\n"
	if err := os.WriteFile(liveChatFile, []byte(liveChatContent), 0o600); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(liveChatFile)
	if err != nil {
		t.Fatal(err)
	}
	origBytes := []byte(liveChatContent)

	workDir := filepath.Join(tmp, "atlas-repo")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	harnessRoot := filepath.Join(tmp, "harnesses")
	paths := sessionbackup.HarnessPaths{
		ClaudeDir:             filepath.Join(harnessRoot, "claude"),
		CodexHome:             filepath.Join(harnessRoot, "codex"),
		OpenCodeDataDir:       filepath.Join(harnessRoot, "opencode"),
		GrokHome:              filepath.Join(harnessRoot, "grok"),
		AntigravityRestoreDir: filepath.Join(harnessRoot, "antigravity"),
		StateDir:              filepath.Join(harnessRoot, "state"),
	}

	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = filepath.Join(tmp, "app-state")
	ui.savedNowFn = func() time.Time { return now }
	ui.restorePathsFn = func() sessionbackup.HarnessPaths { return paths }
	ui.activeSessionsFn = func() []string { return []string{runningSessionID} }
	ui.programAvailableFn = func(string) (bool, string) { return true, "" }
	ui.snap = &status.Snapshot{
		Host: "win-dev-box",
		Me:   map[string]any{"account_id": "acct-helper"},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":      "atlas-build-cell",
					"mesh_name": "team-mesh",
					"harness":   "Claude Code",
					"owner_id":  "acct-helper",
				},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"atlas-build-cell": {
				Cell:      "atlas-build-cell",
				Harness:   "Claude Code",
				WakeMode:  "auto",
				Reachable: true,
			},
		},
		WakePrompts: map[string]status.WakePromptState{
			"atlas-build-cell": {AutoWakeState: "on"},
		},
		RebootRecovery: map[string]string{
			"atlas-build-cell": "yes",
		},
		Sessions: []status.Session{
			{
				SessionID: runningSessionID,
				Name:      "Atlas Build Chat",
				Harness:   "Claude Code",
				Cell:      "atlas-build-cell",
				Cwd:       workDir,
				Live:      true,
				Status:    "running",
			},
		},
	}
	ui.saveActionState().nowFn = func() time.Time { return now }
	ui.saveActionState().historyFilesFn = func(cellName, sessionID, cwd string) []string {
		return []string{liveChatFile}
	}

	// 2. Call T2 SaveCell -> verify it lands in T1 ListSaved with name, program, when, size, computer,
	//    and planted secrets are completely GONE.
	tSaveStart := time.Now()
	saveRes := ui.SaveCell("atlas-build-cell")
	tSaveDur := time.Since(tSaveStart)
	if !saveRes.OK {
		t.Fatalf("T2 SaveCell failed: %+v", saveRes)
	}
	if saveRes.SnapshotID == "" {
		t.Fatalf("expected non-empty SnapshotID, got %+v", saveRes)
	}
	if saveRes.PrivacyNotice == "" {
		t.Fatalf("expected honest PrivacyNotice, got empty")
	}

	// Walk entire saved-sessions directory (catalog + snapshots) and prove planted secrets are GONE.
	savedStateRoot := filepath.Join(ui.prefsDir, "saved-sessions")
	if err := filepath.WalkDir(savedStateRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, secret := range []string{plantedSecret1, plantedSecret2} {
			if strings.Contains(string(b), secret) {
				t.Errorf("SECURITY FAILURE: planted secret %q leaked into %s", secret, path)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk saved state root: %v", err)
	}

	// Verify T1 ListSaved("") contains all required fields.
	listAll := ui.ListSaved("")
	if listAll.Error != "" || len(listAll.Items) != 1 {
		t.Fatalf("T1 ListSaved('') expected 1 item, got %+v", listAll)
	}
	it := listAll.Items[0]
	if it.Name != "atlas-build-cell" {
		t.Errorf("Name=%q, want atlas-build-cell", it.Name)
	}
	if it.Program != "Claude Code" {
		t.Errorf("Program=%q, want Claude Code", it.Program)
	}
	if it.SavedAt == "" || it.WhenLabel == "" {
		t.Errorf("missing when metadata: SavedAt=%q WhenLabel=%q", it.SavedAt, it.WhenLabel)
	}
	if it.SizeBytes <= 0 || it.SizeLabel == "" {
		t.Errorf("missing size metadata: SizeBytes=%d SizeLabel=%q", it.SizeBytes, it.SizeLabel)
	}
	if it.ComputerName != "win-dev-box" {
		t.Errorf("ComputerName=%q, want win-dev-box", it.ComputerName)
	}

	// 3. Search for it by name via T1 ListSaved(query) -> OpenSavedItem -> verify earlier turns appear in preview.
	tSearchStart := time.Now()
	found := ui.ListSaved("atlas-build")
	if len(found.Items) != 1 || found.Items[0].ID != saveRes.SnapshotID {
		t.Fatalf("T1 ListSaved('atlas-build') expected match %q, got %+v", saveRes.SnapshotID, found)
	}
	opened := ui.OpenSavedItem(found.Items[0].ID)
	tSearchDur := time.Since(tSearchStart)
	if !opened.OK || !opened.SnapshotAvailable {
		t.Fatalf("T1 OpenSavedItem failed: %+v", opened)
	}
	if len(opened.PreviewTurns) < 3 {
		t.Fatalf("expected at least 3 preview turns, got %d (%+v)", len(opened.PreviewTurns), opened.PreviewTurns)
	}
	var previewJoined strings.Builder
	for _, turn := range opened.PreviewTurns {
		previewJoined.WriteString(turn.Role)
		previewJoined.WriteString(": ")
		previewJoined.WriteString(turn.Text)
		previewJoined.WriteString("\n")
	}
	previewStr := previewJoined.String()
	for _, wantTurn := range []string{
		"Turn 1: Check the build pipeline status for atlas.",
		"Turn 2: Pipeline is green;",
		"Turn 3: Great, now prepare the v1.1 release checklist.",
	} {
		if !strings.Contains(previewStr, wantTurn) {
			t.Errorf("OpenSavedItem preview missing %q; preview:\n%s", wantTurn, previewStr)
		}
	}
	for _, secret := range []string{plantedSecret1, plantedSecret2} {
		if strings.Contains(previewStr, secret) {
			t.Errorf("SECURITY FAILURE: planted secret %q appeared in OpenSavedItem preview", secret)
		}
	}

	// 4. Call T3 GetRestoreDialog + BringBackSavedItem in BOTH "program" and "cell" modes.
	tRestoreStart := time.Now()
	dlg := ui.GetRestoreDialog(found.Items[0].ID)
	if !dlg.OK || dlg.Item == nil {
		t.Fatalf("T3 GetRestoreDialog failed: %+v", dlg)
	}
	if dlg.DefaultProgram != sessionbackup.ProgramClaudeCode {
		t.Errorf("DefaultProgram=%q, want %q", dlg.DefaultProgram, sessionbackup.ProgramClaudeCode)
	}
	if dlg.DefaultMode != "cell" {
		t.Errorf("DefaultMode=%q, want cell", dlg.DefaultMode)
	}
	if len(dlg.Programs) != 5 {
		t.Errorf("expected 5 programs in restore dialog, got %d", len(dlg.Programs))
	}

	// Verify running chat protection: refusing to overwrite runningSessionID.
	refused := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:              found.Items[0].ID,
		Mode:            "program",
		TargetProgram:   dlg.DefaultProgram,
		WorkDir:         workDir,
		TargetSessionID: runningSessionID,
		AllowOverwrite:  true,
		Confirmed:       true,
	})
	if refused.OK || refused.Error != RestoreDialogRunningChatRefusedErr {
		t.Fatalf("expected running chat overwrite refusal, got %+v", refused)
	}

	for _, mode := range []string{"program", "cell"} {
		res := ui.BringBackSavedItem(SavedBringBackRequest{
			ID:            found.Items[0].ID,
			Mode:          mode,
			TargetProgram: dlg.DefaultProgram,
			WorkDir:       workDir,
			CellName:      "atlas-build-cell-restored",
			Confirmed:     true,
		})
		if !res.OK {
			t.Fatalf("T3 BringBackSavedItem(mode=%s) failed: %+v", mode, res)
		}
		if res.Mode != mode {
			t.Errorf("mode=%s: result Mode=%q", mode, res.Mode)
		}
		if res.SessionID == "" || res.SessionID == runningSessionID {
			t.Errorf("mode=%s: invalid restored SessionID=%q", mode, res.SessionID)
		}
		if res.TurnsRestored != 3 {
			t.Errorf("mode=%s: TurnsRestored=%d, want 3", mode, res.TurnsRestored)
		}
		restoredRaw, err := os.ReadFile(res.RestoredPath)
		if err != nil {
			t.Fatalf("mode=%s: read restored file %q: %v", mode, res.RestoredPath, err)
		}
		restoredStr := string(restoredRaw)
		for _, wantTurn := range []string{
			"Turn 1: Check the build pipeline status for atlas.",
			"Turn 2: Pipeline is green;",
			"Turn 3: Great, now prepare the v1.1 release checklist.",
		} {
			if !strings.Contains(restoredStr, wantTurn) {
				t.Errorf("mode=%s: restored file missing %q", mode, wantTurn)
			}
		}
		for _, secret := range []string{plantedSecret1, plantedSecret2} {
			if strings.Contains(restoredStr, secret) {
				t.Errorf("mode=%s: SECURITY FAILURE: planted secret %q in restored file", mode, secret)
			}
		}
	}
	tRestoreDur := time.Since(tRestoreStart)

	// Verify the original running chat file is 100% untouched (bytes + modtime).
	afterBytes, err := os.ReadFile(liveChatFile)
	if err != nil {
		t.Fatalf("read original running chat file: %v", err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("original running chat file was modified!")
	}
	afterInfo, err := os.Stat(liveChatFile)
	if err != nil {
		t.Fatalf("stat original running chat file: %v", err)
	}
	if !afterInfo.ModTime().Equal(origInfo.ModTime()) {
		t.Fatalf("original running chat file modtime changed: %v -> %v", origInfo.ModTime(), afterInfo.ModTime())
	}

	totalDur := time.Since(start)
	t.Logf("TIMING: save=%v search+open=%v restore(both)=%v total=%v", tSaveDur, tSearchDur, tRestoreDur, totalDur)
	if totalDur > time.Minute {
		t.Fatalf("end-to-end flow took %v, exceeds 1-minute acceptance target", totalDur)
	}
}
