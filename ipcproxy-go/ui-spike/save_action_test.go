package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestUISaveCellAndSaveChatPrivateOnly(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	t.Parallel()

	tmp := t.TempDir()
	convFile := filepath.Join(tmp, "chat.jsonl")
	if err := os.WriteFile(convFile, []byte(`{"role":"user","text":"hello"}`+"\n"+`{"role":"assistant","text":"Bearer SECRET_TOKEN_SHOULD_NOT_APPEAR"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Date(2026, 12, 26, 8, 30, 0, 0, time.UTC)
	u := &UI{
		prefsDir: filepath.Join(tmp, "state"),
		snap: &status.Snapshot{
			Host: "workstation-1",
			Me:   map[string]any{"account_id": "acct-alice"},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":     "my-cell",
						"mesh_id":  "mesh-1",
						"harness":  "claude-code",
						"owner_id": "acct-alice",
					},
				},
			},
			Proxies: map[string]status.ProxyStatus{
				"my-cell": {Cell: "my-cell", Harness: "Claude Code", WakeMode: "auto", Reachable: true},
			},
			WakePrompts: map[string]status.WakePromptState{
				"my-cell": {AutoWakeState: "on"},
			},
			RebootRecovery: map[string]string{
				"my-cell": "yes",
			},
			Sessions: []status.Session{
				{
					SessionID: "sess-open-1",
					Name:      "Planning Chat",
					Harness:   "Antigravity",
					Live:      true,
					Cwd:       "/projects/app",
				},
			},
		},
	}
	u.saveActionState().nowFn = func() time.Time { return fixedNow }
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{convFile} }

	// 1. Save owned local cell succeeds and strips secrets.
	res := u.SaveCell("my-cell")
	if !res.OK {
		t.Fatalf("SaveCell(my-cell) failed: %+v", res)
	}
	if res.PrivacyNotice != sessionbackup.PrivacyNotice {
		t.Errorf("unexpected PrivacyNotice: %q", res.PrivacyNotice)
	}
	if res.SnapshotID == "" {
		t.Fatal("expected non-empty SnapshotID")
	}

	// Verify no secret leaked into saved snapshot.
	savedRoot := filepath.Join(u.prefsDir, "saved-sessions", "snapshots", res.SnapshotID)
	err := filepath.WalkDir(savedRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "SECRET_TOKEN_SHOULD_NOT_APPEAR") {
			t.Errorf("secret leaked into %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Refuses saving another person's / non-local peer cell.
	refused := u.SaveCell("teammate-remote-cell")
	if refused.OK {
		t.Fatalf("expected SaveCell to refuse non-local cell, got %+v", refused)
	}
	if !strings.Contains(strings.ToLower(refused.Error), "only save your own") {
		t.Errorf("expected clear ownership error, got %q", refused.Error)
	}

	// 3. Save open local chat succeeds and both items appear immediately in T1's Saved catalog.
	chatRes := u.SaveChat("sess-open-1")
	if !chatRes.OK {
		t.Fatalf("SaveChat(sess-open-1) failed: %+v", chatRes)
	}
	if chatRes.Target != "Planning Chat" {
		t.Errorf("expected Target 'Planning Chat', got %q", chatRes.Target)
	}

	list := u.ListSaved("")
	if list.Total != 2 {
		t.Fatalf("expected 2 items in Saved catalog after SaveCell + SaveChat, got %d (%+v)", list.Total, list.Items)
	}
	opened := u.OpenSavedItem(res.SnapshotID)
	if !opened.OK || !opened.SnapshotAvailable || len(opened.PreviewTurns) == 0 {
		t.Fatalf("expected OpenSavedItem to preview saved cell turns, got %+v", opened)
	}
}

func TestBuildOwnedCellRequestOwnershipRules(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	u := &UI{prefsDir: filepath.Join(tmp, "state")}
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return nil }

	// (a) Signed-out person saving their own chat -> ALLOWED.
	signedOutSnap := status.Snapshot{
		Host: "workstation-1",
		Me:   nil,
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":    "local-cell",
					"harness": "claude-code",
				},
			},
		},
	}
	req, ok := u.buildOwnedCellRequest(signedOutSnap, "local-cell")
	if !ok || !req.OwnedByMe {
		t.Fatalf("signed-out own cell should be allowed, got ok=%v req=%+v", ok, req)
	}

	// (b) Signed-in different user -> REFUSED.
	mismatchSnap := status.Snapshot{
		Host: "workstation-1",
		Me:   map[string]any{"account_id": "acct-alice"},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":     "bob-cell",
					"harness":  "claude-code",
					"owner_id": "acct-bob",
				},
			},
		},
	}
	if _, ok := u.buildOwnedCellRequest(mismatchSnap, "bob-cell"); ok {
		t.Fatal("signed-in different user cell should be refused")
	}

	// (c) Explicit owned_by_me: false -> REFUSED (both signed-out and signed-in).
	explicitFalseSignedOut := status.Snapshot{
		Host: "workstation-1",
		Me:   nil,
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "not-mine-cell",
					"harness":     "claude-code",
					"owned_by_me": false,
				},
			},
		},
	}
	if _, ok := u.buildOwnedCellRequest(explicitFalseSignedOut, "not-mine-cell"); ok {
		t.Fatal("explicit owned_by_me=false while signed out should be refused")
	}

	explicitFalseSignedIn := status.Snapshot{
		Host: "workstation-1",
		Me:   map[string]any{"account_id": "acct-alice"},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "not-mine-cell",
					"harness":     "claude-code",
					"owner_id":    "acct-alice",
					"owned_by_me": false,
				},
			},
		},
	}
	if _, ok := u.buildOwnedCellRequest(explicitFalseSignedIn, "not-mine-cell"); ok {
		t.Fatal("explicit owned_by_me=false while signed in should be refused")
	}
}

func TestUIDailyAutoSaveOffByDefaultAndPersists(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	t.Parallel()

	tmp := t.TempDir()
	u := &UI{prefsDir: filepath.Join(tmp, "state")}

	st := u.DailyAutoSaveStatus()
	if st.Enabled {
		t.Fatal("DailyAutoSaveStatus must be OFF by default")
	}
	if st.Label != sessionbackup.AutoSaveLabel {
		t.Errorf("unexpected AutoSaveLabel: %q", st.Label)
	}
	if st.PrivacyNotice != sessionbackup.PrivacyNotice {
		t.Errorf("unexpected PrivacyNotice: %q", st.PrivacyNotice)
	}

	on := u.SetDailyAutoSave(true)
	if !on.Enabled {
		t.Fatal("expected SetDailyAutoSave(true) to enable")
	}

	// Reload with a fresh UI instance pointing to the same prefsDir.
	u2 := &UI{prefsDir: u.prefsDir}
	if !u2.DailyAutoSaveStatus().Enabled {
		t.Fatal("daily auto-save setting did not persist")
	}
	if !u2.GetDailyAutoSaveStatus().Enabled {
		t.Fatal("GetDailyAutoSaveStatus did not reflect persisted enabled setting")
	}
}

type uiStubDiskSpaceChecker struct {
	avail uint64
	err   error
}

func (s uiStubDiskSpaceChecker) AvailableBytes(_ string) (uint64, error) {
	return s.avail, s.err
}

func TestUIDailyAutoSaveStatusSurfacesSuccessAndFailureAcrossRestart(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "state")
	convFile := filepath.Join(tmp, "chat.jsonl")
	if err := os.WriteFile(convFile, []byte(`{"role":"user","text":"hello daily backup"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	makeSnap := func() *status.Snapshot {
		return &status.Snapshot{
			Host: "workstation-1",
			Me:   map[string]any{"account_id": "acct-alice"},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":     "my-cell",
						"mesh_id":  "mesh-1",
						"harness":  "claude-code",
						"owner_id": "acct-alice",
					},
				},
			},
			Proxies: map[string]status.ProxyStatus{
				"my-cell": {Cell: "my-cell", Harness: "Claude Code", WakeMode: "auto", Reachable: true},
			},
		}
	}

	now := time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// 1. Enable and run today's automatic backup successfully.
	u := &UI{prefsDir: prefsDir, snap: makeSnap()}
	u.saveActionState().nowFn = clock
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{convFile} }
	if st := u.SetDailyAutoSave(true); !st.Enabled {
		t.Fatalf("expected enabled=true, got %+v", st)
	}
	sum, ran := u.dailyAutoSaver().Tick(context.Background())
	if !ran || sum.Saved != 1 || len(sum.Errors) != 0 {
		t.Fatalf("expected day 1 auto-save success, got ran=%v sum=%+v", ran, sum)
	}
	day1TS := now.Format(time.RFC3339)

	// 2. Restart desktop app (fresh UI) and verify GetDailyAutoSaveStatus surfaces today's success.
	u2 := &UI{prefsDir: prefsDir, snap: makeSnap()}
	u2.saveActionState().nowFn = clock
	stAfterRestart := u2.GetDailyAutoSaveStatus()
	if stAfterRestart.LastAttemptAt != day1TS || stAfterRestart.LastSuccessAt != day1TS {
		t.Fatalf("expected attempt/success=%q after restart, got %+v", day1TS, stAfterRestart)
	}
	if stAfterRestart.LastError != "" {
		t.Fatalf("expected empty LastError after success, got %q", stAfterRestart.LastError)
	}
	if !strings.HasPrefix(stAfterRestart.LastAutoSaveStatus, "Today's automatic backup succeeded at ") {
		t.Fatalf("unexpected LastAutoSaveStatus after success: %q", stAfterRestart.LastAutoSaveStatus)
	}

	// 3. Next day: simulate disk full during automatic backup.
	now = now.Add(24 * time.Hour)
	day2TS := now.Format(time.RFC3339)
	u3 := &UI{prefsDir: prefsDir, snap: makeSnap()}
	u3.saveActionState().nowFn = clock
	u3.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{convFile} }
	u3.saveActionState().spaceChecker = uiStubDiskSpaceChecker{avail: 0}
	sum2, ran := u3.dailyAutoSaver().Tick(context.Background())
	if !ran || sum2.Saved != 0 || len(sum2.Errors) != 1 {
		t.Fatalf("expected day 2 disk-full failure, got ran=%v sum=%+v", ran, sum2)
	}

	// 4. Restart again and verify GetDailyAutoSaveStatus surfaces the plain-language failure notice
	// while preserving the earlier LastSuccessAt.
	u4 := &UI{prefsDir: prefsDir}
	u4.saveActionState().nowFn = clock
	stFail := u4.GetDailyAutoSaveStatus()
	wantErr := "Today's automatic backup did not run: not enough free space on this drive."
	if stFail.LastError != wantErr {
		t.Errorf("LastError = %q, want %q", stFail.LastError, wantErr)
	}
	if stFail.LastAutoSaveStatus != wantErr {
		t.Errorf("LastAutoSaveStatus = %q, want %q", stFail.LastAutoSaveStatus, wantErr)
	}
	if stFail.LastAttemptAt != day2TS {
		t.Errorf("LastAttemptAt = %q, want %q", stFail.LastAttemptAt, day2TS)
	}
	if stFail.LastSuccessAt != day1TS {
		t.Errorf("LastSuccessAt = %q, want preserved %q", stFail.LastSuccessAt, day1TS)
	}
}

func TestUIAssetsExposeSaveActionAndDailyAutoSave(t *testing.T) {
	t.Parallel()

	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatal(err)
	}

	html := string(htmlBytes)
	js := string(jsBytes)
	css := string(cssBytes)

	for _, want := range []string{
		`id="modal-save-session"`,
		`id="save-session-privacy"`,
		`id="save-session-autosave"`,
		`id="save-session-confirm"`,
		`id="setup-autosave-row"`,
		`id="setup-autosave-toggle"`,
		"Save automatically once a day",
		"Saved on this computer only.",
		"Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.",
		`id="save-session-dest-library"`,
		`id="save-session-dest-file"`,
		`id="save-session-redaction-cue"`,
		`id="save-session-file-panel"`,
		`id="save-session-file-pass"`,
		`id="save-session-file-pass-repeat"`,
		`id="save-session-file-ack"`,
		`id="save-session-file-btn"`,
		`id="save-session-version-warn"`,
		`id="save-session-title" tabindex="-1"`,
		"For names and paths intact, keep an exact copy as a password-protected file.",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`act: "save-cell"`,
		`act: "save-chat"`,
		`"SaveCell"`,
		`"SaveChat"`,
		`"DailyAutoSaveStatus"`,
		`"SetDailyAutoSave"`,
		`openSaveSessionModal`,
		`"PreviewSaveRedaction"`,
		`"SaveProtectedFile"`,
		`SAVE_LIBRARY_PRIVACY_LINE`,
		`titleEl.focus({ preventScroll: true })`,
		`dialogBox.scrollTop = 0`,
		`A new version replaces the oldest`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	for _, want := range []string{
		`.save-session-privacy`,
		`.save-autosave-toggle`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q", want)
		}
	}
}

func TestUISaveCellAndSaveChatProductionDiscoveryEndToEnd(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	// NOTE: Intentionally NOT t.Parallel() because we isolate HOME/CLAUDE_CONFIG_DIR/CODEX_HOME/GROK_HOME via t.Setenv
	// to test the real production path with historyFilesFn == nil without ever touching live user directories.
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(tmp, "claude-cfg")
	codexHome := filepath.Join(tmp, "codex-home")
	grokHome := filepath.Join(tmp, "grok-home")
	workDir := filepath.Join(tmp, "atlas-workspace")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("GROK_HOME", grokHome)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "xdg-data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "xdg-state"))

	plantedSecret1 := "sk-ant-api03-PROD_DISCOVERY_SECRET_1234567890abcd"
	plantedSecret2 := "PROD_BEARER_SECRET_ZZZ999"

	// 1. Plant a real Claude Code conversation JSONL at <CLAUDE_CONFIG_DIR>/projects/<encoded-cwd>/<sid>.jsonl.
	claudeSID := "prod-claude-session-001"
	claudeProjKey := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, workDir)
	claudeFile := filepath.Join(claudeDir, "projects", claudeProjKey, claudeSID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(claudeFile), 0o700); err != nil {
		t.Fatal(err)
	}
	claudeContent := strings.Join([]string{
		`{"type":"user","sessionId":"` + claudeSID + `","message":{"role":"user","content":"Prod Turn 1: Inspect the deployment manifest."}}`,
		`{"type":"assistant","sessionId":"` + claudeSID + `","message":{"role":"assistant","content":"Prod Turn 2: Manifest looks clean; token Bearer ` + plantedSecret2 + ` and ` + plantedSecret1 + ` verified."}}`,
		`{"type":"user","sessionId":"` + claudeSID + `","message":{"role":"user","content":"Prod Turn 3: Tag release v2.0."}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(claudeFile, []byte(claudeContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Plant a real Codex rollout JSONL at <CODEX_HOME>/sessions/2026/12/26/rollout-...-<sid>.jsonl.
	codexSID := "prod-codex-session-002"
	codexFile := filepath.Join(codexHome, "sessions", "2026", "12", "26", "rollout-2026-12-26T08-20-00-"+codexSID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(codexFile), 0o700); err != nil {
		t.Fatal(err)
	}
	codexContent := strings.Join([]string{
		`{"timestamp":"2026-12-26T08:20:00Z","type":"session_meta","payload":{"id":"` + codexSID + `","cwd":"` + filepath.ToSlash(workDir) + `"}}`,
		`{"timestamp":"2026-12-26T08:20:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Codex Turn 1: Refactor the parser."}]}}`,
		`{"timestamp":"2026-12-26T08:20:02Z","type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Codex Turn 2: Parser refactored; api_key=` + plantedSecret1 + `."}]}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(codexFile, []byte(codexContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Plant a real Grok updates.jsonl + a sidecar chat_history.jsonl that MUST NOT be copied.
	grokSID := "prod-grok-session-003"
	grokSessDir := filepath.Join(grokHome, "sessions", "encoded-grok-cwd", grokSID)
	if err := os.MkdirAll(grokSessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	grokUpdates := filepath.Join(grokSessDir, "updates.jsonl")
	grokContent := strings.Join([]string{
		`{"type":"session_header","session_id":"` + grokSID + `","cwd":"` + filepath.ToSlash(workDir) + `"}`,
		`{"type":"message","role":"user","content":"Grok Turn 1: Audit build timings."}`,
		`{"type":"message","role":"assistant","content":"Grok Turn 2: Timings are under 10s; Bearer ` + plantedSecret2 + `."}`,
	}, "\n") + "\n"
	if err := os.WriteFile(grokUpdates, []byte(grokContent), 0o600); err != nil {
		t.Fatal(err)
	}
	const grokSidecarCanary = "GROK_SIDECAR_RAW_STATE_MUST_NOT_BE_COPIED"
	if err := os.WriteFile(filepath.Join(grokSessDir, "chat_history.jsonl"), []byte(`{"raw":"`+grokSidecarCanary+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Date(2026, 12, 26, 8, 40, 0, 0, time.UTC)
	restoreRoot := filepath.Join(tmp, "restored-harnesses")
	u := newUI(status.Amdx{}, nil, false)
	u.prefsDir = filepath.Join(tmp, "app-state")
	u.savedNowFn = func() time.Time { return fixedNow }
	u.restorePathsFn = func() sessionbackup.HarnessPaths {
		return sessionbackup.HarnessPaths{
			ClaudeDir:             filepath.Join(restoreRoot, "claude"),
			CodexHome:             filepath.Join(restoreRoot, "codex"),
			OpenCodeDataDir:       filepath.Join(restoreRoot, "opencode"),
			GrokHome:              filepath.Join(restoreRoot, "grok"),
			AntigravityRestoreDir: filepath.Join(restoreRoot, "antigravity"),
			StateDir:              filepath.Join(restoreRoot, "state"),
		}
	}
	u.activeSessionsFn = func() []string { return []string{claudeSID, codexSID, grokSID} }
	u.programAvailableFn = func(string) (bool, string) { return true, "" }
	u.saveActionState().nowFn = func() time.Time { return fixedNow }
	// CRITICAL: Leave historyFilesFn == nil to exercise the real production discovery path!
	if u.saveActionState().historyFilesFn != nil {
		t.Fatal("historyFilesFn must be nil for production discovery test")
	}

	u.snap = &status.Snapshot{
		Host: "prod-box",
		Me:   map[string]any{"account_id": "acct-prod"},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":      "atlas-prod-cell",
					"mesh_name": "prod-mesh",
					"harness":   "claude-code",
					"owner_id":  "acct-prod",
				},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"atlas-prod-cell": {Cell: "atlas-prod-cell", Harness: "Claude Code", WakeMode: "auto", Reachable: true},
		},
		Sessions: []status.Session{
			{
				SessionID: claudeSID,
				Name:      "Atlas Prod Claude",
				Harness:   "Claude Code",
				Cell:      "atlas-prod-cell",
				Cwd:       workDir,
				Live:      true,
			},
			{
				SessionID: codexSID,
				Name:      "Codex Refactor Chat",
				Harness:   "Codex",
				Cwd:       workDir,
				Live:      true,
			},
			{
				SessionID: grokSID,
				Name:      "Grok Timing Chat",
				Harness:   "Grok",
				Cwd:       workDir,
				Live:      true,
			},
		},
	}

	// A. SaveCell (Claude Code) with historyFilesFn == nil captures ALL 3 real turns + strips secrets + restores via T3.
	cellSave := u.SaveCell("atlas-prod-cell")
	if !cellSave.OK {
		t.Fatalf("production SaveCell failed: %+v", cellSave)
	}
	openedCell := u.OpenSavedItem(cellSave.SnapshotID)
	if !openedCell.OK || !openedCell.SnapshotAvailable || len(openedCell.PreviewTurns) < 3 {
		t.Fatalf("expected >=3 real preview turns from production SaveCell, got %+v", openedCell)
	}
	cellRestore := u.BringBackSavedItem(SavedBringBackRequest{
		ID:            cellSave.SnapshotID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir:       workDir,
		Confirmed:     true,
	})
	if !cellRestore.OK || cellRestore.TurnsRestored != 3 {
		t.Fatalf("T3 restore of production SaveCell failed: %+v", cellRestore)
	}
	restoredClaudeRaw, err := os.ReadFile(cellRestore.RestoredPath)
	if err != nil {
		t.Fatalf("read restored claude file: %v", err)
	}
	for _, want := range []string{
		"Prod Turn 1: Inspect the deployment manifest.",
		"Prod Turn 2: Manifest looks clean;",
		"Prod Turn 3: Tag release v2.0.",
	} {
		if !strings.Contains(string(restoredClaudeRaw), want) {
			t.Errorf("restored claude file missing %q", want)
		}
	}

	// B. SaveChat (Codex) with historyFilesFn == nil captures real rollout turns + restores via T3.
	codexSave := u.SaveChat(codexSID)
	if !codexSave.OK {
		t.Fatalf("production SaveChat(codex) failed: %+v", codexSave)
	}
	openedCodex := u.OpenSavedItem(codexSave.SnapshotID)
	if !openedCodex.OK || len(openedCodex.PreviewTurns) < 2 {
		t.Fatalf("expected >=2 real preview turns from Codex SaveChat, got %+v", openedCodex)
	}
	codexRestore := u.BringBackSavedItem(SavedBringBackRequest{
		ID:            codexSave.SnapshotID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramCodex,
		WorkDir:       workDir,
		Confirmed:     true,
	})
	if !codexRestore.OK || codexRestore.TurnsRestored != 2 {
		t.Fatalf("T3 restore of production Codex SaveChat failed: %+v", codexRestore)
	}
	restoredCodexRaw, err := os.ReadFile(codexRestore.RestoredPath)
	if err != nil {
		t.Fatalf("read restored codex file: %v", err)
	}
	if !strings.Contains(string(restoredCodexRaw), "Codex Turn 1: Refactor the parser.") ||
		!strings.Contains(string(restoredCodexRaw), "Codex Turn 2: Parser refactored;") {
		t.Errorf("restored codex file missing expected turns: %s", string(restoredCodexRaw))
	}

	// C. SaveChat (Grok) with historyFilesFn == nil captures ONLY updates.jsonl (never chat_history.jsonl) + restores via T3.
	grokSave := u.SaveChat(grokSID)
	if !grokSave.OK {
		t.Fatalf("production SaveChat(grok) failed: %+v", grokSave)
	}
	openedGrok := u.OpenSavedItem(grokSave.SnapshotID)
	if !openedGrok.OK || len(openedGrok.PreviewTurns) < 2 {
		t.Fatalf("expected >=2 real preview turns from Grok SaveChat, got %+v", openedGrok)
	}
	grokRestore := u.BringBackSavedItem(SavedBringBackRequest{
		ID:            grokSave.SnapshotID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramGrok,
		WorkDir:       workDir,
		Confirmed:     true,
	})
	if !grokRestore.OK || grokRestore.TurnsRestored != 2 {
		t.Fatalf("T3 restore of production Grok SaveChat failed: %+v", grokRestore)
	}
	restoredGrokRaw, err := os.ReadFile(grokRestore.RestoredPath)
	if err != nil {
		t.Fatalf("read restored grok file: %v", err)
	}
	if !strings.Contains(string(restoredGrokRaw), "Grok Turn 1: Audit build timings.") ||
		!strings.Contains(string(restoredGrokRaw), "Grok Turn 2: Timings are under 10s;") {
		t.Errorf("restored grok file missing expected turns: %s", string(restoredGrokRaw))
	}

	// D. Walk ALL saved snapshots and restored files and verify ZERO secrets and ZERO Grok sidecar leaked.
	for _, root := range []string{filepath.Join(u.prefsDir, "saved-sessions"), restoreRoot} {
		if err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return walkErr
			}
			b, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			s := string(b)
			for _, forbidden := range []string{plantedSecret1, plantedSecret2, grokSidecarCanary} {
				if strings.Contains(s, forbidden) {
					t.Errorf("SECURITY FAILURE: forbidden content %q leaked into %s", forbidden, path)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

func TestUIPreviewSaveRedactionAndSaveProtectedFile(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	t.Parallel()

	tmp := t.TempDir()
	secretToken := "sk-ant-api03-TEST_REDACTION_PREVIEW_TOKEN_9876543210"
	convFile := filepath.Join(tmp, "chat.jsonl")
	content := `{"role":"user","text":"Check /home/alice/project"}` + "\n" +
		`{"role":"assistant","text":"Found key ` + secretToken + ` in log"}` + "\n"
	if err := os.WriteFile(convFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Date(2026, 12, 26, 9, 45, 0, 0, time.UTC)
	u := &UI{
		prefsDir: filepath.Join(tmp, "state"),
		snap: &status.Snapshot{
			Host: "studio-pc",
			Me:   map[string]any{"account_id": "acct-alice"},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{
						"name":     "checkout-cell",
						"mesh_id":  "mesh-1",
						"harness":  "claude-code",
						"owner_id": "acct-alice",
					},
				},
			},
			Sessions: []status.Session{
				{
					SessionID: "sess-t12-5",
					Name:      "Checkout fix",
					Harness:   "Claude Code",
					Live:      true,
					Cwd:       "/home/alice/project",
				},
			},
		},
	}
	u.saveActionState().nowFn = func() time.Time { return fixedNow }
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{convFile} }

	// 1. Pre-save redaction preview detects the planted key without leaking its value.
	prev := u.PreviewSaveRedaction("chat", "sess-t12-5")
	if !prev.OK {
		t.Fatalf("PreviewSaveRedaction failed: %+v", prev)
	}
	if prev.SecretsDetected < 1 {
		t.Fatalf("expected SecretsDetected >= 1, got %+v", prev)
	}
	if strings.Contains(prev.Summary, secretToken) {
		t.Fatalf("PreviewSaveRedaction leaked raw secret in Summary: %q", prev.Summary)
	}

	// 2. SaveProtectedFile requires a password and supports dialog cancellation.
	noPass := u.SaveProtectedFile("chat", "sess-t12-5", "", filepath.Join(tmp, "out.a4sx-backup"))
	if noPass.OK || !strings.Contains(strings.ToLower(noPass.Error), "password") {
		t.Fatalf("expected password error, got %+v", noPass)
	}

	u.saveActionState().saveFileDialogFn = func(defaultName string) (string, error) {
		return "", nil
	}
	cancelled := u.SaveProtectedFile("chat", "sess-t12-5", "correct-horse-battery", "")
	if cancelled.OK || !cancelled.Cancelled {
		t.Fatalf("expected Cancelled=true on empty dialog selection, got %+v", cancelled)
	}

	// 3. SaveProtectedFile writes an AES-256-GCM + PBKDF2 encrypted exact copy and never leaks plaintext on disk.
	outPath := filepath.Join(tmp, "exports", "checkout-fix.a4sx-backup")
	const filePass = "unique-file-password-2026"
	res := u.SaveProtectedFile("chat", "sess-t12-5", filePass, outPath)
	if !res.OK || res.FilePath != outPath {
		t.Fatalf("SaveProtectedFile failed: %+v", res)
	}
	if strings.Contains(res.Message, filePass) {
		t.Fatalf("SaveProtectedFile leaked password in message: %q", res.Message)
	}
	rawDisk, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDisk), "/home/alice/project") || strings.Contains(string(rawDisk), filePass) {
		t.Fatal("protected file must not store plaintext paths or password on disk")
	}

	// 4. Decrypting with the password recovers the exact copy with original names and paths intact.
	var recovered []struct {
		path    string
		content []byte
	}
	meta, err := decryptProtectedFileStream(outPath, filePass, func(origPath string, _ int64, r io.Reader) error {
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		recovered = append(recovered, struct {
			path    string
			content []byte
		}{path: origPath, content: b})
		return nil
	})
	if err != nil {
		t.Fatalf("decryptProtectedFileStream failed: %v", err)
	}
	if meta.Format != protectedFileFormatV2 {
		t.Fatalf("expected format %q, got %q", protectedFileFormatV2, meta.Format)
	}
	if meta.Metadata.Name != "Checkout fix" || meta.Metadata.Cwd != "/home/alice/project" {
		t.Fatalf("expected exact metadata intact, got %+v", meta.Metadata)
	}
	if len(recovered) == 0 || string(recovered[0].content) != content {
		t.Fatalf("expected exact byte-for-byte conversation content intact, got %d files", len(recovered))
	}

	// 4b. Wrong password and truncated ciphertext are rejected cleanly.
	if _, err := decryptProtectedFileStream(outPath, "wrong-password", nil); err == nil {
		t.Fatal("expected error for wrong password")
	}
	truncPath := filepath.Join(tmp, "exports", "truncated.a4sx-backup")
	if err := os.WriteFile(truncPath, rawDisk[:len(rawDisk)-10], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptProtectedFileStream(truncPath, filePass, nil); err == nil {
		t.Fatal("expected error for truncated protected file")
	}

	// 5. Refuses saving a non-owned cell to a protected file.
	refused := u.SaveProtectedFile("cell", "someone-elses-cell", filePass, outPath)
	if refused.OK {
		t.Fatalf("expected ownership refusal, got %+v", refused)
	}
}

func TestW12Review9_EmptyCellSaveAndUnreadableProtectedFile(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	tmp := t.TempDir()
	u := &UI{
		prefsDir: filepath.Join(tmp, "prefs"),
		snap: &status.Snapshot{
			Host: "win-host",
			Me:   map[string]any{"user_id": "alice"},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "empty-cell", "owner_id": "alice", "harness": "claude"},
				},
			},
			Sessions: []status.Session{
				{SessionID: "sess-unreadable-9", Name: "Unreadable chat", Harness: "claude", Cwd: tmp},
			},
		},
	}
	u.saveActionState().historyFilesFn = func(cellName, sessionID, cwd string) []string {
		if sessionID == "sess-unreadable-9" {
			return []string{filepath.Join(tmp, "missing-or-unreadable.jsonl")}
		}
		return nil
	}

	// 1. Empty cell with no conversation files must NOT silently claim "Saved".
	emptyRes := u.SaveCell("empty-cell")
	if emptyRes.OK || strings.Contains(strings.ToLower(emptyRes.Message), "saved ") {
		t.Fatalf("expected empty cell save to refuse instead of claiming Saved, got %+v", emptyRes)
	}

	// 2. SaveProtectedFile must NOT silently skip unreadable files.
	outPath := filepath.Join(tmp, "prot.a4sx-backup")
	protRes := u.SaveProtectedFile("chat", "sess-unreadable-9", "strong-passphrase-1", outPath)
	if protRes.OK {
		t.Fatalf("expected SaveProtectedFile to fail when a file cannot be read, got %+v", protRes)
	}
	if !strings.Contains(protRes.Error, "missing-or-unreadable.jsonl") {
		t.Fatalf("expected error to name unreadable file, got %q", protRes.Error)
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("protected file should not be written when input file is unreadable")
	}
}
