package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

type stubDiskSpaceChecker struct {
	avail uint64
	err   error
}

func (s stubDiskSpaceChecker) AvailableBytes(string) (uint64, error) {
	return s.avail, s.err
}

func TestUISaveCheckFreeSpacePreflight(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	tmp := t.TempDir()
	convFile := filepath.Join(tmp, "chat.jsonl")
	if err := os.WriteFile(convFile, []byte(`{"role":"user","text":"hello"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	u := &UI{
		prefsDir: filepath.Join(tmp, "state"),
		snap: &status.Snapshot{
			Host: "work-laptop",
			Me:   map[string]any{"account_id": "acct-1"},
			Cells: []any{
				map[string]any{"name": "my-cell", "harness": "claude", "owner_id": "acct-1"},
			},
			Sessions: []status.Session{
				{SessionID: "sess-1", Name: "Design Chat", Harness: "codex", Cell: "my-cell", Cwd: tmp, Live: true},
			},
		},
	}
	u.saveActionState().historyFilesFn = func(cellName, sessionID, cwd string) []string {
		return []string{convFile}
	}
	// Inject low disk space (< 1 MiB margin).
	u.saveActionState().spaceChecker = stubDiskSpaceChecker{avail: 512}

	cellRes := u.SaveCell("my-cell")
	if cellRes.OK {
		t.Fatalf("expected SaveCell to fail on insufficient disk space, got %+v", cellRes)
	}
	if !strings.Contains(strings.ToLower(cellRes.Error), "not enough free space") {
		t.Fatalf("expected T8 plain-English disk-space error, got %q", cellRes.Error)
	}

	chatRes := u.SaveChat("sess-1")
	if chatRes.OK {
		t.Fatalf("expected SaveChat to fail on insufficient disk space, got %+v", chatRes)
	}
	if !strings.Contains(strings.ToLower(chatRes.Error), "not enough free space") {
		t.Fatalf("expected T8 plain-English disk-space error, got %q", chatRes.Error)
	}

	// Zero half-state: catalog must remain completely empty and no snapshot dirs left behind.
	if listed := u.ListSaved(""); listed.Total != 0 {
		t.Fatalf("expected zero saved items after failed pre-flight, got %d", listed.Total)
	}
	entries, err := os.ReadDir(u.savedSessionsDir())
	if err == nil && len(entries) > 0 {
		t.Fatalf("expected zero snapshot entries on disk after failed pre-flight, got %d", len(entries))
	}
}

func TestRestoreDialogMissingFolderChoicesAndZeroHalfState(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	tmp := t.TempDir()
	now := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = filepath.Join(tmp, "state")
	ui.savedNowFn = func() time.Time { return now }
	ui.activeSessionsFn = func() []string { return nil }
	ui.programAvailableFn = func(string) (bool, string) { return true, "" }
	ui.restorePathsFn = func() sessionbackup.HarnessPaths {
		return sessionbackup.HarnessPaths{
			ClaudeDir:             filepath.Join(tmp, "claude"),
			CodexHome:             filepath.Join(tmp, "codex"),
			OpenCodeDataDir:       filepath.Join(tmp, "opencode"),
			GrokHome:              filepath.Join(tmp, "grok"),
			AntigravityRestoreDir: filepath.Join(tmp, "antigravity"),
			StateDir:              filepath.Join(tmp, "state"),
		}
	}

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "missing-folder.jsonl")
	if err := os.WriteFile(snapPath, []byte(`{"role":"user","text":"Resume project"}`+"\n"+`{"role":"assistant","text":"Ready."}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingFolder := filepath.Join(tmp, "projects", "gone-repo")

	item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Gone Repo Cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-10 * time.Minute),
		SizeBytes:    2048,
		ComputerName: "old-laptop",
		SourcePath:   missingFolder,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. GetRestoreDialog surfaces missing folder with T8 sentence and 3 choices without creating it.
	dlg := ui.GetRestoreDialog(item.ID)
	if !dlg.OK || !dlg.FolderMissing || dlg.OriginalFolder != missingFolder {
		t.Fatalf("expected FolderMissing in GetRestoreDialog, got %+v", dlg)
	}
	if !strings.Contains(dlg.FolderNotice, "does not exist on this computer") {
		t.Fatalf("unexpected FolderNotice: %q", dlg.FolderNotice)
	}
	if len(dlg.FolderActions) != 3 {
		t.Fatalf("expected 3 folder actions, got %v", dlg.FolderActions)
	}
	if _, statErr := os.Stat(missingFolder); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("GetRestoreDialog must not create missing folder")
	}

	// 2. BringBackSavedItem without folder choice prompts instead of writing anything.
	promptRes := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		Confirmed:     true,
	})
	if promptRes.OK || !promptRes.FolderMissing || !strings.Contains(promptRes.Error, "does not exist on this computer") {
		t.Fatalf("expected FolderMissing prompt on BringBackSavedItem, got %+v", promptRes)
	}

	// 3. Cancel leaves zero half-state on disk.
	cancelRes := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		FolderChoice:  string(sessionbackup.FolderChoiceCancel),
		Confirmed:     true,
	})
	if cancelRes.OK || !cancelRes.Cancelled {
		t.Fatalf("expected Cancelled result, got %+v", cancelRes)
	}
	if _, statErr := os.Stat(missingFolder); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("Cancel must leave missing folder untouched")
	}
	if _, statErr := os.Stat(filepath.Join(tmp, "claude")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("Cancel must not restore any session files")
	}

	// 4. Pick another folder restores cleanly without creating the missing original folder.
	altFolder := filepath.Join(tmp, "alternate-repo")
	if err := os.MkdirAll(altFolder, 0o700); err != nil {
		t.Fatal(err)
	}
	origPicker := pickRestoreFolderDialogFn
	t.Cleanup(func() { pickRestoreFolderDialogFn = origPicker })
	pickRestoreFolderDialogFn = func(*UI, string) (string, error) { return altFolder, nil }
	if picked := ui.PickRestoreFolder(""); picked != altFolder {
		t.Fatalf("PickRestoreFolder=%q, want %q", picked, altFolder)
	}

	pickRes := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:              item.ID,
		Mode:            "program",
		TargetProgram:   sessionbackup.ProgramClaudeCode,
		FolderChoice:    string(sessionbackup.FolderChoicePickOther),
		AlternateFolder: altFolder,
		Confirmed:       true,
	})
	if !pickRes.OK || pickRes.FolderCreated {
		t.Fatalf("expected pick_other bring-back to succeed, got %+v", pickRes)
	}
	if _, statErr := os.Stat(missingFolder); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("pick_other must not create the missing original folder")
	}

	// 5. Create folder creates the missing folder and restores cleanly.
	createRes := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		FolderChoice:  string(sessionbackup.FolderChoiceCreate),
		Confirmed:     true,
	})
	if !createRes.OK || !createRes.FolderCreated {
		t.Fatalf("expected create bring-back to succeed with FolderCreated=true, got %+v", createRes)
	}
	if fi, statErr := os.Stat(missingFolder); statErr != nil || !fi.IsDir() {
		t.Fatalf("expected missing folder to be created, err=%v", statErr)
	}
}

func TestSavedVersionMismatchInOpenAndRestoreDialog(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	tmp := t.TempDir()
	now := time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC)
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = filepath.Join(tmp, "state")
	ui.savedNowFn = func() time.Time { return now }
	ui.activeSessionsFn = func() []string { return nil }
	ui.programAvailableFn = func(string) (bool, string) { return true, "" }

	cat := ui.savedCatalogRef()

	// Create a newer-version snapshot (format_version: 2).
	newerDir := filepath.Join(cat.SnapshotsDir(), "snap-v2")
	newerHistDir := filepath.Join(newerDir, "history")
	if err := os.MkdirAll(newerHistDir, 0o700); err != nil {
		t.Fatal(err)
	}
	newerHist := filepath.Join(newerHistDir, "chat.jsonl")
	if err := os.WriteFile(newerHist, []byte(`{"role":"user","text":"From future app"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newerDir, "manifest.json"), []byte(`{"format_version":2,"app_version":"a4sx 2.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	missingFolder := filepath.Join(tmp, "should-not-be-created")
	newerItem, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Future Cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now,
		SizeBytes:    1024,
		ComputerName: "newer-laptop",
		SourcePath:   missingFolder,
		SnapshotPath: newerHist,
	})
	if err != nil {
		t.Fatal(err)
	}

	// OpenSavedItem shows T8 plain-English version warning without crashing and marks CanBringBack=false.
	opened := ui.OpenSavedItem(newerItem.ID)
	if !opened.OK || opened.CanBringBack {
		t.Fatalf("expected OpenSavedItem OK=true CanBringBack=false, got %+v", opened)
	}
	if !strings.Contains(opened.VersionWarning, "newer version") {
		t.Fatalf("expected newer version warning in OpenSavedItem, got %q", opened.VersionWarning)
	}

	// GetRestoreDialog also surfaces VersionWarning and CanRestore=false.
	dlg := ui.GetRestoreDialog(newerItem.ID)
	if !dlg.OK || dlg.CanRestore || !strings.Contains(dlg.VersionWarning, "newer version") {
		t.Fatalf("expected GetRestoreDialog version warning and CanRestore=false, got %+v", dlg)
	}

	// BringBackSavedItem refuses restore BEFORE creating any missing folder.
	blocked := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            newerItem.ID,
		Mode:          "program",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		FolderChoice:  string(sessionbackup.FolderChoiceCreate),
		Confirmed:     true,
	})
	if blocked.OK || !blocked.VersionBlocked || !strings.Contains(blocked.Error, "newer version") {
		t.Fatalf("expected VersionBlocked result, got %+v", blocked)
	}
	if _, statErr := os.Stat(missingFolder); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("version-blocked restore must not create missing folder")
	}

	// Older migratable snapshot (policy Current=2, MinSupported=1 inspecting a v1 snapshot).
	v1Dir := filepath.Join(cat.SnapshotsDir(), "snap-v1")
	if err := os.MkdirAll(v1Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	v1Hist := filepath.Join(v1Dir, "chat.jsonl")
	if err := os.WriteFile(v1Hist, []byte(`{"role":"user","text":"Older format"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "manifest.json"), []byte(`{"version":1,"app_version":"a4sx 1.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	v1Item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Legacy Cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now,
		SizeBytes:    512,
		ComputerName: "older-laptop",
		SnapshotPath: v1Hist,
	})
	if err != nil {
		t.Fatal(err)
	}
	ui.versionPolicyFn = func() sessionbackup.VersionPolicy {
		return sessionbackup.VersionPolicy{Current: 2, MinSupported: 1, MaxForwardDelta: 10}
	}
	openedOld := ui.OpenSavedItem(v1Item.ID)
	if !openedOld.OK || !openedOld.CanBringBack || !strings.Contains(openedOld.VersionWarning, "older version") {
		t.Fatalf("expected older-version migrate warning with CanBringBack=true, got %+v", openedOld)
	}
	dlgOld := ui.GetRestoreDialog(v1Item.ID)
	if !dlgOld.OK || !dlgOld.CanRestore || !strings.Contains(dlgOld.VersionWarning, "older version") {
		t.Fatalf("expected older-version migrate warning in GetRestoreDialog, got %+v", dlgOld)
	}
}

func TestSavedListTwoComputerConflictKeepsBothEntries(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	tmp := t.TempDir()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	ui := &UI{
		prefsDir:   filepath.Join(tmp, "state"),
		savedNowFn: func() time.Time { return now },
	}
	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	snapOffice := filepath.Join(cat.SnapshotsDir(), "office.jsonl")
	snapHome := filepath.Join(cat.SnapshotsDir(), "home.jsonl")
	if err := os.WriteFile(snapOffice, []byte(`{"role":"user","text":"office edits"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapHome, []byte(`{"role":"user","text":"home edits"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	a, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Roadmap Cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-20 * time.Minute),
		SizeBytes:    400,
		ComputerName: "office-laptop",
		SnapshotPath: snapOffice,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Roadmap Cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-5 * time.Minute),
		SizeBytes:    420,
		ComputerName: "home-pc",
		SnapshotPath: snapHome,
	})
	if err != nil {
		t.Fatal(err)
	}

	listed := ui.ListSaved("")
	if listed.Total != 2 || len(listed.Items) != 2 {
		t.Fatalf("both conflicting entries must stay visible, got %+v", listed)
	}
	if listed.ConflictCount != 2 {
		t.Fatalf("ConflictCount=%d, want 2", listed.ConflictCount)
	}
	byID := map[string]SavedItemView{}
	for _, it := range listed.Items {
		byID[it.ID] = it
	}
	if !byID[a.ID].HasConflict || !byID[b.ID].HasConflict {
		t.Fatalf("expected both entries marked HasConflict=true, got %+v", listed.Items)
	}
	if byID[a.ID].ConflictPeer != "home-pc" || byID[b.ID].ConflictPeer != "office-laptop" {
		t.Fatalf("unexpected ConflictPeer values: a=%q b=%q", byID[a.ID].ConflictPeer, byID[b.ID].ConflictPeer)
	}
	if !strings.Contains(byID[a.ID].ConflictMessage, "two different computers") || !strings.Contains(byID[a.ID].ConflictMessage, "Both copies have been kept safely") {
		t.Fatalf("expected T8 choice sentence, got %q", byID[a.ID].ConflictMessage)
	}
}

func TestSavedResilienceAndAutoSaveHeaderAssetsWiring(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)
	css := string(cssBytes)

	for _, want := range []string{
		`id="saved-autosave-toggle"`,
		`Save every day`,
		`id="saved-open-version-warn"`,
		`id="saved-bb-version-warn"`,
		`id="saved-bb-folder-box"`,
		`id="saved-bb-folder-create"`,
		`id="saved-bb-folder-pick"`,
		`id="saved-bb-folder-cancel"`,
		`Create folder`,
		`Pick another folder`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`saved-autosave-toggle`,
		`Save every day (on)`,
		`Save every day (off)`,
		`setDailyAutoSave`,
		`#setup-autosave-toggle`,
		`Saved on 2 computers`,
		`item.conflict_message`,
		`res.version_warning`,
		`dlg.version_warning`,
		`dlg.folder_missing`,
		`call("PickRestoreFolder"`,
		`req.folder_choice`,
		`req.alternate_folder`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}

	for _, want := range []string{
		`.saved-autosave-switch`,
		`.saved-conflict-pill`,
		`.saved-conflict-note`,
		`.saved-warn-box`,
		`.saved-folder-box`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing %q", want)
		}
	}
}
