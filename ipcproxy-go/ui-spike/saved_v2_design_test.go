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
)

func TestSavedV2Override1NoDuplicateCloseAndKeepItRunning(t *testing.T) {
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
		`id="saved-bb-stop-box"`,
		`id="saved-bb-keep-running"`,
		`Keep it running`,
		`id="saved-bb-stop-confirm"`,
		`id="saved-bb-check-again"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	// Verify stop-confirm mode hides Close/Cancel and shows ONLY Keep it running as the dismiss action.
	for _, want := range []string{
		`if (closeX) closeX.hidden = isStopStep;`,
		`if (cancelBtn) cancelBtn.hidden = isStopStep;`,
		`if (submitBtn) submitBtn.hidden = isStopStep;`,
		`if (keepBtn) keepBtn.hidden = !isStopStep;`,
		`if (keepBtn && typeof keepBtn.focus === "function") keepBtn.focus();`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing Override 1 guard %q", want)
		}
	}
}

func TestSavedV2Override2NewestVersionSelectedByDefault(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	ui := &UI{
		prefsDir:           dir,
		savedNowFn:         func() time.Time { return now },
		programAvailableFn: func(string) (bool, string) { return true, "" },
	}
	ui.bringBackFn = ui.defaultBringBackHandler

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "multi-ver.jsonl")
	if err := os.WriteFile(snapPath, []byte("{\"role\":\"user\",\"text\":\"Hello\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Release notes",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-10 * time.Minute),
		SizeBytes:    8 * 1024 * 1024,
		ComputerName: "Studio PC",
		SnapshotPath: snapPath,
		StorageKind:  sessionbackup.StorageLibrary,
		VersionCount: 3,
		MaxVersions:  5,
		Versions: []sessionbackup.SavedVersion{
			{VersionID: "v-newest", SavedAt: now.Add(-10 * time.Minute), ComputerName: "Studio PC", SizeBytes: 8 * 1024 * 1024},
			{VersionID: "v-middle", SavedAt: now.Add(-24 * time.Hour), ComputerName: "Studio PC", SizeBytes: 7 * 1024 * 1024},
			{VersionID: "v-oldest", SavedAt: now.Add(-72 * time.Hour), ComputerName: "Travel Mac", SizeBytes: 6 * 1024 * 1024},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	opened := ui.OpenSavedItem(item.ID)
	if !opened.OK || opened.Item == nil {
		t.Fatalf("OpenSavedItem failed: %+v", opened)
	}
	if opened.Item.DefaultVersionID != "v-newest" {
		t.Fatalf("OpenSavedItem DefaultVersionID = %q, want %q (newest version)", opened.Item.DefaultVersionID, "v-newest")
	}
	if len(opened.Item.Versions) != 3 || opened.Item.Versions[0].VersionID != "v-newest" {
		t.Fatalf("expected newest version first in Versions, got %+v", opened.Item.Versions)
	}

	dlg := ui.GetRestoreDialog(item.ID)
	if !dlg.OK {
		t.Fatalf("GetRestoreDialog failed: %+v", dlg)
	}
	if dlg.SelectedVersionID != "v-newest" {
		t.Fatalf("GetRestoreDialog SelectedVersionID = %q, want %q (newest version)", dlg.SelectedVersionID, "v-newest")
	}

	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jsBytes), `activeId = list[0].version_id || "0";`) {
		t.Errorf("app.js version picker must default to newest version (index 0)")
	}
}

func TestSavedV2Override3LastSavedWordingNoConfirmedByServer(t *testing.T) {
	files := []string{
		"assets/index.html",
		"assets/app.js",
		"saved_service.go",
		"restore_dialog.go",
		"save_action.go",
	}
	for _, rel := range files {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		lower := strings.ToLower(string(raw))
		if strings.Contains(lower, "confirmed by server") {
			t.Errorf("%s contains forbidden phrase %q (Override 3 requires %q)", rel, "Confirmed by server", "Last saved")
		}
	}

	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "Last saved") {
		t.Errorf("index.html missing %q", "Last saved")
	}
	if !strings.Contains(string(jsBytes), "Last saved") {
		t.Errorf("app.js missing %q", "Last saved")
	}
	if SavedLastSavedLabel != "Last saved" {
		t.Errorf("SavedLastSavedLabel = %q, want %q", SavedLastSavedLabel, "Last saved")
	}
}

func TestSavedV2Decision1LiveHostSeparateFromBackupComputer(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	workDir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	var stoppedHost, stoppedCell string
	liveReachable := true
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
		liveCellStatusFn: func(_ context.Context, it sessionbackup.SavedItem) LiveCellStatus {
			return LiveCellStatus{
				Checked:        true,
				Running:        true,
				Reachable:      liveReachable,
				LiveHost:       "Travel Mac",
				HasUnsavedWork: true,
				UnsavedSummary: "Changes since the last backup are not in this copy.",
			}
		},
		stopLiveCellFn: func(_ context.Context, host, cell string) error {
			stoppedHost = host
			stoppedCell = cell
			return nil
		},
	}
	ui.bringBackFn = ui.defaultBringBackHandler

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "release-notes.jsonl")
	if err := os.WriteFile(snapPath, []byte("{\"role\":\"user\",\"text\":\"Ship v2\"}\n{\"role\":\"assistant\",\"text\":\"Ready\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Backup came from "Studio PC", but live cell is currently running on "Travel Mac".
	item, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Release notes",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-20 * time.Minute),
		SizeBytes:    1024,
		ComputerName: "Studio PC",
		SourcePath:   workDir,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ListSaved, OpenSavedItem, and GetRestoreDialog must keep Saved from vs Live on separate.
	listed := ui.ListSaved("")
	if len(listed.Items) != 1 {
		t.Fatalf("ListSaved len = %d, want 1", len(listed.Items))
	}
	if listed.Items[0].SavedFromLabel != "Saved from: Studio PC" || listed.Items[0].LiveOnLabel != "Live on: Travel Mac" {
		t.Fatalf("ListSaved labels mismatch: saved_from=%q live_on=%q", listed.Items[0].SavedFromLabel, listed.Items[0].LiveOnLabel)
	}

	dlg := ui.GetRestoreDialog(item.ID)
	if !dlg.OK || dlg.SavedFromLabel != "Saved from: Studio PC" || dlg.LiveOnLabel != "Live on: Travel Mac" {
		t.Fatalf("GetRestoreDialog host separation mismatch: %+v", dlg)
	}
	if dlg.LiveCell == nil || dlg.LiveCell.LiveHost != "Travel Mac" {
		t.Fatalf("GetRestoreDialog LiveCell mismatch: %+v", dlg.LiveCell)
	}

	// 2. Without StopConfirmed, BringBackSavedItem asks to stop on "Travel Mac" (NOT "Studio PC") and does NOT stop yet.
	ask := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "cell",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir:       workDir,
		Confirmed:     true,
	})
	if ask.OK || !ask.NeedsStopConfirm || stoppedHost != "" {
		t.Fatalf("expected NeedsStopConfirm without stopping, got %+v (stoppedHost=%q)", ask, stoppedHost)
	}
	if !strings.Contains(ask.Error, "Travel Mac") || strings.Contains(ask.Error, "Studio PC") {
		t.Fatalf("stop prompt must name live host Travel Mac, not backup computer Studio PC: %q", ask.Error)
	}

	// 3. When live host is unreachable, refuse to start a second copy and offer Check again.
	liveReachable = false
	unreach := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "cell",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir:       workDir,
		StopConfirmed: true,
		Confirmed:     true,
	})
	if unreach.OK || !unreach.StopUnconfirmed || stoppedHost != "" {
		t.Fatalf("expected StopUnconfirmed when unreachable, got %+v (stoppedHost=%q)", unreach, stoppedHost)
	}
	if st := ui.CheckLiveCellStatus(item.ID); st.LiveHost != "Travel Mac" || st.Reachable {
		t.Fatalf("CheckLiveCellStatus mismatch: %+v", st)
	}

	// 4. Once reachable & StopConfirmed, stop is sent to live host "Travel Mac" (NOT "Studio PC") and restore succeeds.
	liveReachable = true
	okRes := ui.BringBackSavedItem(SavedBringBackRequest{
		ID:            item.ID,
		Mode:          "cell",
		TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir:       workDir,
		StopConfirmed: true,
		Confirmed:     true,
	})
	if !okRes.OK {
		t.Fatalf("expected BringBackSavedItem to succeed after stop confirmation, got %+v", okRes)
	}
	if stoppedHost != "Travel Mac" || stoppedCell != "Release notes" {
		t.Fatalf("stopLiveCellFn called with (%q, %q), want (%q, %q)", stoppedHost, stoppedCell, "Travel Mac", "Release notes")
	}
}

type fixedSpaceChecker struct{ avail uint64 }

func (f fixedSpaceChecker) AvailableBytes(_ string) (uint64, error) { return f.avail, nil }

func TestSavedV2Decision2PreflightValidatesEverythingBeforeAnyStop(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	existingWorkDir := t.TempDir()
	missingWorkDir := filepath.Join(dir, "does-not-exist")
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	stopCalls := 0
	newUIWithLiveCell := func() (*UI, sessionbackup.SavedItem) {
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
			liveCellStatusFn: func(_ context.Context, _ sessionbackup.SavedItem) LiveCellStatus {
				return LiveCellStatus{Checked: true, Running: true, Reachable: true, LiveHost: "Travel Mac"}
			},
			stopLiveCellFn: func(_ context.Context, _, _ string) error {
				stopCalls++
				return nil
			},
		}
		ui.bringBackFn = ui.defaultBringBackHandler
		cat := ui.savedCatalogRef()
		if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		snapPath := filepath.Join(cat.SnapshotsDir(), "preflight.jsonl")
		if err := os.WriteFile(snapPath, []byte("{\"role\":\"user\",\"text\":\"Hi\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		item, err := cat.Upsert(sessionbackup.SavedItem{
			Name:         "Preflight Cell",
			Kind:         sessionbackup.KindCell,
			Program:      sessionbackup.ProgramClaudeCode,
			SavedAt:      now.Add(-5 * time.Minute),
			SizeBytes:    2048,
			ComputerName: "Studio PC",
			SourcePath:   existingWorkDir,
			SnapshotPath: snapPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		return ui, item
	}

	// Case 1: Ownership / rights failure -> must block BEFORE any stop!
	ui1, item1 := newUIWithLiveCell()
	ui1.restoreOwnershipFn = func(_ context.Context, _ sessionbackup.SavedItem) error {
		return errors.New("account does not own this cell")
	}
	res1 := ui1.BringBackSavedItem(SavedBringBackRequest{
		ID: item1.ID, Mode: "cell", TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir: existingWorkDir, StopConfirmed: true, Confirmed: true,
	})
	if res1.OK || !res1.OwnershipDenied || stopCalls != 0 {
		t.Fatalf("Case 1 (ownership): expected OwnershipDenied with 0 stopCalls, got %+v (stopCalls=%d)", res1, stopCalls)
	}

	// Case 2: Target program missing -> must block BEFORE any stop!
	ui2, item2 := newUIWithLiveCell()
	ui2.programAvailableFn = func(prog string) (bool, string) {
		return false, prog + " is missing on this computer."
	}
	res2 := ui2.BringBackSavedItem(SavedBringBackRequest{
		ID: item2.ID, Mode: "cell", TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir: existingWorkDir, StopConfirmed: true, Confirmed: true,
	})
	if res2.OK || !res2.ProgramMissing || stopCalls != 0 {
		t.Fatalf("Case 2 (program missing): expected ProgramMissing with 0 stopCalls, got %+v (stopCalls=%d)", res2, stopCalls)
	}

	// Case 3: Insufficient disk space -> must block BEFORE any stop!
	ui3, item3 := newUIWithLiveCell()
	ui3.saveActionState().spaceChecker = fixedSpaceChecker{avail: 100}
	res3 := ui3.BringBackSavedItem(SavedBringBackRequest{
		ID: item3.ID, Mode: "cell", TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir: existingWorkDir, StopConfirmed: true, Confirmed: true,
	})
	if res3.OK || !res3.SpaceInsufficient || stopCalls != 0 {
		t.Fatalf("Case 3 (disk space): expected SpaceInsufficient with 0 stopCalls, got %+v (stopCalls=%d)", res3, stopCalls)
	}

	// Case 4: Missing project folder -> must block BEFORE any stop!
	ui4, item4 := newUIWithLiveCell()
	res4 := ui4.BringBackSavedItem(SavedBringBackRequest{
		ID: item4.ID, Mode: "cell", TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir: missingWorkDir, StopConfirmed: true, Confirmed: true,
	})
	if res4.OK || !res4.FolderMissing || stopCalls != 0 {
		t.Fatalf("Case 4 (missing folder): expected FolderMissing with 0 stopCalls, got %+v (stopCalls=%d)", res4, stopCalls)
	}

	// Case 5: Activation fails (empty snapshot with no turns) -> preserves old chat & offers recovery!
	ui5, item5 := newUIWithLiveCell()
	if err := os.WriteFile(item5.SnapshotPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	res5 := ui5.BringBackSavedItem(SavedBringBackRequest{
		ID: item5.ID, Mode: "cell", TargetProgram: sessionbackup.ProgramClaudeCode,
		WorkDir: existingWorkDir, StopConfirmed: true, Confirmed: true,
	})
	if res5.OK || !res5.OldChatPreserved || !res5.RecoveryOffered || len(res5.RecoveryActions) == 0 {
		t.Fatalf("Case 5 (activation failure recovery): expected OldChatPreserved+RecoveryOffered, got %+v", res5)
	}
}

func TestSavedV2AssetsLayoutThemesAndResponsive(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, css, js := string(htmlBytes), string(cssBytes), string(jsBytes)

	for _, want := range []string{
		`id="saved-type-filter"`,
		`id="saved-last-saved-col"`,
		`id="saved-open-hosts"`,
		`id="saved-bb-hosts"`,
		`id="saved-bb-versions"`,
		`id="saved-bb-preflight-box"`,
		`id="saved-bb-recovery-box"`,
		`id="save-session-last-saved"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing V2 element %q", want)
		}
	}

	for _, want := range []string{
		`.saved-v2-list`,
		`.saved-v2-item`,
		`.saved-v2-note`,
		`.saved-version-fieldset`,
		`.saved-live-pill`,
		`@media (max-width: 730px)`,
		`@media (max-width: 520px)`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing V2 style %q", want)
		}
	}

	for _, want := range []string{
		`Saved from:`,
		`Live on:`,
		`buildSavedVersionFieldset`,
		`setSavedBringBackStopMode`,
		`call("CheckLiveCellStatus"`,
		`ArrowLeft`,
		`ArrowRight`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing V2 behavior %q", want)
		}
	}
}

func TestSavedV2T12ViewModalParity(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	ui := &UI{
		prefsDir:   dir,
		savedNowFn: func() time.Time { return now },
	}
	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "t12-6.jsonl")
	if err := os.WriteFile(snapPath, []byte(`{"role":"user","text":"Hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Private library item with 3 of 5 versions (stored out of chronological order):
	//    newest version must still be first and selected by default; no "Replaced next" below capacity.
	lib3, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Checkout fix",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-15 * time.Minute),
		SizeBytes:    14 * 1024 * 1024,
		ComputerName: "Studio PC",
		SnapshotPath: snapPath,
		StorageKind:  sessionbackup.StorageLibrary,
		VersionCount: 3,
		MaxVersions:  5,
		Versions: []sessionbackup.SavedVersion{
			{VersionID: "v-oldest", SavedAt: now.Add(-72 * time.Hour), ComputerName: "Studio PC", SizeBytes: 12 * 1024 * 1024},
			{VersionID: "v-newest", SavedAt: now.Add(-15 * time.Minute), ComputerName: "Studio PC", SizeBytes: 14 * 1024 * 1024},
			{VersionID: "v-middle", SavedAt: now.Add(-24 * time.Hour), ComputerName: "Studio PC", SizeBytes: 13 * 1024 * 1024},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	open3 := ui.OpenSavedItem(lib3.ID)
	if !open3.OK || open3.Item == nil {
		t.Fatalf("OpenSavedItem(lib3) failed: %+v", open3)
	}
	if open3.Item.StorageLabel != "On this computer" {
		t.Errorf("StorageLabel = %q, want %q", open3.Item.StorageLabel, "On this computer")
	}
	if open3.Item.Retention.VersionSummary != "3 of 5 versions" {
		t.Errorf("VersionSummary = %q, want %q", open3.Item.Retention.VersionSummary, "3 of 5 versions")
	}
	if open3.Item.DefaultVersionID != "v-newest" {
		t.Errorf("DefaultVersionID = %q, want %q", open3.Item.DefaultVersionID, "v-newest")
	}
	if len(open3.Item.Versions) != 3 || open3.Item.Versions[0].VersionID != "v-newest" || open3.Item.Versions[2].VersionID != "v-oldest" {
		t.Fatalf("Versions not sorted newest-first: %+v", open3.Item.Versions)
	}
	for _, v := range open3.Item.Versions {
		if v.ReplacedNext {
			t.Errorf("3 of 5 versions must not mark ReplacedNext: %+v", v)
		}
	}
	// Truthful local-only delete copy until server copy (T6) is live.
	if strings.Contains(strings.ToLower(open3.Item.DeleteConfirmBody), "permanently deletes") {
		t.Errorf("delete copy must not claim permanent deletion: %q", open3.Item.DeleteConfirmBody)
	}
	for _, want := range []string{"Removed from this computer now.", "Your currently running chats are not affected, and this cannot be undone.", "all 3 versions"} {
		if !strings.Contains(open3.Item.DeleteConfirmBody, want) {
			t.Errorf("delete copy %q missing %q", open3.Item.DeleteConfirmBody, want)
		}
	}

	// 2. At capacity (5 of 5 versions): oldest version carries "Replaced next", newest does not.
	lib5, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Order review",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramGrok,
		SavedAt:      now.Add(-10 * time.Minute),
		SizeBytes:    31 * 1024 * 1024,
		ComputerName: "Studio PC",
		SnapshotPath: snapPath,
		StorageKind:  sessionbackup.StorageLibrary,
		VersionCount: 5,
		MaxVersions:  5,
		Versions: []sessionbackup.SavedVersion{
			{VersionID: "v5", SavedAt: now.Add(-10 * time.Minute), ComputerName: "Studio PC", SizeBytes: 31 * 1024 * 1024},
			{VersionID: "v4", SavedAt: now.Add(-24 * time.Hour), ComputerName: "Studio PC", SizeBytes: 30 * 1024 * 1024},
			{VersionID: "v3", SavedAt: now.Add(-48 * time.Hour), ComputerName: "Studio PC", SizeBytes: 29 * 1024 * 1024},
			{VersionID: "v2", SavedAt: now.Add(-72 * time.Hour), ComputerName: "Studio PC", SizeBytes: 28 * 1024 * 1024},
			{VersionID: "v1", SavedAt: now.Add(-96 * time.Hour), ComputerName: "Studio PC", SizeBytes: 27 * 1024 * 1024},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	open5 := ui.OpenSavedItem(lib5.ID)
	if !open5.OK || open5.Item == nil {
		t.Fatalf("OpenSavedItem(lib5) failed: %+v", open5)
	}
	if open5.Item.DefaultVersionID != "v5" {
		t.Errorf("lib5 DefaultVersionID = %q, want v5", open5.Item.DefaultVersionID)
	}
	if len(open5.Item.Versions) != 5 {
		t.Fatalf("lib5 Versions len = %d, want 5", len(open5.Item.Versions))
	}
	if open5.Item.Versions[0].ReplacedNext {
		t.Errorf("newest version must not be marked ReplacedNext")
	}
	if !open5.Item.Versions[4].IsOldest || !open5.Item.Versions[4].ReplacedNext || open5.Item.Versions[4].ReplacedLabel != "Replaced next" {
		t.Errorf("oldest version at capacity must carry Replaced next: %+v", open5.Item.Versions[4])
	}

	// 3. Local item delete copy: truthfully says "This permanently deletes" and "from this computer".
	loc1, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Local draft",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramCodex,
		SavedAt:      now.Add(-5 * time.Minute),
		SizeBytes:    2 * 1024 * 1024,
		ComputerName: "Studio PC",
		SnapshotPath: snapPath,
		StorageKind:  sessionbackup.StorageLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	openLoc := ui.OpenSavedItem(loc1.ID)
	if !openLoc.OK || openLoc.Item == nil {
		t.Fatalf("OpenSavedItem(loc1) failed: %+v", openLoc)
	}
	if openLoc.Item.StorageLabel != "On this computer" {
		t.Errorf("local StorageLabel = %q, want %q", openLoc.Item.StorageLabel, "On this computer")
	}
	for _, want := range []string{"This permanently deletes", "from this computer", "1 version"} {
		if !strings.Contains(openLoc.Item.DeleteConfirmBody, want) {
			t.Errorf("local delete copy %q missing %q", openLoc.Item.DeleteConfirmBody, want)
		}
	}

	// 4. Assets wiring: View modal structure, focusable heading, organized footer actions,
	//    "Last saved", "Replaced next", Cancel-default focus on delete, and Cancel-returns-to-View.
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, js := string(htmlBytes), string(jsBytes)
	for _, want := range []string{
		`id="saved-open-tag"`,
		`id="saved-open-title" tabindex="-1"`,
		`id="saved-open-delete"`,
		`id="saved-open-rename"`,
		`id="saved-open-done"`,
		`id="saved-open-bring-back"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing View modal element %q", want)
		}
	}
	for _, want := range []string{
		`Last saved (local time)`,
		`Replaced next`,
		`confirmClass: "btn-danger"`,
		`confirmClass === "btn-danger" ? $("#confirm-cancel")`,
		`confirmDeleteSavedItem(it, () => openSavedItemModal(it.id, verId))`,
		`openSavedRenameModal(it, () => openSavedItemModal(it.id, verId))`,
		`Will be replaced when a new version is saved`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing View modal parity behavior %q", want)
		}
	}
	if strings.Contains(js, "Will be evicted when a new distinct version is backed up") {
		t.Errorf("app.js should use plain language instead of 'evicted' in View modal")
	}
}

func TestSavedV2BringBackStickyFooterStopAndHarnessNotesParity(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, css, js := string(htmlBytes), string(cssBytes), string(jsBytes)

	// 1. Sticky footer + scrollable modal body so "Bring back" is always visible without scrolling at 1000x700.
	if !strings.Contains(html, `<div class="modal-body saved-bb-body">`) {
		t.Errorf("index.html #modal-saved-bring-back missing scrollable .saved-bb-body wrapper")
	}
	if !strings.Contains(html, `<button id="saved-bb-check-again" class="btn btn-primary" type="button" hidden>Check again</button>`) {
		t.Errorf("index.html #saved-bb-check-again must be a primary footer button")
	}
	if strings.Contains(html, "connect to your mesh") || strings.Contains(html, "joining a mesh") {
		t.Errorf("index.html #modal-saved-bring-back mode radios must use plain 'group' wording, not 'mesh'")
	}
	for _, wantCSS := range []string{
		`#modal-saved-bring-back .saved-bb-body`,
		`max-height: calc(100vh - 220px);`,
		`#modal-saved-bring-back .modal-foot.saved-v2-foot`,
		`position: sticky;`,
	} {
		if !strings.Contains(css, wantCSS) {
			t.Errorf("app.css missing sticky footer / scrollable body rule %q", wantCSS)
		}
	}

	// 2. Stop / unreachable step hides version list & missing-folder box and updates #saved-bb-stop-sub cleanly.
	for _, wantJS := range []string{
		`if (versionsEl)`,
		`if (folderBox)`,
		`Reconnect ${liveHost} and check again.`,
		`liveCell && liveCell.checked`,
		`/^Last saved\b/i`,
	} {
		if !strings.Contains(js, wantJS) {
			t.Errorf("app.js missing T12-7 bring-back parity guard %q", wantJS)
		}
	}
	if strings.Contains(js, `/^Last saved\\b/i`) {
		t.Errorf("app.js still contains double-escaped /^Last saved\\\\b/i regex")
	}

	// 3. Exact 1-sentence harness limitation notes in both JS and Go.
	wantNotes := map[string]string{
		sessionbackup.ProgramCodex:       "Your conversation comes back. Permissions you had given start fresh.",
		sessionbackup.ProgramOpenCode:    "Opens as a new OpenCode chat with your earlier messages.",
		sessionbackup.ProgramGrok:        "Opens as a new Grok chat with your earlier messages.",
		sessionbackup.ProgramAntigravity: "Antigravity can't take over old chats. A new chat starts and gets your earlier messages to read.",
	}
	caps := sessionbackup.AllProgramCapabilities()
	capByProg := make(map[string]sessionbackup.ProgramCapability, len(caps))
	for _, c := range caps {
		capByProg[c.Program] = c
	}
	if capByProg[sessionbackup.ProgramClaudeCode].LimitationNote != "" {
		t.Errorf("Claude Code LimitationNote = %q, want empty", capByProg[sessionbackup.ProgramClaudeCode].LimitationNote)
	}
	for prog, want := range wantNotes {
		if got := capByProg[prog].LimitationNote; got != want {
			t.Errorf("%s Go LimitationNote = %q, want %q", prog, got, want)
		}
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing exact %s limitation note %q", prog, want)
		}
	}
}

func TestSavedWebView2CSSPolish(t *testing.T) {
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)

	for _, want := range []string{
		"padding: 0 10px 0 34px;",
		"flex: 1 1 0;",
		"padding: 4px 28px 4px 10px;",
		"appearance: none;",
		".saved-type-select option",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("assets/app.css missing Windows WebView2 Saved polish rule %q", want)
		}
	}
}
