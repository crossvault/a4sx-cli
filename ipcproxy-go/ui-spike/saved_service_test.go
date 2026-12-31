package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

func TestSavedServiceListSearchOpenRenameBringBackDelete(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	ui := &UI{
		prefsDir:   dir,
		savedNowFn: func() time.Time { return now },
	}

	// Empty list still returns privacy note and quiet retention line cleanly.
	empty := ui.ListSaved("")
	if empty.Error != "" || len(empty.Items) != 0 || empty.PrivacyNote != SavedPrivacyNoticeText {
		t.Fatalf("unexpected empty ListSaved: %+v", empty)
	}
	if empty.RetentionLine != SavedRetentionLineText || empty.RetentionHowItWorks != SavedRetentionHowItWorksBody {
		t.Fatalf("unexpected retention copy on empty ListSaved: %+v", empty)
	}

	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(cat.SnapshotsDir(), "chat-1.jsonl")
	snapBody := "{\"role\":\"user\",\"text\":\"Prepare Q4 summary\"}\n{\"role\":\"assistant\",\"text\":\"Draft is ready.\"}\n"
	if err := os.WriteFile(snapPath, []byte(snapBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cellItem, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Q4 summary cell",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-15 * time.Minute),
		SizeBytes:    256 * 1024,
		ComputerName: "office-laptop",
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	encItem, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Private tax notes",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramAntigravity,
		SavedAt:      now.Add(-26 * time.Hour),
		SizeBytes:    3 * 1024 * 1024,
		ComputerName: "home-pc",
		Encrypted:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// List returns both items formatted.
	listed := ui.ListSaved("")
	if listed.Error != "" || listed.Total != 2 || len(listed.Items) != 2 || listed.LocalCount != 2 || listed.LibraryCount != 0 {
		t.Fatalf("ListSaved failed: %+v", listed)
	}
	if listed.Items[0].ID != cellItem.ID || listed.Items[0].KindLabel != "Cell" || listed.Items[0].SizeLabel != "256.0 KB" {
		t.Fatalf("unexpected first item view: %+v", listed.Items[0])
	}
	if listed.Items[1].ID != encItem.ID || listed.Items[1].KindLabel != "Chat" || !listed.Items[1].Encrypted {
		t.Fatalf("unexpected second item view: %+v", listed.Items[1])
	}

	// Live search filters by name, program, and computer.
	byProg := ui.ListSaved("antigravity")
	if len(byProg.Items) != 1 || byProg.Items[0].ID != encItem.ID || byProg.Total != 2 {
		t.Fatalf("search by program mismatch: %+v", byProg)
	}
	byComp := ui.ListSaved("office-laptop")
	if len(byComp.Items) != 1 || byComp.Items[0].ID != cellItem.ID {
		t.Fatalf("search by computer mismatch: %+v", byComp)
	}

	// Open plain item shows preview turns.
	opened := ui.OpenSavedItem(cellItem.ID)
	if !opened.OK || opened.Item == nil || len(opened.PreviewTurns) != 2 {
		t.Fatalf("OpenSavedItem plain failed: %+v", opened)
	}
	if opened.PreviewTurns[0].Text != "Prepare Q4 summary" {
		t.Fatalf("unexpected first turn: %+v", opened.PreviewTurns[0])
	}

	// Open encrypted item withholds turns and shows clear notice.
	openedEnc := ui.OpenSavedItem(encItem.ID)
	if !openedEnc.OK || len(openedEnc.PreviewTurns) != 0 || !strings.Contains(openedEnc.PreviewNote, "encrypted") {
		t.Fatalf("OpenSavedItem encrypted failed: %+v", openedEnc)
	}

	// Rename rejects empty name and persists valid rename.
	if bad := ui.RenameSavedItem(cellItem.ID, "   "); bad.OK {
		t.Fatalf("expected empty rename to fail, got %+v", bad)
	}
	renamed := ui.RenameSavedItem(cellItem.ID, "Q4 board summary")
	if !renamed.OK || renamed.Item == nil || renamed.Item.Name != "Q4 board summary" {
		t.Fatalf("RenameSavedItem failed: %+v", renamed)
	}

	// Bring back requires confirmation and calls hook.
	if unconf := ui.BringBackSavedItem(SavedBringBackRequest{ID: cellItem.ID, Mode: "cell", Confirmed: false}); unconf.OK {
		t.Fatalf("expected unconfirmed bring-back to fail, got %+v", unconf)
	}
	var gotItem sessionbackup.SavedItem
	var gotReq SavedBringBackRequest
	ui.bringBackFn = func(_ context.Context, it sessionbackup.SavedItem, req SavedBringBackRequest) SavedBringBackResult {
		gotItem = it
		gotReq = req
		return SavedBringBackResult{OK: true, Mode: req.Mode, Summary: "Restored " + it.Name}
	}
	bb := ui.BringBackSavedItem(SavedBringBackRequest{ID: cellItem.ID, Mode: "program", Confirmed: true})
	if !bb.OK || gotItem.ID != cellItem.ID || gotReq.Mode != "program" {
		t.Fatalf("BringBackSavedItem hook failed: res=%+v item=%+v req=%+v", bb, gotItem, gotReq)
	}

	// Delete requires explicit confirmation; unconfirmed leaves catalog untouched.
	if noConf := ui.DeleteSavedItem(cellItem.ID, false); noConf.OK || noConf.Error != SavedDeleteNeedsConfirmErr {
		t.Fatalf("expected unconfirmed delete error, got %+v", noConf)
	}
	if after := ui.ListSaved(""); after.Total != 2 {
		t.Fatalf("item should remain after unconfirmed delete, got total=%d", after.Total)
	}
	if del := ui.DeleteSavedItem(cellItem.ID, true); !del.OK {
		t.Fatalf("confirmed delete failed: %+v", del)
	}
	if after := ui.ListSaved(""); after.Total != 1 || after.Items[0].ID != encItem.ID {
		t.Fatalf("expected 1 remaining item after delete, got %+v", after)
	}
}

func TestSavedServiceG4RetentionAndExpiryViews(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	origLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = origLocal }()

	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	ui := &UI{
		prefsDir:   dir,
		savedNowFn: func() time.Time { return now },
	}
	cat := ui.savedCatalogRef()

	// 1. 5 versions at capacity -> capacity warning + "Replaced next" on oldest version + delete copy names backup & version count.
	oldestAt := time.Date(2026, 12, 4, 9, 15, 0, 0, time.UTC)
	fiveV, err := cat.Upsert(sessionbackup.SavedItem{
		Name:            "Windows installer",
		Kind:            sessionbackup.KindSession,
		Program:         sessionbackup.ProgramCodex,
		SavedAt:         now.Add(-2 * time.Hour),
		SizeBytes:       512 * 1024,
		ComputerName:    "Windows PC",
		StorageKind:     sessionbackup.StorageLibrary,
		VersionCount:    5,
		MaxVersions:     5,
		OldestVersionAt: oldestAt,
		Versions: []sessionbackup.SavedVersion{
			{VersionID: "v5", SavedAt: now.Add(-2 * time.Hour), ComputerName: "Windows PC", ContentHash: "h5"},
			{VersionID: "v4", SavedAt: now.Add(-24 * time.Hour), ComputerName: "MacBook", ContentHash: "h4"},
			{VersionID: "v3", SavedAt: now.Add(-72 * time.Hour), ComputerName: "Windows PC", ContentHash: "h3"},
			{VersionID: "v2", SavedAt: now.Add(-120 * time.Hour), ComputerName: "Windows PC", ContentHash: "h2"},
			{VersionID: "v1", SavedAt: oldestAt, ComputerName: "MacBook", ContentHash: "h1"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Last library copy expiring tomorrow (<= 7 days) + offline last checked.
	tomorrow := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	checkedAt := time.Date(2026, 12, 26, 8, 30, 0, 0, time.UTC)
	expCopy, err := cat.Upsert(sessionbackup.SavedItem{
		Name:              "Release checklist",
		Kind:              sessionbackup.KindSession,
		Program:           sessionbackup.ProgramCodex,
		SavedAt:           now.Add(-29 * 24 * time.Hour),
		SizeBytes:         96 * 1024,
		ComputerName:      "MacBook",
		StorageKind:       sessionbackup.StorageLibrary,
		VersionCount:      1,
		MaxVersions:       5,
		DeletesOn:         tomorrow,
		IsLastLibraryCopy: true,
		LastCheckedAt:     checkedAt,
		Offline:           true,
	})
	if err != nil {
		t.Fatal(err)
	}

	listed := ui.ListSaved("")
	if listed.Total != 2 || listed.LibraryCount != 2 || listed.LocalCount != 0 {
		t.Fatalf("unexpected counts: %+v", listed)
	}

	byID := map[string]SavedItemView{}
	for _, v := range listed.Items {
		byID[v.ID] = v
	}

	v5 := byID[fiveV.ID]
	if v5.Retention.VersionSummary != "5 of 5 versions" || !v5.Retention.AtCapacity {
		t.Fatalf("expected 5 of 5 versions at capacity, got %+v", v5.Retention)
	}
	if v5.Retention.CapacityWarning != "A new version replaces the oldest · 4 Dec, 09:15" {
		t.Errorf("CapacityWarning = %q", v5.Retention.CapacityWarning)
	}
	if v5.Retention.OldestVersionNote != "Replaced next" {
		t.Errorf("OldestVersionNote = %q", v5.Retention.OldestVersionNote)
	}
	if len(v5.Versions) != 5 || !v5.Versions[4].ReplacedNext || v5.Versions[4].ReplacedLabel != "Replaced next" {
		t.Fatalf("expected oldest version view marked Replaced next, got %+v", v5.Versions)
	}
	if !strings.Contains(v5.DeleteConfirmBody, "Windows installer") || !strings.Contains(v5.DeleteConfirmBody, "all 5 versions") {
		t.Errorf("DeleteConfirmBody must name backup and version count, got %q", v5.DeleteConfirmBody)
	}
	if v5.Retention.DeletesOn != "" || v5.Retention.ExpiringSoon {
		t.Errorf("missing server DeletesOn must not fabricate expiry: %+v", v5.Retention)
	}

	vExp := byID[expCopy.ID]
	if !vExp.Retention.ExpiringSoon || vExp.Retention.DeletesOnLabel != "Deletes 27 Dec unless used" {
		t.Errorf("expected expiring-soon tomorrow label, got %+v", vExp.Retention)
	}
	if vExp.Retention.LastCopyLabel != "Last library copy" {
		t.Errorf("LastCopyLabel = %q", vExp.Retention.LastCopyLabel)
	}
	if vExp.Retention.LastCheckedLabel != "Last checked 26 Dec, 08:30" {
		t.Errorf("LastCheckedLabel = %q", vExp.Retention.LastCheckedLabel)
	}
	if vExp.Retention.PreserveAction != SavedRestoreLocalCopyLabel {
		t.Errorf("PreserveAction = %q", vExp.Retention.PreserveAction)
	}
	if !strings.Contains(vExp.DeleteConfirmBody, "Release checklist") || !strings.Contains(vExp.DeleteConfirmBody, "1 version") {
		t.Errorf("DeleteConfirmBody must name backup and 1 version, got %q", vExp.DeleteConfirmBody)
	}

	opened := ui.OpenSavedItem(fiveV.ID)
	if !opened.OK || opened.Item == nil || len(opened.Item.Versions) != 5 || !opened.Item.Versions[4].ReplacedNext {
		t.Fatalf("OpenSavedItem missing annotated versions: %+v", opened)
	}
}

func TestSavedPageAssetsWiring(t *testing.T) {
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
		`data-view="saved"`,
		`id="view-saved"`,
		`id="saved-scope-local"`,
		`id="saved-scope-library"`,
		`id="saved-retention-line"`,
		`id="saved-retention-toggle"`,
		`id="saved-retention-details"`,
		`id="saved-open-retention"`,
		`id="saved-search"`,
		`id="saved-search-note"`,
		`id="saved-list"`,
		`id="modal-saved-open"`,
		`id="modal-saved-rename"`,
		`id="modal-saved-bring-back"`,
		SavedSearchScopeNote,
		SavedPrivacyNoticeText,
		SavedRetentionLineText,
		SavedRetentionHowItWorksLabel,
		SavedRestoreFilesNote,
		SavedBringBackSafetyNotice,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`currentView === "saved"`,
		`call("ListSaved"`,
		`call("OpenSavedItem"`,
		`call("RenameSavedItem"`,
		`call("DeleteSavedItem"`,
		`call("BringBackSavedItem"`,
		`title: "Delete saved copy?"`,
		`confirmClass: "btn-danger"`,
		`"modal-saved-bring-back"`,
		`"modal-saved-rename"`,
		`"modal-saved-open"`,
		`saved-expiry-pill`,
		`saved-replaced-next`,
		`saved-retention-toggle`,
		`saved-match-snippet`,
		`item.match_snippet`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestSavedServiceLocalFullTextSearchSnippets(t *testing.T) {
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

	// 1. JSONL chat with a long message containing a unique phrase.
	jsonlPath := filepath.Join(cat.SnapshotsDir(), "deploy-notes.jsonl")
	longPrefix := strings.Repeat("background context words ", 6)
	jsonlBody := "{\"role\":\"user\",\"text\":\"Let us check the release plan.\"}\n" +
		"{\"role\":\"assistant\",\"text\":\"" + longPrefix + "Run the blue-green rollback checklist before switching traffic.\\nSecond line details.\"}\n"
	if err := os.WriteFile(jsonlPath, []byte(jsonlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	deployItem, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Weekly ops sync",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramClaudeCode,
		SavedAt:      now.Add(-10 * time.Minute),
		SizeBytes:    4096,
		ComputerName: "work-laptop",
		SnapshotPath: jsonlPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. a4sx.backup/1 snapshot containing another unique phrase.
	cliSnapPath := filepath.Join(cat.SnapshotsDir(), "cli-snap.json")
	cliBody := `{"schema":"a4sx.backup/1","files":[{"rel_path":"chat.jsonl","content":"{\"role\":\"user\",\"text\":\"Audit the PostgreSQL vacuum schedule on Friday\"}"}]}`
	if err := os.WriteFile(cliSnapPath, []byte(cliBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cliItem, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Database maintenance",
		Kind:         sessionbackup.KindCell,
		Program:      sessionbackup.ProgramCodex,
		SavedAt:      now.Add(-20 * time.Minute),
		SizeBytes:    2048,
		ComputerName: "studio-pc",
		SnapshotPath: cliSnapPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. Encrypted item with a file on disk: must NEVER be content-searched.
	encPath := filepath.Join(cat.SnapshotsDir(), "secret.enc")
	if err := os.WriteFile(encPath, []byte("top-secret-phrase-never-match"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Upsert(sessionbackup.SavedItem{
		Name:         "Locked vault",
		Kind:         sessionbackup.KindSession,
		Program:      sessionbackup.ProgramAntigravity,
		SavedAt:      now.Add(-30 * time.Minute),
		SizeBytes:    1024,
		ComputerName: "home-pc",
		SnapshotPath: encPath,
		Encrypted:    true,
	}); err != nil {
		t.Fatal(err)
	}

	// Phrase inside JSONL chat matches and returns a single-line, bounded snippet.
	res := ui.ListSaved("blue-green rollback checklist")
	if res.Error != "" {
		t.Fatalf("ListSaved error: %s", res.Error)
	}
	if res.SearchNote != SavedSearchScopeNote {
		t.Fatalf("SearchNote = %q, want %q", res.SearchNote, SavedSearchScopeNote)
	}
	if len(res.Items) != 1 || res.Items[0].ID != deployItem.ID {
		t.Fatalf("expected only deployItem to match content phrase, got %+v", res.Items)
	}
	snip := res.Items[0].MatchSnippet
	if snip == "" || !strings.Contains(strings.ToLower(snip), "blue-green rollback checklist") {
		t.Fatalf("expected MatchSnippet containing phrase, got %q", snip)
	}
	if strings.ContainsAny(snip, "\r\n") {
		t.Fatalf("MatchSnippet must be single-line, got %q", snip)
	}
	if len([]rune(snip)) > maxMatchSnippetRunes+2 {
		t.Fatalf("MatchSnippet too long (%d runes): %q", len([]rune(snip)), snip)
	}

	// Phrase inside a4sx.backup/1 snapshot matches and returns a snippet.
	resCLI := ui.ListSaved("PostgreSQL vacuum")
	if len(resCLI.Items) != 1 || resCLI.Items[0].ID != cliItem.ID {
		t.Fatalf("expected cliItem to match, got %+v", resCLI.Items)
	}
	if !strings.Contains(resCLI.Items[0].MatchSnippet, "PostgreSQL vacuum") {
		t.Fatalf("expected MatchSnippet for a4sx.backup/1, got %q", resCLI.Items[0].MatchSnippet)
	}

	// Metadata match keeps MatchSnippet empty so rows stay clean and compact.
	resMeta := ui.ListSaved("work-laptop")
	if len(resMeta.Items) != 1 || resMeta.Items[0].ID != deployItem.ID {
		t.Fatalf("expected metadata match for work-laptop, got %+v", resMeta.Items)
	}
	if resMeta.Items[0].MatchSnippet != "" {
		t.Fatalf("expected empty MatchSnippet on metadata match, got %q", resMeta.Items[0].MatchSnippet)
	}

	// Encrypted snapshot contents must never match or leak.
	resEnc := ui.ListSaved("top-secret-phrase-never-match")
	if len(resEnc.Items) != 0 {
		t.Fatalf("encrypted snapshot must never be content-searched, got %+v", resEnc.Items)
	}
}
