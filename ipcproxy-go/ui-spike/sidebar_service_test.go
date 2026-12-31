package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func newTestSidebarUI(t *testing.T) *UI {
	t.Helper()
	dir := t.TempDir()
	u := &UI{
		prefsDir: dir,
		snap:     &status.Snapshot{},
		goosFn:   func() string { return "linux" },
	}
	installTestSidebarLaunchers(t, u, true, true)
	prevScan := sidebarScanLocalChatsFn
	sidebarScanLocalChatsFn = func(_ sessionbackup.ScanLocalChatsOptions) ([]sessionbackup.SidebarChat, error) {
		return nil, nil
	}
	t.Cleanup(func() {
		sidebarScanLocalChatsFn = prevScan
	})
	return u
}

func TestSidebarTreeGroupingNestingAndMutations(t *testing.T) {
	u := newTestSidebarUI(t)

	prevExtra := sidebarExtraChatsFn
	prevDiscover := discoverOpenChatsFn
	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		discoverOpenChatsFn = prevDiscover
	})

	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:          "chat:claude:parent-1",
				Title:       "Release planning",
				Program:     sessionbackup.ProgramClaudeCode,
				Harness:     "claude",
				Folder:      "/work/alpha",
				Section:     "alpha",
				HasUnread:   true,
				UnreadCount: 2,
				UpdatedAt:   "2026-12-26T09:00:00Z",
			},
			{
				ID:        "chat:claude:child-1",
				Title:     "Subtask notes",
				Program:   sessionbackup.ProgramClaudeCode,
				Harness:   "claude",
				Folder:    "/work/alpha",
				Section:   "alpha",
				ParentID:  "chat:claude:parent-1",
				UpdatedAt: "2026-12-26T09:05:00Z",
			},
			{
				ID:        "chat:codex:beta-1",
				Title:     "Fix build",
				Program:   sessionbackup.ProgramCodex,
				Harness:   "codex",
				Folder:    "/work/beta",
				Section:   "beta",
				UpdatedAt: "2026-12-26T08:00:00Z",
			},
			{
				ID:        "chat:grok:loose-1",
				Title:     "Quick question",
				Program:   sessionbackup.ProgramGrok,
				Harness:   "grok",
				UpdatedAt: "2026-12-26T07:00:00Z",
			},
		}
	}

	tree := u.GetSidebarTree()
	if len(tree.Pinned) != 0 {
		t.Fatalf("expected 0 pinned initially, got %d", len(tree.Pinned))
	}
	if len(tree.Folders) != 2 || tree.Folders[0].Name != "alpha" || tree.Folders[1].Name != "beta" {
		t.Fatalf("unexpected folders: %+v", tree.Folders)
	}
	if len(tree.Folders[0].Items) != 1 || len(tree.Folders[0].Items[0].Children) != 1 {
		t.Fatalf("expected parent chat with 1 nested child in alpha, got %+v", tree.Folders[0].Items)
	}
	if !tree.Folders[0].Items[0].HasUnread || tree.Folders[0].Items[0].UnreadCount != 2 {
		t.Fatalf("expected unread indicator on parent chat, got %+v", tree.Folders[0].Items[0])
	}
	if len(tree.NoFolder) != 1 || tree.NoFolder[0].ID != "chat:grok:loose-1" {
		t.Fatalf("expected 1 No folder chat, got %+v", tree.NoFolder)
	}

	// Pin -> moves to Pinned section at top.
	if res := u.SidebarChatPin("chat:grok:loose-1", true); !res.OK {
		t.Fatalf("SidebarChatPin failed: %+v", res)
	}
	// Rename -> updates title.
	if res := u.SidebarChatRename("chat:grok:loose-1", "Pinned Grok"); !res.OK {
		t.Fatalf("SidebarChatRename failed: %+v", res)
	}
	// Move -> moves beta chat to alpha section.
	if res := u.SidebarChatMove("chat:codex:beta-1", "alpha"); !res.OK {
		t.Fatalf("SidebarChatMove failed: %+v", res)
	}
	// Collapse folder -> persists collapsed state.
	if res := u.SidebarToggleFolder("folder:alpha", true); !res.OK {
		t.Fatalf("SidebarToggleFolder failed: %+v", res)
	}

	tree = u.GetSidebarTree()
	if len(tree.Pinned) != 1 || tree.Pinned[0].Title != "Pinned Grok" {
		t.Fatalf("expected renamed pinned chat, got %+v", tree.Pinned)
	}
	if len(tree.Folders) != 1 || tree.Folders[0].Name != "alpha" || !tree.Folders[0].Collapsed {
		t.Fatalf("expected single collapsed alpha folder, got %+v", tree.Folders)
	}
	if len(tree.Folders[0].Items) != 2 {
		t.Fatalf("expected 2 top-level chats in alpha after move, got %d", len(tree.Folders[0].Items))
	}

	// Archive hides from tree and increments ArchivedCount.
	if res := u.SidebarChatArchive("chat:codex:beta-1", true); !res.OK {
		t.Fatalf("SidebarChatArchive failed: %+v", res)
	}
	tree = u.GetSidebarTree()
	if tree.ArchivedCount != 1 {
		t.Fatalf("expected ArchivedCount=1, got %d", tree.ArchivedCount)
	}

	// Delete requires explicit confirmation.
	if res := u.SidebarChatDelete("chat:grok:loose-1", false, ""); res.OK || res.Code != "confirm_required" {
		t.Fatalf("expected confirm_required on unconfirmed delete, got %+v", res)
	}
	if res := u.SidebarChatDelete("chat:grok:loose-1", true, ""); !res.OK {
		t.Fatalf("SidebarChatDelete confirmed failed: %+v", res)
	}
	tree = u.GetSidebarTree()
	if len(tree.Pinned) != 0 {
		t.Fatalf("expected deleted chat removed from Pinned, got %+v", tree.Pinned)
	}
}

func TestSidebarGetProgramsFreshInstalledOnlyAndOriginFirst(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	u := newTestSidebarUI(t)

	prevExtra := sidebarExtraChatsFn
	prevDiscover := discoverOpenChatsFn
	prevDetect := sidebarDetectHarnessesFn
	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		discoverOpenChatsFn = prevDiscover
		sidebarDetectHarnessesFn = prevDetect
	})

	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:      "chat:codex:c1",
				Title:   "Codex chat",
				Program: sessionbackup.ProgramCodex,
				Harness: "codex",
			},
		}
	}

	forceCalls := 0
	sidebarDetectHarnessesFn = func(_ context.Context, force bool) []status.HarnessInfo {
		if force {
			forceCalls++
		}
		return []status.HarnessInfo{
			{Name: "Claude Code", Installed: true, Version: "1.2.3"},
			{Name: "Codex", Installed: true, Version: "0.9.0"},
			{Name: "OpenCode", Installed: false},
			{Name: "Grok", Installed: false},
			{Name: "Antigravity", Installed: true, Version: "2.0.0"},
		}
	}

	resp := u.SidebarGetPrograms("chat:codex:c1")
	if forceCalls != 1 {
		t.Fatalf("expected fresh force=true harness detection, got %d", forceCalls)
	}
	if len(resp.Programs) != 3 {
		t.Fatalf("expected only 3 installed programs, got %+v", resp.Programs)
	}
	if resp.Programs[0].Program != sessionbackup.ProgramCodex || !resp.Programs[0].IsOrigin || resp.Programs[0].CarryOverNoteCode != "" {
		t.Fatalf("expected origin program Codex first with no carry-over note, got %+v", resp.Programs[0])
	}
	for _, alt := range resp.Programs[1:] {
		if alt.IsOrigin || !alt.CanCarryOver || alt.CarryOverNoteCode != sidebarNoteNewChatMessages {
			t.Fatalf("expected alternate installed program with carry-over note, got %+v", alt)
		}
		if alt.Program == sessionbackup.ProgramOpenCode || alt.Program == sessionbackup.ProgramGrok {
			t.Fatalf("uninstalled program must not appear: %+v", alt)
		}
	}
}

func TestSidebarLaunchConsentAndCellStopConfirm(t *testing.T) {
	if !allowNonClaudeCellLaunch { t.Skip("switched off in 0.1.8") }
	u := newTestSidebarUI(t)

	prevExtra := sidebarExtraChatsFn
	prevDiscover := discoverOpenChatsFn
	prevDetect := sidebarDetectHarnessesFn
	prevLaunch := sidebarLaunchFn
	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		discoverOpenChatsFn = prevDiscover
		sidebarDetectHarnessesFn = prevDetect
		sidebarLaunchFn = prevLaunch
	})

	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:      "chat:claude:plain-1",
				Title:   "Plain chat",
				Program: sessionbackup.ProgramClaudeCode,
				Harness: "claude",
			},
			{
				ID:       "cell:m1/alpha",
				Title:    "alpha",
				Program:  sessionbackup.ProgramClaudeCode,
				Harness:  "claude",
				IsCell:   true,
				CellName: "alpha",
				MeshID:   "m1",
			},
		}
	}
	sidebarDetectHarnessesFn = func(_ context.Context, _ bool) []status.HarnessInfo {
		return []status.HarnessInfo{
			{Name: "Claude Code", Installed: true},
			{Name: "Codex", Installed: true},
			{Name: "Grok", Installed: false},
		}
	}

	launched := []string{}
	sidebarLaunchFn = func(_ *UI, item SidebarChatItem, targetHarness, targetProgram string) SidebarActionResult {
		launched = append(launched, item.ID+"->"+targetHarness)
		return SidebarActionResult{OK: true, ChatID: item.ID, Code: "ok", TargetProgram: targetProgram}
	}

	// Uninstalled program is rejected.
	res := u.SidebarLaunchAsCell(SidebarLaunchRequest{ChatID: "chat:claude:plain-1", TargetProgram: "Grok"})
	if res.OK || res.Code != "program_not_installed" {
		t.Fatalf("expected program_not_installed, got %+v", res)
	}

	// First-time launch asks once for consent.
	res = u.SidebarLaunchAsCell(SidebarLaunchRequest{ChatID: "chat:claude:plain-1", TargetProgram: "Claude Code"})
	if res.OK || !res.NeedsConsent || res.Code != "needs_consent" {
		t.Fatalf("expected needs_consent on first launch, got %+v", res)
	}

	// Accepting consent launches and persists consent.
	res = u.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:          "chat:claude:plain-1",
		TargetProgram:   "Claude Code",
		ConsentAccepted: true,
	})
	if !res.OK {
		t.Fatalf("expected launch success after consent, got %+v", res)
	}

	// Already-a-cell launch asks stop confirmation first (consent already remembered).
	res = u.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:        "cell:m1/alpha",
		TargetProgram: "Codex",
	})
	if res.OK || !res.NeedsStopConfirm || res.Code != "needs_stop_confirm" {
		t.Fatalf("expected needs_stop_confirm for existing cell, got %+v", res)
	}

	// Confirming stop launches in alternate program.
	res = u.SidebarLaunchAsCell(SidebarLaunchRequest{
		ChatID:                "cell:m1/alpha",
		TargetProgram:         "Codex",
		StopExistingConfirmed: true,
	})
	if !res.OK {
		t.Fatalf("expected relaunch success after stop confirmation, got %+v", res)
	}
	if len(launched) != 2 || launched[0] != "chat:claude:plain-1->claude" || launched[1] != "cell:m1/alpha->codex" {
		t.Fatalf("unexpected launch calls: %+v", launched)
	}
}

func TestSidebarVersionsSupportAndDailySave(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	u := newTestSidebarUI(t)

	prevExtra := sidebarExtraChatsFn
	prevDiscover := discoverOpenChatsFn
	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		discoverOpenChatsFn = prevDiscover
	})

	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:      "chat:claude:v1",
				Title:   "Design doc",
				Program: sessionbackup.ProgramClaudeCode,
				Harness: "claude",
				Section: "docs",
				SavedID: "sv-1",
			},
		}
	}

	if _, err := u.savedCatalogRef().Upsert(sessionbackup.SavedItem{
		ID:      "sv-1",
		Name:    "Design doc",
		Kind:    sessionbackup.KindSession,
		Program: sessionbackup.ProgramClaudeCode,
		SavedAt: time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}

	vers := u.SidebarGetVersions("chat:claude:v1")
	if !vers.HasAllSaved || len(vers.Versions) != 1 || vers.Versions[0].SavedID != "sv-1" {
		t.Fatalf("unexpected versions: %+v", vers)
	}

	sup := u.SidebarCopySupportDetails("chat:claude:v1")
	if !sup.OK || !strings.Contains(sup.Text, "program: Claude Code") {
		t.Fatalf("unexpected support details: %+v", sup)
	}

	if res := u.SidebarSetDailySave("chat:claude:v1", true); !res.OK {
		t.Fatalf("SidebarSetDailySave failed: %+v", res)
	}
	tree := u.GetSidebarTree()
	if len(tree.Folders) != 1 || !tree.Folders[0].Items[0].DailySave {
		t.Fatalf("expected DailySave=true in tree, got %+v", tree.Folders)
	}
}

func TestSidebarAssetsCSSVarsAndSpecParity(t *testing.T) {
	appCSS, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	sidebarCSS, err := assetsFS.ReadFile("assets/sidebar.css")
	if err != nil {
		t.Fatal(err)
	}
	sidebarJS, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	indexHTML, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}

	// Verify sidebar.css uses ONLY CSS variables defined in app.css.
	defRe := regexp.MustCompile(`(--[a-zA-Z0-9_-]+)\s*:`)
	useRe := regexp.MustCompile(`var\(\s*(--[a-zA-Z0-9_-]+)`)
	defined := map[string]bool{}
	for _, m := range defRe.FindAllStringSubmatch(string(appCSS), -1) {
		defined[m[1]] = true
	}
	for _, m := range useRe.FindAllStringSubmatch(string(sidebarCSS), -1) {
		if !defined[m[1]] {
			t.Errorf("sidebar.css references undefined CSS variable %s", m[1])
		}
	}

	// Verify index.html minimal 3-line mount hooks.
	html := string(indexHTML)
	for _, want := range []string{
		`href="/sidebar.css"`,
		`id="chat-sidebar-tree"`,
		`src="/sidebar.js"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing sidebar mount hook %q", want)
		}
	}

	// Verify sidebar.js implements all menu entries and triggers.
	js := string(sidebarJS)
	for _, want := range []string{
		"Launch as cell",
		"starts a new chat with your earlier messages",
		"Open in ",
		"Save now",
		"Bring back a version",
		"All saved chats…",
		"Pin",
		"Unpin",
		"Rename",
		"Move to section",
		"More",
		"Save as a file with a password…",
		"Save every day",
		"Show folder",
		"Copy details for support",
		"Archive",
		"Delete",
		"Stop",
		"Messages",
		"Wake by itself",
		"Launch in another program",
		"contextmenu",
		"ContextMenu",
		"F10",
		"touchstart",
		"LONG_PRESS_MS = 500",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("sidebar.js missing required item %q", want)
		}
	}
}

func TestSidebarNeverMatchesByTitleOrCellName(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	u := newTestSidebarUI(t)
	origOpen := discoverOpenChatsFn
	origExtra := sidebarExtraChatsFn
	origScan := sidebarScanLocalChatsFn
	t.Cleanup(func() {
		discoverOpenChatsFn = origOpen
		sidebarExtraChatsFn = origExtra
		sidebarScanLocalChatsFn = origScan
	})
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarScanLocalChatsFn = nil

	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{
				ID:        "chat:claude:ws-1",
				Title:     "Weekly Sync",
				Program:   sessionbackup.ProgramClaudeCode,
				Harness:   "claude",
				Section:   "work",
				SavedID:   "sv-ws-1",
				SessionID: "sess-ws-1",
			},
			{
				ID:        "chat:codex:ws-2",
				Title:     "Weekly Sync",
				Program:   sessionbackup.ProgramCodex,
				Harness:   "codex",
				Section:   "work",
				SavedID:   "sv-ws-2",
				SessionID: "sess-ws-2",
			},
			{
				ID:       "chat:claude:unmatched-title",
				Title:    "Weekly Sync",
				Program:  sessionbackup.ProgramClaudeCode,
				Harness:  "claude",
				Section:  "work",
				CellName: "Weekly Sync",
			},
		}
	}

	t1 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	if _, err := u.savedCatalogRef().Upsert(sessionbackup.SavedItem{
		ID:      "sv-ws-1",
		Name:    "Weekly Sync",
		Kind:    sessionbackup.KindSession,
		Program: sessionbackup.ProgramClaudeCode,
		SavedAt: t1,
	}); err != nil {
		t.Fatalf("Upsert sv-ws-1 failed: %v", err)
	}
	if _, err := u.savedCatalogRef().Upsert(sessionbackup.SavedItem{
		ID:      "sv-ws-2",
		Name:    "Weekly Sync",
		Kind:    sessionbackup.KindSession,
		Program: sessionbackup.ProgramCodex,
		SavedAt: t2,
	}); err != nil {
		t.Fatalf("Upsert sv-ws-2 failed: %v", err)
	}

	// 1. Two "Weekly Sync" chats with distinct SavedIDs each get ONLY their own version.
	v1 := u.SidebarGetVersions("chat:claude:ws-1")
	if len(v1.Versions) != 1 || v1.Versions[0].SavedID != "sv-ws-1" || v1.SavedID != "sv-ws-1" {
		t.Fatalf("ws-1 expected only sv-ws-1, got %+v", v1)
	}
	v2 := u.SidebarGetVersions("chat:codex:ws-2")
	if len(v2.Versions) != 1 || v2.Versions[0].SavedID != "sv-ws-2" || v2.SavedID != "sv-ws-2" {
		t.Fatalf("ws-2 expected only sv-ws-2, got %+v", v2)
	}

	// 2. Unmatched chat sharing both Title and CellName with saved items returns zero versions + certainty message.
	const wantMsg = "This chat can't be matched with certainty"
	vu := u.SidebarGetVersions("chat:claude:unmatched-title")
	if len(vu.Versions) != 0 {
		t.Fatalf("unmatched chat must return 0 versions, got %+v", vu)
	}
	if !vu.HasAllSaved {
		t.Fatalf("unmatched chat must still point to All saved…, got %+v", vu)
	}
	if vu.Message != wantMsg {
		t.Fatalf("unmatched chat message = %q, want %q", vu.Message, wantMsg)
	}

	// 3. Explicit saved:<id> prefix still matches by exact ID.
	vs := u.SidebarGetVersions("saved:sv-ws-2")
	if len(vs.Versions) != 1 || vs.Versions[0].SavedID != "sv-ws-2" {
		t.Fatalf("saved:sv-ws-2 expected sv-ws-2, got %+v", vs)
	}

	// 4. Bare ID without saved: prefix must NOT accidentally match.
	vb := u.SidebarGetVersions("sv-ws-2")
	if len(vb.Versions) != 0 || vb.Message != wantMsg {
		t.Fatalf("bare id sv-ws-2 must not match without saved: prefix, got %+v", vb)
	}

	// 5. SidebarSaveNow refuses empty SessionID instead of falling back to Title.
	saveRes := u.SidebarSaveNow("chat:claude:unmatched-title")
	if saveRes.OK {
		t.Fatalf("SidebarSaveNow must refuse empty SessionID, got %+v", saveRes)
	}
	if saveRes.Error != wantMsg {
		t.Fatalf("SidebarSaveNow error = %q, want %q", saveRes.Error, wantMsg)
	}
}

func TestSidebarDuplicateTitleDisambiguationUI(t *testing.T) {
	sidebarJS, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	sidebarCSS, err := assetsFS.ReadFile("assets/sidebar.css")
	if err != nil {
		t.Fatal(err)
	}
	js := string(sidebarJS)
	for _, want := range []string{
		"titleCounts",
		"formatDisambigDate",
		"cs-row-sub",
		"has-subline",
		"resp && resp.message",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("sidebar.js missing duplicate-title disambiguation token %q", want)
		}
	}
	css := string(sidebarCSS)
	for _, want := range []string{
		".cs-row-text",
		".cs-row-sub",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("sidebar.css missing duplicate-title disambiguation style %q", want)
		}
	}
}

func TestW12Review10_SetDailySaveAndGetVersions(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	u := newTestSidebarUI(t)

	// 1. Empty catalog + empty chatID must NOT claim HasAllSaved=true.
	ve := u.SidebarGetVersions("")
	if ve.HasAllSaved {
		t.Fatalf("empty chatID must not have HasAllSaved=true: %+v", ve)
	}
	if ve.Message != "This chat can't be matched with certainty" {
		t.Fatalf("empty chatID message = %q, want certainty message", ve.Message)
	}

	// 2. Known chat with exact SessionID but no saved versions says "No saved versions yet." (not unmatched certainty msg).
	prevExtra := sidebarExtraChatsFn
	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem {
		return []SidebarChatItem{
			{ID: "chat:claude:known-none", Title: "Known No Saves", Harness: "claude", SessionID: "sess-known-none"},
		}
	}
	t.Cleanup(func() { sidebarExtraChatsFn = prevExtra })

	vn := u.SidebarGetVersions("chat:claude:known-none")
	if vn.HasAllSaved {
		t.Fatalf("empty catalog must not claim HasAllSaved=true: %+v", vn)
	}
	if vn.Message != "No saved versions yet." {
		t.Fatalf("known chat without saves message = %q, want %q", vn.Message, "No saved versions yet.")
	}

	// 3. SidebarSetDailySave propagates SetDailyAutoSave error instead of ignoring it.
	u2 := newTestSidebarUI(t)
	if err := os.MkdirAll(filepath.Join(u2.statePrefsDir(), sessionbackup.AutoSavePrefsFilename), 0o700); err != nil {
		t.Fatalf("create blocker dir: %v", err)
	}
	res := u2.SidebarSetDailySave("chat:claude:err", true)
	if res.OK {
		t.Fatalf("expected SidebarSetDailySave to propagate SetDailyAutoSave error, got %+v", res)
	}
	if strings.TrimSpace(res.Detail) == "" {
		t.Fatalf("expected non-empty error detail from SidebarSetDailySave, got %+v", res)
	}
}

func TestW13SidebarSetDailySaveIgnoresOldLastErrorAndRollsBack(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	// 1. An earlier automatic save LastError must NOT cause SidebarSetDailySave(true) to fail
	// when saving the preference itself succeeded.
	u := newTestSidebarUI(t)
	prefs := sessionbackup.LoadAutoSavePrefs(u.statePrefsDir())
	prefs.LastError = "old automatic save failed yesterday"
	if err := sessionbackup.SaveAutoSavePrefs(u.statePrefsDir(), prefs); err != nil {
		t.Fatalf("seed auto-save prefs: %v", err)
	}
	res := u.SidebarSetDailySave("chat:claude:ok-despite-old-err", true)
	if !res.OK {
		t.Fatalf("SidebarSetDailySave must succeed despite old LastError, got %+v", res)
	}
	if !readSidebarPrefsFile(u.sidebarPrefsPath()).DailySaveChats["chat:claude:ok-despite-old-err"] {
		t.Fatalf("expected DailySaveChats flag to be true after OK")
	}

	// 2. When SetEnabled(true) fails, the chat's own DailySaveChats flag must roll back so the UI doesn't lie.
	u2 := newTestSidebarUI(t)
	if err := os.MkdirAll(filepath.Join(u2.statePrefsDir(), sessionbackup.AutoSavePrefsFilename), 0o700); err != nil {
		t.Fatalf("create blocker dir: %v", err)
	}
	res2 := u2.SidebarSetDailySave("chat:claude:rollback", true)
	if res2.OK {
		t.Fatalf("expected SidebarSetDailySave to fail when prefs write fails, got %+v", res2)
	}
	if readSidebarPrefsFile(u2.sidebarPrefsPath()).DailySaveChats["chat:claude:rollback"] {
		t.Fatalf("DailySaveChats flag must be rolled back to false when SetEnabled(true) fails")
	}
}
