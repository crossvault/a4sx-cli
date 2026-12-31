package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func allSidebarTreeItems(tree SidebarTreeResponse) []SidebarChatItem {
	var out []SidebarChatItem
	out = append(out, tree.Pinned...)
	for _, f := range tree.Folders {
		out = append(out, f.Items...)
	}
	out = append(out, tree.NoFolder...)
	out = append(out, tree.Archived...)
	return out
}

func findSidebarItemByID(tree SidebarTreeResponse, id string) (SidebarChatItem, bool) {
	for _, it := range allSidebarTreeItems(tree) {
		if it.ID == id {
			return it, true
		}
	}
	return SidebarChatItem{}, false
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func newRealDiskSidebarUI(t *testing.T, claudeDir, codexHome string, snap *status.Snapshot) *UI {
	t.Helper()
	if snap == nil {
		snap = &status.Snapshot{Host: "test-host"}
	}
	prefsDir := t.TempDir()
	u := &UI{
		prefsDir: prefsDir,
		snap:     snap,
		sidebarScanOptsFn: func() sessionbackup.ScanLocalChatsOptions {
			return sessionbackup.ScanLocalChatsOptions{
				Env:       func(string) string { return "" },
				ClaudeDir: claudeDir,
				CodexHome: codexHome,
			}
		},
	}
	return u
}

func TestW6Fix1_SaveVersionsAndRestoreByIDNeverTitle(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	claudeDir := filepath.Join(root, "claude")
	sid1 := "11111111-2222-3333-4444-555555555555"
	sid2 := "22222222-2222-3333-4444-666666666666"
	projectSlug := filepath.Join(claudeDir, "projects", "D--proj-alpha")

	file1 := filepath.Join(projectSlug, sid1+".jsonl")
	file2 := filepath.Join(projectSlug, sid2+".jsonl")

	v1Line := `{"type":"custom-title","customTitle":"Release notes draft","sessionId":"` + sid1 + `"}` + "\n" +
		`{"type":"user","cwd":"D:\\proj\\alpha","sessionId":"` + sid1 + `","message":{"role":"user","content":"V1-EXACT-CONTENT"}}` + "\n"
	otherChatLine := `{"type":"custom-title","customTitle":"Release notes draft","sessionId":"` + sid2 + `"}` + "\n" +
		`{"type":"user","cwd":"D:\\proj\\alpha","sessionId":"` + sid2 + `","message":{"role":"user","content":"OTHER-CHAT-CONTENT"}}` + "\n"

	writeTestFile(t, file1, v1Line)
	writeTestFile(t, file2, otherChatLine)

	origOpen := discoverOpenChatsFn
	origExtra := sidebarExtraChatsFn
	t.Cleanup(func() {
		discoverOpenChatsFn = origOpen
		sidebarExtraChatsFn = origExtra
	})
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = nil

	snap := &status.Snapshot{
		Host: "test-host",
		Sessions: []status.Session{
			{
				SessionID: sid1,
				Name:      "Release notes draft",
				Harness:   "claude",
				Cwd:       `D:\proj\alpha`,
				Live:      true,
			},
			{
				SessionID: sid2,
				Name:      "Release notes draft",
				Harness:   "claude",
				Cwd:       `D:\proj\alpha`,
				Live:      true,
			},
		},
	}
	u := newRealDiskSidebarUI(t, claudeDir, filepath.Join(root, "codex"), snap)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	u.saveActionState().nowFn = func() time.Time { return now }
	u.saveActionState().historyFilesFn = func(_, sid, _ string) []string {
		switch sid {
		case sid1:
			return []string{file1}
		case sid2:
			return []string{file2}
		default:
			return nil
		}
	}

	chatID1 := "chat:claude:" + sid1
	chatID2 := "chat:claude:" + sid2

	// Save v1 of chat #1.
	v1Res := u.SidebarSaveNow(chatID1)
	if !v1Res.OK || v1Res.SnapshotID == "" {
		t.Fatalf("expected v1 save OK, got %+v", v1Res)
	}

	// Tree must populate SavedID on chat #1 ONLY (never on same-title chat #2!).
	tree := u.GetSidebarTree()
	it1, ok := findSidebarItemByID(tree, chatID1)
	if !ok {
		t.Fatalf("chat1 %s not found in sidebar tree", chatID1)
	}
	if it1.SavedID != v1Res.SnapshotID {
		t.Fatalf("expected chat1 SavedID=%q, got %q", v1Res.SnapshotID, it1.SavedID)
	}
	it2, ok := findSidebarItemByID(tree, chatID2)
	if !ok {
		t.Fatalf("chat2 %s not found in sidebar tree", chatID2)
	}
	if it2.SavedID != "" {
		t.Fatalf("same-title chat2 must NOT inherit chat1 SavedID, got %q", it2.SavedID)
	}

	// SidebarGetVersions by chat ID must return v1 for chat #1 and zero for same-title chat #2.
	vers1 := u.SidebarGetVersions(chatID1)
	if len(vers1.Versions) != 1 || vers1.Versions[0].SavedID != v1Res.SnapshotID {
		t.Fatalf("expected 1 version (%s) for chat1, got %+v", v1Res.SnapshotID, vers1)
	}
	vers2 := u.SidebarGetVersions(chatID2)
	if len(vers2.Versions) != 0 || vers2.Message != sidebarUnmatchedChatMsg {
		t.Fatalf("expected 0 versions + unmatched msg for same-title chat2, got %+v", vers2)
	}

	// Append a turn on disk and save v2.
	f, err := os.OpenFile(file1, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("append open: %v", err)
	}
	if _, err := f.WriteString(`{"type":"user","cwd":"D:\\proj\\alpha","sessionId":"` + sid1 + `","message":{"role":"user","content":"V2-APPENDED-TURN"}}` + "\n"); err != nil {
		_ = f.Close()
		t.Fatalf("append write: %v", err)
	}
	_ = f.Close()

	now = now.Add(2 * time.Minute)
	v2Res := u.SidebarSaveNow(chatID1)
	if !v2Res.OK || v2Res.SnapshotID == "" {
		t.Fatalf("expected v2 save OK, got %+v", v2Res)
	}

	versAfter := u.SidebarGetVersions(chatID1)
	if len(versAfter.Versions) != 2 {
		t.Fatalf("expected 2 versions after v2 save, got %+v", versAfter)
	}
	if versAfter.Versions[0].SavedID != v2Res.SnapshotID || versAfter.Versions[1].SavedID != v1Res.SnapshotID {
		t.Fatalf("expected newest-first [v2=%s, v1=%s], got %+v", v2Res.SnapshotID, v1Res.SnapshotID, versAfter.Versions)
	}

	// Restore/read exact v1 bytes from catalog item returned for v1.
	v1Item, err := u.savedCatalogRef().Get(v1Res.SnapshotID)
	if err != nil {
		t.Fatalf("catalog.Get(v1): %v", err)
	}
	restoredBytes, err := os.ReadFile(v1Item.SnapshotPath)
	if err != nil {
		t.Fatalf("read v1 snapshot: %v", err)
	}
	if !strings.Contains(string(restoredBytes), "V1-EXACT-CONTENT") {
		t.Fatalf("v1 snapshot missing V1-EXACT-CONTENT: %s", string(restoredBytes))
	}
	if strings.Contains(string(restoredBytes), "V2-APPENDED-TURN") {
		t.Fatalf("v1 snapshot must NOT contain V2-APPENDED-TURN: %s", string(restoredBytes))
	}
}

func TestW6Fix2_SaveClosedDiskOnlyChat(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	claudeDir := filepath.Join(root, "claude")
	sid := "33333333-3333-3333-4444-777777777777"
	file := filepath.Join(claudeDir, "projects", "D--proj-closed", sid+".jsonl")
	writeTestFile(t, file, `{"type":"custom-title","customTitle":"Closed disk chat","sessionId":"`+sid+`"}`+"\n"+
		`{"type":"user","cwd":"D:\\proj\\closed","sessionId":"`+sid+`","message":{"role":"user","content":"DISK-ONLY-SECRET-FREE-TURN"}}`+"\n")

	origOpen := discoverOpenChatsFn
	origExtra := sidebarExtraChatsFn
	t.Cleanup(func() {
		discoverOpenChatsFn = origOpen
		sidebarExtraChatsFn = origExtra
	})
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = nil

	// Empty snapshot: chat is CLOSED / disk-only!
	u := newRealDiskSidebarUI(t, claudeDir, filepath.Join(root, "codex"), &status.Snapshot{Host: "test-host"})

	chatID := "chat:claude:" + sid
	res := u.SidebarSaveNow(chatID)
	if !res.OK || res.SnapshotID == "" {
		t.Fatalf("expected closed/disk-only SidebarSaveNow OK, got %+v", res)
	}
	sv, err := u.savedCatalogRef().Get(res.SnapshotID)
	if err != nil {
		t.Fatalf("catalog.Get(%s): %v", res.SnapshotID, err)
	}
	if sv.SessionID != sid {
		t.Fatalf("expected SavedItem.SessionID=%q, got %q", sid, sv.SessionID)
	}
	data, err := os.ReadFile(sv.SnapshotPath)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if !strings.Contains(string(data), "DISK-ONLY-SECRET-FREE-TURN") {
		t.Fatalf("saved closed chat missing transcript content: %s", string(data))
	}

	// Missing session ID still fails closed.
	miss := u.SaveChat("does-not-exist-0000")
	if miss.OK {
		t.Fatalf("expected SaveChat for nonexistent session to fail, got %+v", miss)
	}
}

func TestW6Fix3_CodexDeduplicatedSingleRowWithFolderAndHistory(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex")
	sid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	rolloutPath := filepath.Join(codexHome, "sessions", "2026", "12", "26", "rollout-2026-12-26T10-00-00-"+sid+".jsonl")
	indexPath := filepath.Join(codexHome, "session_index.jsonl")

	writeTestFile(t, rolloutPath,
		`{"type":"session_meta","payload":{"id":"`+sid+`","cwd":"D:\\proj\\codex-app"}}`+"\n"+
			`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"Codex rollout prompt"}]}}`+"\n",
	)
	writeTestFile(t, indexPath,
		`{"id":"`+sid+`","thread_name":"Codex rollout thread","updated_at":"2026-12-26T10:00:00Z"}`+"\n",
	)

	origOpen := discoverOpenChatsFn
	origExtra := sidebarExtraChatsFn
	t.Cleanup(func() {
		discoverOpenChatsFn = origOpen
		sidebarExtraChatsFn = origExtra
	})
	discoverOpenChatsFn = func() status.OpenChatsView {
		return status.OpenChatsView{
			Chats: []status.OpenChat{
				{
					Harness:   "codex",
					Program:   sessionbackup.ProgramCodex,
					SessionID: sid,
					Title:     "Codex rollout thread",
				},
			},
		}
	}
	sidebarExtraChatsFn = nil

	u := newRealDiskSidebarUI(t, filepath.Join(root, "claude"), codexHome, &status.Snapshot{Host: "test-host"})
	tree := u.GetSidebarTree()
	items := allSidebarTreeItems(tree)

	var codexRows []SidebarChatItem
	for _, it := range items {
		if it.Harness == "codex" || strings.Contains(it.ID, sid) {
			codexRows = append(codexRows, it)
		}
	}
	if len(codexRows) != 1 {
		t.Fatalf("expected exactly 1 deduplicated Codex row, got %d: %+v", len(codexRows), codexRows)
	}
	row := codexRows[0]
	wantID := "chat:codex:" + sid
	if row.ID != wantID {
		t.Fatalf("expected row.ID=%q, got %q", wantID, row.ID)
	}
	if row.SessionID != sid {
		t.Fatalf("expected row.SessionID=%q, got %q", sid, row.SessionID)
	}
	if row.Folder != `D:\proj\codex-app` {
		t.Fatalf("expected row.Folder preserved, got %q", row.Folder)
	}
	if row.HistoryPath != filepath.Clean(rolloutPath) {
		t.Fatalf("expected row.HistoryPath=%q, got %q", filepath.Clean(rolloutPath), row.HistoryPath)
	}
}
