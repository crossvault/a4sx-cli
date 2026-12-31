package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

func TestC1_SidebarGetChatPreviewPage_BinaryPBGraceful(t *testing.T) {
	dir := t.TempDir()
	pbPath := filepath.Join(dir, "legacy.pb")
	if err := os.WriteFile(pbPath, []byte{0x0a, 0x05, 0x80, 0x00, 0xff, '\n', 0x01}, 0o600); err != nil {
		t.Fatalf("write pb: %v", err)
	}

	origExtra := sidebarExtraChatsFn
	origScan := sidebarScanLocalChatsFn
	defer func() {
		sidebarExtraChatsFn = origExtra
		sidebarScanLocalChatsFn = origScan
	}()
	sidebarScanLocalChatsFn = func(sessionbackup.ScanLocalChatsOptions) ([]sessionbackup.SidebarChat, error) {
		return nil, nil
	}
	sidebarExtraChatsFn = func(*UI) []SidebarChatItem {
		return []SidebarChatItem{{
			ID:          "saved:c1-pb",
			Title:       "Legacy PB Chat",
			Program:     sessionbackup.ProgramAntigravity,
			Harness:     "antigravity",
			HistoryPath: pbPath,
		}}
	}

	ui := &UI{prefsDir: dir}
	resp := ui.SidebarGetChatPreviewPage("saved:c1-pb", 0)
	if !resp.OK {
		t.Fatalf("expected OK=true, got %+v", resp)
	}
	if !resp.IsBinary {
		t.Fatalf("expected IsBinary=true, got %+v", resp)
	}
	if resp.HasOlder || !resp.AtStart || resp.NextBeforeOffset != 0 {
		t.Fatalf("expected no older pages for .pb, got %+v", resp)
	}
	if len(resp.Turns) != 0 {
		t.Fatalf("expected 0 turns for .pb, got %d", len(resp.Turns))
	}
	wantNotice := "This chat can't be shown here. Open it in Antigravity to read it."
	if resp.Notice != wantNotice {
		t.Fatalf("Notice = %q, want %q", resp.Notice, wantNotice)
	}
	noticeLower := strings.ToLower(resp.Notice)
	if strings.Contains(noticeLower, ".pb") || strings.Contains(noticeLower, "format") {
		t.Fatalf("Notice must not mention .pb or format: %q", resp.Notice)
	}
}

func TestC1_ScanLocalChatsCached_DeduplicatesWithinTTL(t *testing.T) {
	dir := t.TempDir()
	origScan := sidebarScanLocalChatsFn
	defer func() { sidebarScanLocalChatsFn = origScan }()

	calls := 0
	sidebarScanLocalChatsFn = func(sessionbackup.ScanLocalChatsOptions) ([]sessionbackup.SidebarChat, error) {
		calls++
		return []sessionbackup.SidebarChat{{
			ID:      "chat-1",
			Title:   "Cached Chat",
			Program: sessionbackup.ProgramAntigravity,
		}}, nil
	}

	ui := &UI{prefsDir: dir}
	for i := 0; i < 4; i++ {
		if _, ok := ui.findSidebarChat("chat-1"); !ok {
			t.Fatalf("iteration %d: expected chat-1 to be found", i)
		}
	}
	if calls != 1 {
		t.Fatalf("scan calls = %d, want 1 (cached within TTL)", calls)
	}

	ui.invalidateSidebarScanCache()
	if _, ok := ui.findSidebarChat("chat-1"); !ok {
		t.Fatal("expected chat-1 after cache invalidation")
	}
	if calls != 2 {
		t.Fatalf("scan calls after invalidate = %d, want 2", calls)
	}
}

func TestC1b_ScanLocalChatsCached_DefensiveCopyAndInvalidation(t *testing.T) {
	dir := t.TempDir()
	origScan := sidebarScanLocalChatsFn
	defer func() { sidebarScanLocalChatsFn = origScan }()

	calls := 0
	sidebarScanLocalChatsFn = func(sessionbackup.ScanLocalChatsOptions) ([]sessionbackup.SidebarChat, error) {
		calls++
		return []sessionbackup.SidebarChat{{
			ID:      "chat-def-1",
			Title:   "Original Title",
			Program: sessionbackup.ProgramAntigravity,
		}}, nil
	}

	ui := &UI{prefsDir: dir}
	opts := sessionbackup.ScanLocalChatsOptions{}

	first, err := ui.scanLocalChatsCached(opts)
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if len(first) != 1 || first[0].Title != "Original Title" {
		t.Fatalf("unexpected first scan result: %+v", first)
	}
	// Mutate caller's slice and verify cache is unaffected.
	first[0].Title = "MUTATED"

	second, err := ui.scanLocalChatsCached(opts)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected cache hit (calls=1), got %d", calls)
	}
	if second[0].Title != "Original Title" {
		t.Fatalf("cache was mutated! got %q, want %q", second[0].Title, "Original Title")
	}

	// Verify SidebarChatRename invalidates the cache.
	if res := ui.SidebarChatRename("chat-def-1", "Renamed Title"); !res.OK {
		t.Fatalf("SidebarChatRename failed: %+v", res)
	}
	if _, err := ui.scanLocalChatsCached(opts); err != nil {
		t.Fatalf("scan after rename: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected rename to invalidate cache (calls=2), got %d", calls)
	}

	// Verify SidebarChatArchive (archive and unarchive) invalidates the cache.
	if res := ui.SidebarChatArchive("chat-def-1", true); !res.OK {
		t.Fatalf("SidebarChatArchive(true) failed: %+v", res)
	}
	if _, err := ui.scanLocalChatsCached(opts); err != nil {
		t.Fatalf("scan after archive: %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected archive to invalidate cache (calls=3), got %d", calls)
	}

	if res := ui.SidebarChatArchive("chat-def-1", false); !res.OK {
		t.Fatalf("SidebarChatArchive(false) failed: %+v", res)
	}
	if _, err := ui.scanLocalChatsCached(opts); err != nil {
		t.Fatalf("scan after unarchive: %v", err)
	}
	if calls != 4 {
		t.Fatalf("expected unarchive to invalidate cache (calls=4), got %d", calls)
	}
}

func TestC1b_SidebarJS_EmptyPageAndBinaryCopy(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read sidebar.js: %v", err)
	}
	js := string(b)
	jsLower := strings.ToLower(js)

	for _, want := range []string{
		"No messages in the last part of this chat. Load older ones",
		"allTurns.length > 0 || (cachedPreview.has_older && !cachedPreview.at_start)",
		`"Load older ones"`,
		"This chat can't be shown here. Open it in ",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("sidebar.js missing expected C.1b snippet: %q", want)
		}
	}
	if strings.Contains(jsLower, ".pb") || strings.Contains(jsLower, "binary format") {
		t.Errorf("sidebar.js should not contain .pb or 'binary format'")
	}
}
