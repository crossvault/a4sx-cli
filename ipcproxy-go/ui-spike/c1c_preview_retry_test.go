package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

func TestC1c_SidebarJS_CopyTryAgainAndDelayedLoading(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read sidebar.js: %v", err)
	}
	js := string(b)

	// 1. Empty Chats list copy (both primary and legacy fallback paths).
	const wantEmpty = "All your chats are already in a mesh. You'll find them under Cells."
	if got := strings.Count(js, wantEmpty); got != 2 {
		t.Errorf("expected %d occurrences of %q, got %d", 2, wantEmpty, got)
	}
	if strings.Contains(js, "All your chats are already cells.") {
		t.Errorf("sidebar.js still contains legacy 'All your chats are already cells.' copy")
	}

	// 2. Failed chat preview copy + real button labeled "Try again" + retry/dedup flow.
	for _, want := range []string{
		`text: "Couldn't load a preview of this chat."`,
		`type: "button"`,
		`class: "cs-detail-btn cs-preview-retry"`,
		`text: "Try again"`,
		`if (state.previewInFlight.has(chat.id)) return;`,
		`state.previewCache.delete(chat.id);`,
		`fetchChatPreview(chat);`,
		`function fetchChatPreview(chat)`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("sidebar.js missing expected C.1c retry snippet: %q", want)
		}
	}
	if strings.Contains(js, "Couldn't load a preview for this chat right now.") {
		t.Errorf("sidebar.js still contains legacy preview error text")
	}

	// 3. Loading texts delayed 300ms and cleared cleanly.
	for _, want := range []string{
		`const LOADING_DELAY_MS = 300;`,
		`"Loading chat…"`,
		`"Loading chats…"`,
		`function clearPreviewLoadingTimer()`,
		`function clearListLoadingTimer()`,
		`}, LOADING_DELAY_MS);`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("sidebar.js missing expected C.1c loading snippet: %q", want)
		}
	}
	if strings.Contains(js, "Loading latest messages…") {
		t.Errorf("sidebar.js still contains legacy 'Loading latest messages…' text")
	}

	// Check CSS places error text and Try again button beside each other.
	cssRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.css"))
	if err != nil {
		t.Fatalf("read sidebar.css: %v", err)
	}
	if !strings.Contains(string(cssRaw), ".cs-preview-error {") {
		t.Errorf("sidebar.css missing .cs-preview-error rule")
	}
}

func TestC1c_SidebarGetChatPreview_ErrorThenRetrySucceeds(t *testing.T) {
	dir := t.TempDir()
	chatFile := filepath.Join(dir, "chat.jsonl")
	if err := os.WriteFile(chatFile, []byte(`{"role":"user","text":"hello retry"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write chat file: %v", err)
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

	attempt := 0
	sidebarExtraChatsFn = func(*UI) []SidebarChatItem {
		attempt++
		if attempt == 1 {
			// First preview call: chat temporarily unavailable -> error response.
			return nil
		}
		return []SidebarChatItem{{
			ID:          "saved:c1c-retry",
			Title:       "Retry Chat",
			Program:     sessionbackup.ProgramAntigravity,
			Harness:     "antigravity",
			HistoryPath: chatFile,
		}}
	}

	ui := &UI{prefsDir: dir}

	first := ui.SidebarGetChatPreview("saved:c1c-retry")
	if first.OK {
		t.Fatalf("first preview attempt unexpectedly succeeded: %+v", first)
	}
	if attempt != 1 {
		t.Fatalf("expected attempt=1 after first call, got %d", attempt)
	}

	second := ui.SidebarGetChatPreview("saved:c1c-retry")
	if !second.OK {
		t.Fatalf("second preview attempt (retry) failed: %+v", second)
	}
	if attempt != 2 {
		t.Fatalf("expected attempt=2 after retry, got %d", attempt)
	}
	if len(second.Turns) == 0 || !strings.Contains(second.Turns[0].Text, "hello retry") {
		t.Fatalf("expected retry preview turns to contain 'hello retry', got %+v", second.Turns)
	}
}
