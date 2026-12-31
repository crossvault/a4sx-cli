package main

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestSidebarS7_300ChatsPerformanceAndGrouping(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	prefsDir := filepath.Join(root, "prefs")
	baseTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	folders := []string{"/work/storefront", "/work/launch", "/work/research", "/work/platform", ""}
	const totalChats = 300

	for i := 0; i < totalChats; i++ {
		progIdx := i % 5
		folder := folders[i%len(folders)]
		mod := baseTime.Add(time.Duration(i) * time.Second)
		ts := mod.Format(time.RFC3339)

		switch progIdx {
		case 0: // Claude Code
			projDir := "-no-folder"
			cwdField := ""
			if folder != "" {
				projDir = strings.ReplaceAll(folder, "/", "-")
				cwdField = fmt.Sprintf(`"cwd":%q,`, folder)
			}
			p := filepath.Join(home, ".claude", "projects", projDir, fmt.Sprintf("claude-%03d.jsonl", i))
			content := fmt.Sprintf(
				`{"type":"user","sessionId":"claude-%03d",%s"message":{"role":"user","content":"Checkout review %d in Claude Code"},"timestamp":%q}`+"\n"+
					`{"type":"assistant","sessionId":"claude-%03d",%s"message":{"role":"assistant","content":"Reviewed item %d cleanly."},"timestamp":%q}`+"\n",
				i, cwdField, i, ts, i, cwdField, i, ts,
			)
			writeSyntheticChatFile(t, p, content, mod)

		case 1: // Codex
			cwdField := ""
			if folder != "" {
				cwdField = fmt.Sprintf(`,"cwd":%q`, folder)
			}
			p := filepath.Join(home, ".codex", "sessions", "2026", "12", "26", fmt.Sprintf("rollout-2026-12-26T10-00-00-codex-%03d.jsonl", i))
			content := fmt.Sprintf(
				`{"timestamp":%q,"type":"session_meta","payload":{"id":"codex-%03d"%s}}`+"\n"+
					`{"timestamp":%q,"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Codex task %d"}]}}`+"\n"+
					`{"timestamp":%q,"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Codex reply %d"}]}}`+"\n",
				ts, i, cwdField, ts, i, ts, i,
			)
			writeSyntheticChatFile(t, p, content, mod)

		case 2: // OpenCode
			dirField := ""
			if folder != "" {
				dirField = fmt.Sprintf(`, "directory": %q`, folder)
			}
			p := filepath.Join(home, ".local", "share", "opencode", "imports", fmt.Sprintf("opencode-%03d.json", i))
			content := fmt.Sprintf(
				`{"info":{"id":"opencode-%03d","title":"OpenCode chat %d"%s},"messages":[{"info":{"role":"user"},"parts":[{"type":"text","text":"OpenCode prompt %d"}]},{"info":{"role":"assistant"},"parts":[{"type":"text","text":"OpenCode answer %d"}]}]}`,
				i, i, dirField, i, i,
			)
			writeSyntheticChatFile(t, p, content, mod)

		case 3: // Grok
			encDir := "default"
			if folder != "" {
				encDir = strings.ReplaceAll(url.PathEscape(folder), ":", "%3A")
			}
			p := filepath.Join(home, ".grok", "sessions", encDir, fmt.Sprintf("grok-%03d", i), "updates.jsonl")
			content := fmt.Sprintf(
				`{"type":"session_header","session_id":"grok-%03d","created_at":%q}`+"\n"+
					`{"type":"message","role":"user","content":"Grok inquiry %d"}`+"\n"+
					`{"type":"message","role":"assistant","content":"Grok response %d"}`+"\n",
				i, ts, i, i,
			)
			writeSyntheticChatFile(t, p, content, mod)

		case 4: // Antigravity
			p := filepath.Join(home, ".gemini", "antigravity", "brain", fmt.Sprintf("agy-%03d", i), ".system_generated", "logs", "transcript.jsonl")
			cwdLine := ""
			if folder != "" {
				cwdLine = fmt.Sprintf(`"cwd":%q,`, folder)
			}
			content := fmt.Sprintf(
				`{"type":"user","role":"user",%s"content":"Antigravity note %d"}`+"\n"+
					`{"type":"assistant","role":"assistant",%s"content":"Antigravity reply %d"}`+"\n",
				cwdLine, i, cwdLine, i,
			)
			writeSyntheticChatFile(t, p, content, mod)
		}
	}

	prevDiscover := discoverOpenChatsFn
	prevExtra := sidebarExtraChatsFn
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }
	sidebarExtraChatsFn = nil
	t.Cleanup(func() {
		discoverOpenChatsFn = prevDiscover
		sidebarExtraChatsFn = prevExtra
	})

	ui := &UI{
		prefsDir: prefsDir,
		snap:     &status.Snapshot{Host: "Scale-Test-Host"},
		sidebarScanOptsFn: func() sessionbackup.ScanLocalChatsOptions {
			return sessionbackup.ScanLocalChatsOptions{
				Env: func(k string) string {
					if k == "HOME" {
						return home
					}
					return ""
				},
			}
		},
	}

	start := time.Now()
	tree := ui.GetSidebarTree()
	elapsed := time.Since(start)
	elapsedMs := float64(elapsed.Microseconds()) / 1000.0
	t.Logf("SIDEBAR_S7_300_CHATS_SCAN_AND_TREE_MS=%.2fms total=%d folders=%d no_folder=%d",
		elapsedMs, tree.TotalChats, len(tree.Folders), len(tree.NoFolder))

	if tree.TotalChats != totalChats {
		t.Fatalf("expected %d chats in sidebar tree, got %d", totalChats, tree.TotalChats)
	}

	// Verify all 5 programs and clean folder + no_folder grouping.
	seenPrograms := map[string]int{}
	countTree := 0
	var walk func(items []SidebarChatItem)
	walk = func(items []SidebarChatItem) {
		for _, it := range items {
			countTree++
			seenPrograms[it.Program]++
			if len(it.Children) > 0 {
				walk(it.Children)
			}
		}
	}
	walk(tree.Pinned)
	for _, f := range tree.Folders {
		walk(f.Items)
	}
	walk(tree.NoFolder)

	if countTree != totalChats {
		t.Fatalf("walked %d items in tree, want %d", countTree, totalChats)
	}
	for _, prog := range sessionbackup.SupportedPrograms {
		if prog == sessionbackup.ProgramCursor {
			continue // Scale fixture populates the original 5 programs with 60 chats each.
		}
		if seenPrograms[prog] != 60 {
			t.Errorf("expected 60 chats for program %q, got %d", prog, seenPrograms[prog])
		}
	}
	if len(tree.Folders) < 4 {
		t.Errorf("expected at least 4 project folders, got %d", len(tree.Folders))
	}
	if len(tree.NoFolder) == 0 {
		t.Errorf("expected non-empty No folder group")
	}
	if elapsed > 5*time.Second {
		t.Errorf("300-chat scan+tree took too long: %v (want < 5s)", elapsed)
	}

	// Verify SidebarGetChatPreview reads tail turns cleanly for a scanned chat.
	sampleID := tree.Folders[0].Items[0].ID
	preview := ui.SidebarGetChatPreview(sampleID)
	if !preview.OK {
		t.Fatalf("SidebarGetChatPreview(%q) failed", sampleID)
	}
	if len(preview.Turns) != 2 {
		t.Fatalf("expected 2 preview turns for %q, got %d: %+v", sampleID, len(preview.Turns), preview.Turns)
	}
	if preview.Turns[0].Speaker != "You" {
		t.Errorf("expected first turn speaker 'You', got %q", preview.Turns[0].Speaker)
	}
	if preview.Turns[1].Speaker == "" || preview.Turns[1].Speaker == "You" {
		t.Errorf("expected second turn speaker to be program name, got %q", preview.Turns[1].Speaker)
	}
}
