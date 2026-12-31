package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW7_OpenClaudeEmptyHistoryResolvesFullTranscript(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	claudeDir := filepath.Join(root, "claude")
	sid := "11111111-2222-3333-4444-555555555555"
	jsonlPath := filepath.Join(claudeDir, "projects", "D--proj-open", sid+".jsonl")
	wantTurn1 := "FIRST-TURN-FROM-OPEN-CLAUDE"
	wantLast := "FINAL-TURN-COMPLETE-TRANSCRIPT-CHECK"
	content := strings.Join([]string{
		`{"type":"custom-title","customTitle":"Open Claude Full Save","sessionId":"` + sid + `"}`,
		`{"type":"user","cwd":"D:\\proj\\open","sessionId":"` + sid + `","message":{"role":"user","content":"` + wantTurn1 + `"}}`,
		`{"type":"assistant","cwd":"D:\\proj\\open","sessionId":"` + sid + `","message":{"role":"assistant","content":"` + wantLast + `"}}`,
	}, "\n") + "\n"
	writeTestFile(t, jsonlPath, content)

	// Simulate an open Claude chat whose snap.Session has NO HistoryPath attached.
	u := newRealDiskSidebarUI(t, claudeDir, filepath.Join(root, "codex"), &status.Snapshot{
		Host: "test-host",
		Sessions: []status.Session{
			{
				SessionID: sid,
				Name:      "Open Claude Full Save",
				Harness:   "claude",
				Live:      true,
				Cwd:       `D:\proj\open`,
			},
		},
	})

	// Clear discoverOpenChatsFn so we exercise the exact SidebarSaveNow -> SaveChat path with history="".
	origOpen := discoverOpenChatsFn
	t.Cleanup(func() { discoverOpenChatsFn = origOpen })
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }

	res := u.SidebarSaveNow("chat:claude:" + sid)
	if !res.OK {
		t.Fatalf("expected SidebarSaveNow OK for open Claude chat, got %+v", res)
	}
	sv, err := u.savedCatalogRef().Get(res.SnapshotID)
	if err != nil {
		t.Fatalf("catalog.Get(%s): %v", res.SnapshotID, err)
	}
	savedBytes, err := os.ReadFile(sv.SnapshotPath)
	if err != nil {
		t.Fatalf("read saved snapshot: %v", err)
	}
	if strings.Contains(string(savedBytes), `"type":"chat_state"`) {
		t.Fatalf("saved snapshot is a chat_state stub instead of real transcript: %s", string(savedBytes))
	}
	if !strings.Contains(string(savedBytes), wantTurn1) || !strings.Contains(string(savedBytes), wantLast) {
		t.Fatalf("saved snapshot missing expected turns: %s", string(savedBytes))
	}
}

func TestW7_OpenChatMissingTranscriptFailsClosedNoStub(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	sid := "99999999-aaaa-bbbb-cccc-dddddddddddd"
	u := newRealDiskSidebarUI(t, filepath.Join(root, "claude"), filepath.Join(root, "codex"), &status.Snapshot{
		Host: "test-host",
		Sessions: []status.Session{
			{
				SessionID: sid,
				Name:      "Ghost Open Chat",
				Harness:   "claude",
				Live:      true,
				Cwd:       `D:\proj\missing`,
			},
		},
	})

	origOpen := discoverOpenChatsFn
	t.Cleanup(func() { discoverOpenChatsFn = origOpen })
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }

	res := u.SidebarSaveNow("chat:claude:" + sid)
	if res.OK {
		t.Fatalf("expected missing-transcript open chat save to FAIL, got %+v", res)
	}
	if res.Error != "This chat couldn't be saved" {
		t.Fatalf("expected Error=%q, got %q", "This chat couldn't be saved", res.Error)
	}
	if list := u.ListSaved(""); list.Total != 0 {
		t.Fatalf("expected 0 saved entries after failed save, got %d (%+v)", list.Total, list.Items)
	}
}

func TestW7_PostSaveMismatchFailsClosedAndCleansUp(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	claudeDir := filepath.Join(root, "claude")
	sid := "22222222-3333-4444-5555-666666666666"
	jsonlPath := filepath.Join(claudeDir, "projects", "D--proj-corrupt", sid+".jsonl")
	writeTestFile(t, jsonlPath, strings.Join([]string{
		`{"type":"user","sessionId":"` + sid + `","message":{"role":"user","content":"turn one"}}`,
		`{"type":"assistant","sessionId":"` + sid + `","message":{"role":"assistant","content":"turn two exact"}}`,
	}, "\n")+"\n")

	u := newRealDiskSidebarUI(t, claudeDir, filepath.Join(root, "codex"), &status.Snapshot{
		Host: "test-host",
		Sessions: []status.Session{
			{SessionID: sid, Name: "Corrupt Check", Harness: "claude", Live: true},
		},
	})

	origLoad := loadSnapshotSummaryFn
	t.Cleanup(func() { loadSnapshotSummaryFn = origLoad })
	// Simulate a truncated saved snapshot when reopening for verification.
	loadSnapshotSummaryFn = func(path string) (sessionbackup.TurnSummary, error) {
		return sessionbackup.TurnSummary{Count: 1, LastText: "turn one", LastRole: "user"}, nil
	}

	res := u.SaveChat(sid)
	if res.OK {
		t.Fatalf("expected truncated post-save verification to FAIL, got %+v", res)
	}
	if res.Error != "This chat couldn't be saved" {
		t.Fatalf("expected Error=%q, got %q", "This chat couldn't be saved", res.Error)
	}
	if list := u.ListSaved(""); list.Total != 0 {
		t.Fatalf("expected 0 catalog entries after failed post-save verify, got %d", list.Total)
	}
	entries, err := os.ReadDir(u.savedSessionsDir())
	if err == nil && len(entries) > 0 {
		t.Fatalf("expected snapshot dir cleaned up after failed verify, got %d entries", len(entries))
	}
}

func TestW7_AllFiveProgramsVerifyPostSave(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	tmp := t.TempDir()
	cases := []struct {
		name    string
		program string
		ext     string
		body    string
		wantN   int
		wantEnd string
	}{
		{
			name:    "Claude Code",
			program: sessionbackup.ProgramClaudeCode,
			ext:     ".jsonl",
			body: strings.Join([]string{
				`{"type":"user","message":{"role":"user","content":"claude hi"}}`,
				`{"type":"assistant","message":{"role":"assistant","content":"claude final answer"}}`,
			}, "\n") + "\n",
			wantN:   2,
			wantEnd: "claude final answer",
		},
		{
			name:    "Codex",
			program: sessionbackup.ProgramCodex,
			ext:     ".jsonl",
			body: strings.Join([]string{
				`{"type":"session_meta","payload":{"id":"cx-1","cwd":"D:\\proj"}}`,
				`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"codex hi"}]}}`,
				`{"type":"response_item","payload":{"role":"assistant","content":[{"type":"output_text","text":"codex final answer"}]}}`,
			}, "\n") + "\n",
			wantN:   2,
			wantEnd: "codex final answer",
		},
		{
			name:    "OpenCode",
			program: sessionbackup.ProgramOpenCode,
			ext:     ".json",
			body:    `{"info":{"id":"oc-1"},"messages":[{"info":{"role":"user"},"parts":[{"type":"text","text":"opencode hi"}]},{"info":{"role":"assistant"},"parts":[{"type":"text","text":"opencode final answer"}]}]}`,
			wantN:   2,
			wantEnd: "opencode final answer",
		},
		{
			name:    "Grok",
			program: sessionbackup.ProgramGrok,
			ext:     ".jsonl",
			body: strings.Join([]string{
				`{"method":"session/update","params":{"update":{"sessionUpdate":"user_message","content":{"type":"text","text":"grok hi"}}}}`,
				`{"method":"session/update","params":{"update":{"sessionUpdate":"agent_message","content":{"type":"text","text":"grok final answer"}}}}`,
			}, "\n") + "\n",
			wantN:   2,
			wantEnd: "grok final answer",
		},
		{
			name:    "Antigravity",
			program: sessionbackup.ProgramAntigravity,
			ext:     ".jsonl",
			body: strings.Join([]string{
				`{"type":"SYSTEM_MESSAGE","source":"SYSTEM","text":"ignore"}`,
				`{"role":"user","text":"agy hi"}`,
				`{"role":"assistant","text":"agy final answer"}`,
			}, "\n") + "\n",
			wantN:   2,
			wantEnd: "agy final answer",
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := filepath.Join(tmp, fmt.Sprintf("prog-%d%s", i, tc.ext))
			writeTestFile(t, src, tc.body)
			sid := fmt.Sprintf("prog-sid-%d", i)
			u := &UI{
				prefsDir: filepath.Join(tmp, fmt.Sprintf("state-%d", i)),
				snap: &status.Snapshot{
					Host: "test-host",
					Sessions: []status.Session{
						{SessionID: sid, Name: tc.name + " Chat", Harness: tc.program, Live: true},
					},
				},
			}
			u.saveActionState().nowFn = func() time.Time { return time.Date(2026, 12, 26, 11, 50, i, 0, time.UTC) }
			u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{src} }

			res := u.SaveChat(sid)
			if !res.OK {
				t.Fatalf("%s SaveChat failed: %+v", tc.name, res)
			}
			sv, err := u.savedCatalogRef().Get(res.SnapshotID)
			if err != nil {
				t.Fatalf("%s catalog.Get: %v", tc.name, err)
			}
			turns, err := sessionbackup.LoadTurnsFromSnapshot(sv.SnapshotPath)
			if err != nil {
				t.Fatalf("%s LoadTurnsFromSnapshot: %v", tc.name, err)
			}
			if len(turns) != tc.wantN || turns[len(turns)-1].Text != tc.wantEnd {
				t.Fatalf("%s mismatch: got %d turns (last=%q), want %d (last=%q)", tc.name, len(turns), turns[len(turns)-1].Text, tc.wantN, tc.wantEnd)
			}
		})
	}
}

func TestW7_LongChat4MBOpenAndClosedExactMatch(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	claudeDir := filepath.Join(root, "claude")
	sidOpen := "44444444-5555-6666-7777-888888888881"
	sidClosed := "44444444-5555-6666-7777-888888888882"

	// Build a ~4 MB, 600-turn real Claude JSONL transcript.
	const numTurns = 600
	pad := strings.Repeat("A", 6500)
	buildTranscript := func(sid string) (string, string) {
		var b strings.Builder
		b.WriteString(`{"type":"custom-title","customTitle":"Long 4MB Chat","sessionId":"` + sid + `"}` + "\n")
		var lastText string
		for i := 0; i < numTurns; i++ {
			role := "user"
			typ := "user"
			if i%2 == 1 {
				role = "assistant"
				typ = "assistant"
			}
			lastText = fmt.Sprintf("Turn %d/%d final-marker-%s %s", i+1, numTurns, sid[:8], pad)
			fmt.Fprintf(&b, `{"type":"%s","cwd":"D:\\proj\\long","sessionId":"%s","message":{"role":"%s","content":"%s"}}`+"\n", typ, sid, role, lastText)
		}
		return b.String(), lastText
	}

	openBody, openLast := buildTranscript(sidOpen)
	closedBody, closedLast := buildTranscript(sidClosed)
	openPath := filepath.Join(claudeDir, "projects", "D--proj-long", sidOpen+".jsonl")
	closedPath := filepath.Join(claudeDir, "projects", "D--proj-long", sidClosed+".jsonl")
	writeTestFile(t, openPath, openBody)
	writeTestFile(t, closedPath, closedBody)

	if len(openBody) < 3*1024*1024 {
		t.Fatalf("expected >= 3 MB transcript, got %d bytes", len(openBody))
	}

	u := newRealDiskSidebarUI(t, claudeDir, filepath.Join(root, "codex"), &status.Snapshot{
		Host: "test-host",
		Sessions: []status.Session{
			{SessionID: sidOpen, Name: "Long Open Chat", Harness: "claude", Live: true, Cwd: `D:\proj\long`},
		},
	})
	origOpen := discoverOpenChatsFn
	t.Cleanup(func() { discoverOpenChatsFn = origOpen })
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }

	// 1. Open long chat (history="" on session row).
	startOpen := time.Now()
	openRes := u.SidebarSaveNow("chat:claude:" + sidOpen)
	durOpen := time.Since(startOpen)
	if !openRes.OK {
		t.Fatalf("open 4MB chat save failed: %+v", openRes)
	}
	openSV, err := u.savedCatalogRef().Get(openRes.SnapshotID)
	if err != nil {
		t.Fatalf("open catalog.Get: %v", err)
	}
	openTurns, err := sessionbackup.LoadTurnsFromSnapshot(openSV.SnapshotPath)
	if err != nil {
		t.Fatalf("open LoadTurnsFromSnapshot: %v", err)
	}
	if len(openTurns) != numTurns || openTurns[len(openTurns)-1].Text != openLast {
		t.Fatalf("open 4MB mismatch: got %d turns, want %d; lastMatch=%v", len(openTurns), numTurns, openTurns[len(openTurns)-1].Text == openLast)
	}

	// 2. Closed / disk-only long chat.
	startClosed := time.Now()
	closedRes := u.SidebarSaveNow("chat:claude:" + sidClosed)
	durClosed := time.Since(startClosed)
	if !closedRes.OK {
		t.Fatalf("closed 4MB chat save failed: %+v", closedRes)
	}
	closedSV, err := u.savedCatalogRef().Get(closedRes.SnapshotID)
	if err != nil {
		t.Fatalf("closed catalog.Get: %v", err)
	}
	closedTurns, err := sessionbackup.LoadTurnsFromSnapshot(closedSV.SnapshotPath)
	if err != nil {
		t.Fatalf("closed LoadTurnsFromSnapshot: %v", err)
	}
	if len(closedTurns) != numTurns || closedTurns[len(closedTurns)-1].Text != closedLast {
		t.Fatalf("closed 4MB mismatch: got %d turns, want %d; lastMatch=%v", len(closedTurns), numTurns, closedTurns[len(closedTurns)-1].Text == closedLast)
	}

	t.Logf("4MB_METRICS src_bytes=%d turns=%d open_saved_bytes=%d open_ms=%d closed_saved_bytes=%d closed_ms=%d",
		len(openBody), numTurns, openRes.SizeBytes, durOpen.Milliseconds(), closedRes.SizeBytes, durClosed.Milliseconds())
}
