package sessionbackup

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestG1ChatScanner_OversizedLineSkippedCleanly(t *testing.T) {
	home := t.TempDir()
	mod := time.Date(2026, 12, 24, 18, 12, 0, 0, time.UTC)

	// Build a JSONL file whose first line is > 1 MiB (exceeds maxJSONLLineBytes)
	// followed by valid records carrying cwd, parentSessionId, and a real title.
	huge := `{"type":"meta","blob":"` + strings.Repeat("x", maxJSONLLineBytes+4096) + `"}`
	valid := strings.Join([]string{
		`{"type":"summary","sessionId":"sess-oversized-01","parentSessionId":"parent-01","cwd":"C:\\Users\\alice\\website","summary":"Fix header alignment"}`,
		`{"type":"user","sessionId":"sess-oversized-01","message":{"role":"user","content":"Hello"}}`,
	}, "\n")
	raw := []byte(huge + "\n" + valid + "\n")

	ch := parseClaudeChatHead(raw, scanCandidate{
		path:       filepath.Join(home, "sess-oversized-01.jsonl"),
		mtime:      mod,
		size:       int64(len(raw)),
		encodedCwd: "c-users-alice-website",
		sessionID:  "sess-oversized-01",
	})
	if ch.Title != "Fix header alignment" {
		t.Fatalf("expected title from record after oversized line, got %q", ch.Title)
	}
	if ch.FolderName != "website" {
		t.Fatalf("expected FolderName 'website', got %q", ch.FolderName)
	}
	if ch.ParentID != "parent-01" {
		t.Fatalf("expected ParentID 'parent-01', got %q", ch.ParentID)
	}
}

func TestG1ChatScanner_LowercaseSingleDashWindowsSlug(t *testing.T) {
	got := decodeClaudeProjectSlug("c-users-jane-videos-bildschirmaufzeichnungen")
	want := `C:\users\jane\videos\bildschirmaufzeichnungen`
	if got != want {
		t.Fatalf("decodeClaudeProjectSlug lowercase single-dash = %q, want %q", got, want)
	}
	if name := folderNameFromPath(got); name != "bildschirmaufzeichnungen" {
		t.Fatalf("folderNameFromPath = %q, want %q", name, "bildschirmaufzeichnungen")
	}

	gotDouble := decodeClaudeProjectSlug("C--Users-alice-myrepo")
	wantDouble := `C:\Users\alice\myrepo`
	if gotDouble != wantDouble {
		t.Fatalf("decodeClaudeProjectSlug double-dash = %q, want %q", gotDouble, wantDouble)
	}
}

func TestG1ChatScanner_BareUUIDBecomesDateFallback(t *testing.T) {
	ts := time.Date(2026, 12, 24, 18, 12, 0, 0, time.UTC)
	uuid := "c55eb0f8-9fb3-4a2b-8d1e-123456789abc"
	if !IsUUIDLike(uuid) {
		t.Fatalf("expected IsUUIDLike(%q) == true", uuid)
	}
	if !IsUUIDLike("rollout-2026-12-24T18-12-00-" + uuid) {
		t.Fatalf("expected rollout UUID to be detected as UUID-like")
	}
	raw := []byte(`{"type":"session_meta","payload":{"id":"` + uuid + `","cwd":""}}` + "\n")
	ch := parseCodexChatHead(raw, scanCandidate{
		path:      "rollout-2026-12-24T18-12-00-" + uuid + ".jsonl",
		mtime:     ts,
		size:      int64(len(raw)),
		sessionID: "rollout-2026-12-24T18-12-00-" + uuid,
	}, nil)
	want := "Chat of 24 Dec, 18:12"
	if ch.Title != want {
		t.Fatalf("expected %q, got %q", want, ch.Title)
	}
}

func TestG1ChatScanner_DetectsGuardianReviewAutomatic(t *testing.T) {
	ts := time.Date(2026, 12, 25, 9, 30, 0, 0, time.UTC)
	raw := []byte(strings.Join([]string{
		`{"type":"session_meta","payload":{"id":"codex-guard-01","cwd":"C:\\Users\\alice\\recordings","source":{"subagent":"guardian_review"}}}`,
		`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"Guardian review"}]}}`,
	}, "\n") + "\n")

	ch := parseCodexChatHead(raw, scanCandidate{
		path:      "rollout-guard.jsonl",
		mtime:     ts,
		size:      int64(len(raw)),
		sessionID: "codex-guard-01",
	}, nil)
	if !ch.IsAutomatic {
		t.Fatalf("expected IsAutomatic=true for Guardian review chat")
	}
	if ch.AutoLabel != "Guardian review" {
		t.Fatalf("expected AutoLabel='Guardian review', got %q", ch.AutoLabel)
	}
}

func TestG1ChatScanner_SkipsCodexBoilerplateBeforeRealUserTurn(t *testing.T) {
	ts := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	raw := []byte(strings.Join([]string{
		`{"type":"session_meta","payload":{"id":"codex-bp-01","cwd":"C:\\Users\\alice\\notes"}}`,
		`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"<environment_context>os=windows</environment_context>"}]}}`,
		`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"<permissions instructions>read only</permissions instructions>"}]}}`,
		`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"# AGENTS.md instructions here"}]}}`,
		`{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"Sort old invoices"}]}}`,
	}, "\n") + "\n")

	ch := parseCodexChatHead(raw, scanCandidate{
		path:      "rollout-bp.jsonl",
		mtime:     ts,
		size:      int64(len(raw)),
		sessionID: "codex-bp-01",
	}, nil)
	if ch.Title != "Sort old invoices" {
		t.Fatalf("expected real user turn after boilerplate, got %q", ch.Title)
	}
}

func TestG1ChatScanner_DefaultMaxChatsIs5000(t *testing.T) {
	if defaultScanMaxChats != 5000 {
		t.Fatalf("expected defaultScanMaxChats == 5000, got %d", defaultScanMaxChats)
	}

	home := t.TempDir()
	proj := filepath.Join(home, ".claude", "projects", "-home-alice-scale")
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	const count = 540
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("sess-%04d", i)
		p := filepath.Join(proj, id+".jsonl")
		writeTestFile(t, p, fmt.Sprintf(`{"type":"summary","sessionId":"%s","cwd":"/home/alice/scale","summary":"Chat %04d"}`+"\n", id, i), base.Add(time.Duration(i)*time.Second))
	}

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:      makeIsolatedEnv(map[string]string{"HOME": home}),
		Programs: []string{ProgramClaudeCode},
	})
	if err != nil {
		t.Fatalf("ScanLocalChats failed: %v", err)
	}
	if len(chats) != count {
		t.Fatalf("expected all %d chats without 500 truncation, got %d", count, len(chats))
	}
}

func TestG1ChatScanner_TitlePriorityAllFiveScanners(t *testing.T) {
	ts := time.Date(2026, 12, 26, 14, 25, 0, 0, time.UTC)
	uuid := "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ef"
	wantFallback := "Chat of 26 Dec, 14:25"

	cases := []struct {
		name     string
		parse    func(raw []byte) SidebarChat
		explicit string
		firstMsg string
		empty    string
	}{
		{
			name: "claude-code",
			parse: func(raw []byte) SidebarChat {
				return parseClaudeChatHead(raw, scanCandidate{path: "chat.jsonl", mtime: ts, sessionID: uuid})
			},
			explicit: `{"type":"custom-title","customTitle":"Release plan"}` + "\n" + `{"type":"user","message":{"role":"user","content":"Help me write release notes"}}` + "\n",
			firstMsg: `{"type":"user","message":{"role":"user","content":"Help me write release notes"}}` + "\n",
			empty:    `{"type":"session_meta","sessionId":"` + uuid + `"}` + "\n",
		},
		{
			name: "codex",
			parse: func(raw []byte) SidebarChat {
				return parseCodexChatHead(raw, scanCandidate{path: "rollout-2026-12-26T14-25-00-" + uuid + ".jsonl", mtime: ts, sessionID: uuid}, nil)
			},
			explicit: `{"type":"session_meta","payload":{"id":"` + uuid + `","cwd":"C:\\work"}}` + "\n" + `{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"Help me write release notes"}]}}` + "\n",
			firstMsg: `{"type":"session_meta","payload":{"id":"` + uuid + `","cwd":"C:\\work"}}` + "\n" + `{"type":"response_item","payload":{"role":"user","content":[{"type":"input_text","text":"Help me write release notes"}]}}` + "\n",
			empty:    `{"type":"session_meta","payload":{"id":"` + uuid + `","cwd":"C:\\work"}}` + "\n",
		},
		{
			name: "opencode",
			parse: func(raw []byte) SidebarChat {
				return parseOpenCodeChatHead(raw, scanCandidate{path: "sess.json", mtime: ts, sessionID: uuid})
			},
			explicit: `{"info":{"id":"` + uuid + `","title":"Release plan"},"messages":[{"role":"user","text":"Help me write release notes"}]}`,
			firstMsg: `{"info":{"id":"` + uuid + `"},"messages":[{"role":"user","text":"Help me write release notes"}]}`,
			empty:    `{"info":{"id":"` + uuid + `"},"messages":[]}`,
		},
		{
			name: "grok",
			parse: func(raw []byte) SidebarChat {
				return parseGrokChatHead(raw, scanCandidate{path: "updates.jsonl", mtime: ts, sessionID: uuid})
			},
			explicit: `{"type":"session_header","title":"Release plan"}` + "\n" + `{"role":"user","content":"Help me write release notes"}` + "\n",
			firstMsg: `{"role":"user","content":"Help me write release notes"}` + "\n",
			empty:    `{"type":"session_header","session_id":"` + uuid + `"}` + "\n",
		},
		{
			name: "antigravity-transcript",
			parse: func(raw []byte) SidebarChat {
				return parseAntigravityTranscriptJSONL(raw, scanCandidate{path: "transcript.jsonl", mtime: ts, sessionID: uuid})
			},
			explicit: `{"title":"Release plan"}` + "\n" + `{"role":"user","content":"Help me write release notes"}` + "\n",
			firstMsg: `{"role":"user","content":"Help me write release notes"}` + "\n",
			empty:    `{"type":"meta"}` + "\n",
		},
		{
			name: "antigravity-session-json",
			parse: func(raw []byte) SidebarChat {
				return parseAntigravitySessionJSON(raw, scanCandidate{path: "session.json", mtime: ts, sessionID: uuid})
			},
			explicit: `{"session_id":"` + uuid + `","title":"Release plan","turns":[{"role":"user","text":"Help me write release notes"}]}`,
			firstMsg: `{"session_id":"` + uuid + `","turns":[{"role":"user","text":"Help me write release notes"}]}`,
			empty:    `{"session_id":"` + uuid + `","turns":[]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "codex" {
				// Codex explicit title comes from session_index.jsonl thread_name.
				gotExplicit := parseCodexChatHead(
					[]byte(tc.explicit),
					scanCandidate{path: "rollout-2026-12-26T14-25-00-" + uuid + ".jsonl", mtime: ts, sessionID: uuid},
					map[string]string{strings.ToLower(uuid): "Release plan"},
				)
				if gotExplicit.Title != "Release plan" {
					t.Fatalf("explicit title: got %q, want %q", gotExplicit.Title, "Release plan")
				}
			} else {
				gotExplicit := tc.parse([]byte(tc.explicit))
				if gotExplicit.Title != "Release plan" {
					t.Fatalf("explicit title: got %q, want %q", gotExplicit.Title, "Release plan")
				}
			}

			gotMsg := tc.parse([]byte(tc.firstMsg))
			if gotMsg.Title != "Help me write release notes" {
				t.Fatalf("first user msg fallback: got %q, want %q", gotMsg.Title, "Help me write release notes")
			}

			gotEmpty := tc.parse([]byte(tc.empty))
			if gotEmpty.Title != wantFallback {
				t.Fatalf("date fallback: got %q, want %q", gotEmpty.Title, wantFallback)
			}
		})
	}
}

func TestH0b_ChatScanner_StripsUTF8BOM(t *testing.T) {
	ts := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	bom := "\xEF\xBB\xBF"

	jsonl := bom + strings.Join([]string{
		`{"type":"summary","sessionId":"sess-bom-01","cwd":"C:\\Users\\alice\\website","summary":"BOM line one title"}`,
		`{"type":"user","sessionId":"sess-bom-01","message":{"role":"user","content":"Hello"}}`,
	}, "\n") + "\n"
	ch := parseClaudeChatHead([]byte(jsonl), scanCandidate{
		path:      "sess-bom-01.jsonl",
		mtime:     ts,
		size:      int64(len(jsonl)),
		sessionID: "sess-bom-01",
	})
	if ch.Title != "BOM line one title" {
		t.Fatalf("JSONL with UTF-8 BOM: got title %q, want %q", ch.Title, "BOM line one title")
	}

	oc := bom + `{"info":{"id":"oc-bom-01","title":"OpenCode BOM title","directory":"C:\\Users\\alice\\cli"},"messages":[]}`
	och := parseOpenCodeChatHead([]byte(oc), scanCandidate{
		path:      "oc-bom-01.json",
		mtime:     ts,
		size:      int64(len(oc)),
		sessionID: "oc-bom-01",
	})
	if och.Title != "OpenCode BOM title" {
		t.Fatalf("OpenCode JSON with UTF-8 BOM: got title %q, want %q", och.Title, "OpenCode BOM title")
	}
}

func TestT4_CursorChatScanner_G1RulesAndWorkspace(t *testing.T) {
	home := t.TempDir()
	appData := t.TempDir()
	ts := time.Date(2026, 12, 27, 9, 15, 0, 0, time.UTC)
	bom := "\xEF\xBB\xBF"
	uuid := "b2c3d4e5-f6a7-4b8c-9d0e-1234567890ab"

	// 1. Cursor agent transcript JSONL with BOM, oversized line, and explicit title.
	transcriptPath := filepath.Join(home, ".cursor", "projects", "c-users-alice-webapp", "agent-transcripts", uuid, uuid+".jsonl")
	huge := `{"type":"meta","blob":"` + strings.Repeat("x", maxJSONLLineBytes+2048) + `"}`
	transcriptBody := bom + huge + "\n" + strings.Join([]string{
		`{"title":"Polish login modal","cwd":"C:\\Users\\alice\\webapp"}`,
		`{"role":"user","content":"Make the login modal cleaner"}`,
	}, "\n") + "\n"
	writeTestFile(t, transcriptPath, transcriptBody, ts)

	// 2. Cursor chat JSON with no explicit title -> falls back to first user message.
	chatJSONPath := filepath.Join(home, ".cursor", "chats", "chat-first-msg.json")
	chatJSONBody := bom + `{"id":"chat-first-msg","workspace":"file:///C:/Users/alice/api","messages":[{"role":"user","text":"Fix rate limiter headers"}]}`
	writeTestFile(t, chatJSONPath, chatJSONBody, ts.Add(-1*time.Minute))

	// 3. Cursor empty transcript with bare UUID -> falls back to "Chat of <D Mon, HH:MM>".
	emptyPath := filepath.Join(home, ".cursor", "agent-transcripts", uuid+".jsonl")
	writeTestFile(t, emptyPath, `{"type":"meta"}`+"\n", ts.Add(-2*time.Minute))

	// 4. Cursor workspaceStorage/workspace.json (reads folder metadata, skips forbidden state.vscdb).
	wsDir := filepath.Join(appData, "Cursor", "User", "workspaceStorage", "hash1234")
	writeTestFile(t, filepath.Join(wsDir, "workspace.json"), bom+`{"folder":"file:///C:/Users/alice/cursor-demo"}`, ts.Add(-3*time.Minute))
	writeTestFile(t, filepath.Join(wsDir, "state.vscdb"), "SQLite format 3", ts.Add(-3*time.Minute))

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:      makeIsolatedEnv(map[string]string{"HOME": home, "APPDATA": appData}),
		Programs: []string{ProgramCursor},
	})
	if err != nil {
		t.Fatalf("ScanLocalChats(Cursor) failed: %v", err)
	}
	// workspace.json is a folder descriptor (not a chat) and state.vscdb is forbidden,
	// so only the 3 real transcript/chat files should be returned.
	if len(chats) != 3 {
		t.Fatalf("expected 3 Cursor chat entries (never workspace.json or state.vscdb), got %d: %+v", len(chats), chats)
	}

	byPath := make(map[string]SidebarChat, len(chats))
	for _, ch := range chats {
		if ch.Program != ProgramCursor {
			t.Fatalf("expected Program=%q, got %q", ProgramCursor, ch.Program)
		}
		base := strings.ToLower(filepath.Base(ch.HistoryPath))
		if base == "workspace.json" {
			t.Fatalf("workspace.json must not be returned as a chat row: %s", ch.HistoryPath)
		}
		if strings.HasSuffix(base, ".vscdb") {
			t.Fatalf("scanner must never read forbidden sqlite file: %s", ch.HistoryPath)
		}
		byPath[filepath.Clean(ch.HistoryPath)] = ch
	}

	c1 := byPath[filepath.Clean(transcriptPath)]
	if c1.Title != "Polish login modal" || c1.FolderName != "webapp" {
		t.Fatalf("transcript entry = %+v, want title 'Polish login modal' folder 'webapp'", c1)
	}
	c2 := byPath[filepath.Clean(chatJSONPath)]
	if c2.Title != "Fix rate limiter headers" || c2.FolderName != "api" {
		t.Fatalf("chat json entry = %+v, want title 'Fix rate limiter headers' folder 'api'", c2)
	}
	c3 := byPath[filepath.Clean(emptyPath)]
	wantFallback := "Chat of 27 Dec, 09:13"
	if c3.Title != wantFallback {
		t.Fatalf("empty UUID fallback title = %q, want %q", c3.Title, wantFallback)
	}
}

func TestT4_CursorReadOnlyAndWalkLimits(t *testing.T) {
	// 05(a): Cursor must NOT be in SupportedPrograms and NormalizeProgram must reject it.
	for _, p := range SupportedPrograms {
		if p == ProgramCursor {
			t.Fatalf("SupportedPrograms must NOT contain read-only ProgramCursor")
		}
	}
	if _, err := NormalizeProgram("Cursor"); err == nil {
		t.Fatalf("NormalizeProgram(\"Cursor\") must fail to keep Cursor read-only")
	}
	if norm, err := NormalizeScanProgram("Cursor"); err != nil || norm != ProgramCursor {
		t.Fatalf("NormalizeScanProgram(\"Cursor\") = (%q, %v), want (%q, nil)", norm, err, ProgramCursor)
	}

	// 05(c): Cursor walk enforces depth limit (maxCodexWalkDepth) and visited-file limit.
	home := t.TempDir()
	ts := time.Date(2026, 12, 27, 9, 20, 0, 0, time.UTC)
	root := filepath.Join(home, ".cursor", "agent-transcripts")
	shallow := filepath.Join(root, "shallow.jsonl")
	writeTestFile(t, shallow, `{"title":"Shallow chat","cwd":"C:\\repo"}`+"\n", ts)

	deepDir := root
	for i := 0; i < maxCodexWalkDepth+2; i++ {
		deepDir = filepath.Join(deepDir, "d")
	}
	deep := filepath.Join(deepDir, "deep.jsonl")
	writeTestFile(t, deep, `{"title":"Too deep chat","cwd":"C:\\repo"}`+"\n", ts)

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:      makeIsolatedEnv(map[string]string{"HOME": home}),
		Programs: []string{ProgramCursor},
	})
	if err != nil {
		t.Fatalf("ScanLocalChats(Cursor) depth test failed: %v", err)
	}
	if len(chats) != 1 || filepath.Clean(chats[0].HistoryPath) != filepath.Clean(shallow) {
		t.Fatalf("expected only shallow chat within depth limit, got %+v", chats)
	}
}

func TestG1ChatScanner_AntigravityFiltersToTopLevelAnnotations(t *testing.T) {
	home := t.TempDir()
	agRoot := filepath.Join(home, ".gemini", "antigravity")
	brainDir := filepath.Join(agRoot, "brain")
	annDir := filepath.Join(agRoot, "annotations")
	ts := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// Create 10 brain directories, but only 2 have matching annotations/<id>.pbtxt.
	topIDs := map[string]bool{"chat-top-01": true, "chat-top-02": true}
	for i := 1; i <= 10; i++ {
		var id string
		if i <= 2 {
			id = fmt.Sprintf("chat-top-%02d", i)
			writeTestFile(t, filepath.Join(annDir, id+".pbtxt"), fmt.Sprintf("title: \"Top chat %d\"\n", i), ts)
		} else {
			id = fmt.Sprintf("subagent-%02d", i-2)
		}
		logPath := filepath.Join(brainDir, id, ".system_generated", "logs", "transcript.jsonl")
		writeTestFile(t, logPath, fmt.Sprintf(`{"role":"user","content":"Hello from %s"}`+"\n", id), ts.Add(time.Duration(i)*time.Second))
	}

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:                 makeIsolatedEnv(map[string]string{"HOME": home}),
		AntigravityBrainDir: brainDir,
		AntigravityRoots:    []string{filepath.Join(home, "no-restored")},
		Programs:            []string{ProgramAntigravity},
	})
	if err != nil {
		t.Fatalf("ScanLocalChats(Antigravity) failed: %v", err)
	}
	if len(chats) != 2 {
		t.Fatalf("expected only 2 top-level chats matching annotations/*.pbtxt, got %d: %+v", len(chats), chats)
	}
	for _, ch := range chats {
		if !topIDs[ch.ID] {
			t.Fatalf("unexpected subagent/unannotated chat returned: %+v", ch)
		}
	}
}
