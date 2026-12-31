package sessionbackup

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path, content string, modTime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if !modTime.IsZero() {
		if err := os.Chtimes(path, modTime, modTime); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}
}

func makeIsolatedEnv(vals map[string]string) func(string) string {
	return func(k string) string {
		return vals[k]
	}
}

func TestScanLocalChats_AllFivePrograms(t *testing.T) {
	home := t.TempDir()
	baseTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// 1. Claude Code: two chats (parent + child with summary & slug fallback)
	claudeParent := filepath.Join(home, ".claude", "projects", "-home-alice-agent-mdx", "claude-parent-01.jsonl")
	writeTestFile(t, claudeParent, strings.Join([]string{
		`{"type":"user","isMeta":true,"sessionId":"claude-parent-01","cwd":"/home/alice/agent-mdx","message":{"role":"user","content":"<local-command-caveat>ignore me</local-command-caveat>"}}`,
		`{"type":"user","sessionId":"claude-parent-01","cwd":"/home/alice/agent-mdx","message":{"role":"user","content":"Refactor the sidebar scanner"}}`,
		`{"type":"assistant","sessionId":"claude-parent-01","cwd":"/home/alice/agent-mdx","message":{"role":"assistant","content":"Sure!"}}`,
	}, "\n")+"\n", baseTime.Add(5*time.Minute))

	claudeChild := filepath.Join(home, ".claude", "projects", "C--Users-alice-myrepo", "claude-child-02.jsonl")
	writeTestFile(t, claudeChild, strings.Join([]string{
		`{"type":"summary","sessionId":"claude-child-02","parentSessionId":"claude-parent-01","summary":"Fix Windows path decoding"}`,
		`{"type":"user","sessionId":"claude-child-02","message":{"role":"user","content":"Ignored because summary wins"}}`,
	}, "\n")+"\n", baseTime.Add(4*time.Minute))

	// 2. Codex: nested rollout with boilerplate + real user turn + parent linkage
	codexRollout := filepath.Join(home, ".codex", "sessions", "2026", "12", "26", "rollout-2026-12-26T10-00-00-codex-01.jsonl")
	writeTestFile(t, codexRollout, strings.Join([]string{
		`{"timestamp":"2026-12-26T10:00:00Z","type":"session_meta","payload":{"id":"codex-01","cwd":"/home/alice/payments","forked_from_id":"codex-root-00"}}`,
		`{"timestamp":"2026-12-26T10:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"<environment_context>cwd=/home/alice/payments</environment_context>"}]}}`,
		`{"timestamp":"2026-12-26T10:00:02Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Audit webhook idempotency"}]}}`,
	}, "\n")+"\n", baseTime.Add(3*time.Minute))

	// Codex fallback to session_index.jsonl thread_name when no user turn is present
	writeTestFile(t, filepath.Join(home, ".codex", "session_index.jsonl"),
		`{"id":"codex-02","thread_name":"Indexed Codex Thread","updated_at":"2026-12-26T10:02:00Z"}`+"\n",
		baseTime.Add(2*time.Minute))
	codexRollout2 := filepath.Join(home, ".codex", "sessions", "2026", "12", "26", "rollout-2026-12-26T10-02-00-codex-02.jsonl")
	writeTestFile(t, codexRollout2,
		`{"timestamp":"2026-12-26T10:02:00Z","type":"session_meta","payload":{"id":"codex-02","cwd":"C:\\Users\\alice\\billing"}}`+"\n",
		baseTime.Add(2*time.Minute))

	// 3. OpenCode: <XDG_DATA_HOME>/opencode/imports/*.json
	ocExport := filepath.Join(home, ".local", "share", "opencode", "imports", "oc-sess-01.json")
	writeTestFile(t, ocExport, `{
  "info": {
    "id": "oc-sess-01",
    "title": "Build OpenCode plugin",
    "directory": "/home/alice/oc-app",
    "parentID": "oc-root-00"
  },
  "messages": [
    {"info":{"role":"user"},"parts":[{"type":"text","text":"First prompt"}]}
  ]
}`, baseTime.Add(1*time.Minute))

	// 4. Grok: <GROK_HOME>/sessions/<url-encoded-cwd>/<sessionID>/updates.jsonl
	grokEncoded := strings.ReplaceAll(url.PathEscape(`C:\Users\alice\grok-proj`), ":", "%3A")
	grokUpdates := filepath.Join(home, ".grok", "sessions", grokEncoded, "grok-sess-01", "updates.jsonl")
	writeTestFile(t, grokUpdates, strings.Join([]string{
		`{"type":"session_header","session_id":"grok-sess-01","created_at":"2026-12-26T10:00:00Z"}`,
		`{"type":"message","role":"user","content":"Tune inference latency"}`,
	}, "\n")+"\n", baseTime)

	// 5. Antigravity: safe brain transcript + safe restored handoff
	agyTranscript := filepath.Join(home, ".gemini", "antigravity", "brain", "agy-conv-01", ".system_generated", "logs", "transcript.jsonl")
	writeTestFile(t, agyTranscript, strings.Join([]string{
		`{"type":"user","role":"user","cwd":"/home/alice/agy-lab","content":"Design unified sidebar"}`,
		`{"type":"assistant","role":"assistant","content":"On it!"}`,
	}, "\n")+"\n", baseTime.Add(-1*time.Minute))

	agyRestored := filepath.Join(home, ".local", "state", "a4sx", "restored-antigravity", "agy-restored-02", "session.json")
	writeTestFile(t, agyRestored, `{
  "session_id": "agy-restored-02",
  "title": "Restored Antigravity Chat",
  "work_dir": "C:\\Users\\alice\\agy-win",
  "turns": [{"role":"user","text":"Continue work"}]
}`, baseTime.Add(-2*time.Minute))

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env: makeIsolatedEnv(map[string]string{
			"HOME": home,
		}),
	})
	if err != nil {
		t.Fatalf("ScanLocalChats failed: %v", err)
	}
	if len(chats) != 8 {
		t.Fatalf("expected 8 chats across all 5 programs, got %d: %+v", len(chats), chats)
	}

	// Verify newest-first ordering.
	for i := 1; i < len(chats); i++ {
		if chats[i].UpdatedAt.After(chats[i-1].UpdatedAt) {
			t.Fatalf("chats not sorted newest-first at index %d: %v > %v", i, chats[i].UpdatedAt, chats[i-1].UpdatedAt)
		}
	}

	byID := make(map[string]SidebarChat, len(chats))
	for _, ch := range chats {
		byID[ch.ID] = ch
		if ch.SizeBytes <= 0 {
			t.Errorf("chat %s has non-positive SizeBytes: %d", ch.ID, ch.SizeBytes)
		}
		if ch.HistoryPath == "" {
			t.Errorf("chat %s has empty HistoryPath", ch.ID)
		}
		if ch.IsCell || ch.CellName != "" || ch.HasUnread {
			t.Errorf("raw local chat %s should have zero cell/unread flags: %+v", ch.ID, ch)
		}
	}

	// Verify Claude parent.
	c1 := byID["claude-parent-01"]
	if c1.Program != ProgramClaudeCode || c1.Title != "Refactor the sidebar scanner" || c1.FolderPath != "/home/alice/agent-mdx" || c1.FolderName != "agent-mdx" {
		t.Errorf("unexpected claude-parent-01: %+v", c1)
	}

	// Verify Claude child (summary + decoded Windows slug + parent linkage).
	c2 := byID["claude-child-02"]
	if c2.Program != ProgramClaudeCode || c2.Title != "Fix Windows path decoding" || c2.ParentID != "claude-parent-01" || c2.FolderPath != `C:\Users\alice\myrepo` || c2.FolderName != "myrepo" {
		t.Errorf("unexpected claude-child-02: %+v", c2)
	}

	// Verify Codex 1.
	x1 := byID["codex-01"]
	if x1.Program != ProgramCodex || x1.Title != "Audit webhook idempotency" || x1.FolderPath != "/home/alice/payments" || x1.FolderName != "payments" || x1.ParentID != "codex-root-00" {
		t.Errorf("unexpected codex-01: %+v", x1)
	}

	// Verify Codex 2 (index title fallback + Windows cwd).
	x2 := byID["codex-02"]
	if x2.Program != ProgramCodex || x2.Title != "Indexed Codex Thread" || x2.FolderPath != `C:\Users\alice\billing` || x2.FolderName != "billing" {
		t.Errorf("unexpected codex-02: %+v", x2)
	}

	// Verify OpenCode.
	oc := byID["oc-sess-01"]
	if oc.Program != ProgramOpenCode || oc.Title != "Build OpenCode plugin" || oc.FolderPath != "/home/alice/oc-app" || oc.FolderName != "oc-app" || oc.ParentID != "oc-root-00" {
		t.Errorf("unexpected oc-sess-01: %+v", oc)
	}

	// Verify Grok (URL-decoded Windows cwd fallback).
	gr := byID["grok-sess-01"]
	if gr.Program != ProgramGrok || gr.Title != "Tune inference latency" || gr.FolderPath != `C:\Users\alice\grok-proj` || gr.FolderName != "grok-proj" {
		t.Errorf("unexpected grok-sess-01: %+v", gr)
	}

	// Verify Antigravity transcript + restored handoff.
	a1 := byID["agy-conv-01"]
	if a1.Program != ProgramAntigravity || a1.Title != "Design unified sidebar" || a1.FolderPath != "/home/alice/agy-lab" || a1.FolderName != "agy-lab" {
		t.Errorf("unexpected agy-conv-01: %+v", a1)
	}
	a2 := byID["agy-restored-02"]
	if a2.Program != ProgramAntigravity || a2.Title != "Restored Antigravity Chat" || a2.FolderPath != `C:\Users\alice\agy-win` || a2.FolderName != "agy-win" {
		t.Errorf("unexpected agy-restored-02: %+v", a2)
	}
}

func TestScanLocalChats_RefusesSymlinksSecretsSQLiteAndSidecars(t *testing.T) {
	home := t.TempDir()
	now := time.Now().UTC()

	// External secret file outside all program dirs (symlink target).
	outsideSecret := filepath.Join(t.TempDir(), "outside.jsonl")
	writeTestFile(t, outsideSecret, `{"type":"user","message":{"role":"user","content":"LEAKED_OUTSIDE"}}`+"\n", now)

	// 1. Claude: secret-named file, symlinked file, and symlinked project directory.
	claudeProj := filepath.Join(home, ".claude", "projects", "-home-alice-safe")
	writeTestFile(t, filepath.Join(claudeProj, "credentials.jsonl"), `{"type":"user","message":{"role":"user","content":"SECRET_CREDS"}}`+"\n", now)
	writeTestFile(t, filepath.Join(claudeProj, "auth_token.jsonl"), `{"type":"user","message":{"role":"user","content":"SECRET_TOKEN"}}`+"\n", now)
	if err := os.Symlink(outsideSecret, filepath.Join(claudeProj, "sym-chat.jsonl")); err != nil {
		t.Logf("skipping file symlink creation on this platform: %v", err)
	}
	outsideDir := t.TempDir()
	writeTestFile(t, filepath.Join(outsideDir, "escaped.jsonl"), `{"type":"user","message":{"role":"user","content":"ESCAPED_DIR"}}`+"\n", now)
	if err := os.Symlink(outsideDir, filepath.Join(home, ".claude", "projects", "-symlinked-dir")); err != nil {
		t.Logf("skipping dir symlink creation on this platform: %v", err)
	}

	// 2. OpenCode: SQLite DB files MUST NEVER be opened or returned.
	ocRoot := filepath.Join(home, ".local", "share", "opencode")
	writeTestFile(t, filepath.Join(ocRoot, "opencode.db"), "SQLite format 3\x00", now)
	writeTestFile(t, filepath.Join(ocRoot, "opencode.db-wal"), "wal-data", now)
	writeTestFile(t, filepath.Join(ocRoot, "opencode.db-shm"), "shm-data", now)
	writeTestFile(t, filepath.Join(ocRoot, "imports", "opencode.db"), "SQLite format 3\x00", now)
	writeTestFile(t, filepath.Join(ocRoot, "imports", "backup.sqlite3"), "SQLite format 3\x00", now)
	writeTestFile(t, filepath.Join(ocRoot, "imports", "credentials.json"), `{"info":{"id":"bad","title":"BAD"}}`, now)

	// 3. Grok: raw sidecars MUST NEVER be returned (chat_history.jsonl, system_prompt.txt, active_sessions.json).
	grokSess := filepath.Join(home, ".grok", "sessions", "%2Fhome%2Falice%2Fproj", "grok-sidecar-only")
	writeTestFile(t, filepath.Join(grokSess, "chat_history.jsonl"), `{"role":"user","content":"SIDECAR_LEAK"}`+"\n", now)
	writeTestFile(t, filepath.Join(grokSess, "system_prompt.txt"), "SYSTEM_PROMPT_LEAK", now)
	writeTestFile(t, filepath.Join(home, ".grok", "active_sessions.json"), `{"active":[]}`, now)

	// 4. Antigravity: protected config/keys/credentials MUST NEVER be scanned.
	agyBase := filepath.Join(home, ".gemini", "antigravity")
	writeTestFile(t, filepath.Join(agyBase, "config.json"), `{"secret":"nope"}`, now)
	writeTestFile(t, filepath.Join(agyBase, "keys", "mesh-join.key"), "key-data", now)
	writeTestFile(t, filepath.Join(agyBase, "brain", "credentials", ".system_generated", "logs", "transcript.jsonl"), `{"role":"user","content":"SECRET_DIR"}`+"\n", now)
	writeTestFile(t, filepath.Join(agyBase, "brain", "sess-only-config", "config.json"), `{"secret":"nope"}`, now)

	// 5. Codex: non-rollout files and secret dirs MUST NEVER be scanned.
	writeTestFile(t, filepath.Join(home, ".codex", "sessions", "2026", "auth.json"), `{"token":"nope"}`, now)
	writeTestFile(t, filepath.Join(home, ".codex", "sessions", "keys", "rollout-secret.jsonl"), `{"type":"session_meta","payload":{"id":"bad"}}`+"\n", now)

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env: makeIsolatedEnv(map[string]string{"HOME": home}),
	})
	if err != nil {
		t.Fatalf("ScanLocalChats failed: %v", err)
	}
	if len(chats) != 0 {
		t.Fatalf("expected 0 chats when only symlinks/secrets/SQLite/sidecars exist, got %d: %+v", len(chats), chats)
	}
}

func TestScanLocalChats_BoundedReadOnLargeOpenCodeAndJSONL(t *testing.T) {
	home := t.TempDir()
	now := time.Now().UTC()

	// Large (> 1 MiB) OpenCode JSON export: streaming decoder must still extract info within 32 KiB.
	bigPayload := strings.Repeat("A", 128*1024)
	ocPath := filepath.Join(home, ".local", "share", "opencode", "imports", "big-oc.json")
	var ocBuilder strings.Builder
	ocBuilder.WriteString(`{"info":{"id":"big-oc","title":"Huge OpenCode Session","directory":"/home/alice/big"},"messages":[`)
	for i := 0; i < 10; i++ {
		if i > 0 {
			ocBuilder.WriteByte(',')
		}
		fmt.Fprintf(&ocBuilder, `{"info":{"role":"assistant"},"parts":[{"type":"text","text":"%s"}]}`, bigPayload)
	}
	ocBuilder.WriteString(`]}`)
	writeTestFile(t, ocPath, ocBuilder.String(), now)

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:                 makeIsolatedEnv(map[string]string{"HOME": home}),
		MaxReadBytesPerFile: 16 * 1024,
	})
	if err != nil {
		t.Fatalf("ScanLocalChats failed: %v", err)
	}
	if len(chats) != 1 {
		t.Fatalf("expected 1 chat, got %d", len(chats))
	}
	if chats[0].ID != "big-oc" || chats[0].Title != "Huge OpenCode Session" || chats[0].FolderName != "big" {
		t.Fatalf("unexpected bounded OpenCode parse result: %+v", chats[0])
	}
	if chats[0].SizeBytes < 1024*1024 {
		t.Fatalf("expected full file SizeBytes >= 1 MiB, got %d", chats[0].SizeBytes)
	}
}

func TestScanLocalChats_CrossOSPathHelpers(t *testing.T) {
	folderCases := []struct {
		in   string
		want string
	}{
		{"/home/alice/agent-mdx", "agent-mdx"},
		{"/home/alice/agent-mdx/", "agent-mdx"},
		{`C:\Users\alice\agent-mdx`, "agent-mdx"},
		{`C:\Users\alice\agent-mdx\`, "agent-mdx"},
		{"C:/Users/alice/agent-mdx/", "agent-mdx"},
		{"/", "/"},
		{`C:\`, "C:"},
		{"c:/", "C:"},
		{"", ""},
	}
	for _, tc := range folderCases {
		if got := folderNameFromPath(tc.in); got != tc.want {
			t.Errorf("folderNameFromPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	slugCases := []struct {
		in   string
		want string
	}{
		{"-home-alice-repo", "/home/alice/repo"},
		{"C--Users-alice-repo", `C:\Users\alice\repo`},
		{"-", "/"},
		{"C--", `C:\`},
		{"", ""},
	}
	for _, tc := range slugCases {
		if got := decodeClaudeProjectSlug(tc.in); got != tc.want {
			t.Errorf("decodeClaudeProjectSlug(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestScanLocalChats_ProgramFilterAndMaxChats(t *testing.T) {
	home := t.TempDir()
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 5; i++ {
		p := filepath.Join(home, ".claude", "projects", "-home-alice-p", fmt.Sprintf("c-%02d.jsonl", i))
		writeTestFile(t, p, fmt.Sprintf(`{"type":"user","sessionId":"c-%02d","cwd":"/home/alice/p","message":{"role":"user","content":"Chat %d"}}`+"\n", i, i), base.Add(time.Duration(i)*time.Minute))
	}
	writeTestFile(t, filepath.Join(home, ".codex", "sessions", "2026", "rollout-x1.jsonl"),
		`{"type":"session_meta","payload":{"id":"x1","cwd":"/home/alice/p"}}`+"\n", base.Add(10*time.Minute))

	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:      makeIsolatedEnv(map[string]string{"HOME": home}),
		Programs: []string{"claude-code"},
		MaxChats: 2,
	})
	if err != nil {
		t.Fatalf("ScanLocalChats failed: %v", err)
	}
	if len(chats) != 2 {
		t.Fatalf("expected 2 chats, got %d", len(chats))
	}
	if chats[0].ID != "c-04" || chats[1].ID != "c-03" {
		t.Fatalf("expected newest 2 Claude chats (c-04, c-03), got (%s, %s)", chats[0].ID, chats[1].ID)
	}

	if _, err := ScanLocalChats(ScanLocalChatsOptions{
		Env:      makeIsolatedEnv(map[string]string{"HOME": home}),
		Programs: []string{"not-a-real-program"},
	}); err == nil {
		t.Fatalf("expected error for unsupported program filter")
	}
}

func TestScanLocalChats_Performance250Chats(t *testing.T) {
	home := t.TempDir()
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// Create 250 chats (50 per program) across all 5 programs.
	for i := 0; i < 50; i++ {
		mt := base.Add(time.Duration(i) * time.Second)
		writeTestFile(t,
			filepath.Join(home, ".claude", "projects", "-home-alice-bench", fmt.Sprintf("cl-%03d.jsonl", i)),
			fmt.Sprintf(`{"type":"user","sessionId":"cl-%03d","cwd":"/home/alice/bench","message":{"role":"user","content":"Claude bench %d"}}`+"\n", i, i),
			mt,
		)
		writeTestFile(t,
			filepath.Join(home, ".codex", "sessions", "2026", "12", "26", fmt.Sprintf("rollout-2026-12-26-cx-%03d.jsonl", i)),
			fmt.Sprintf(`{"type":"session_meta","payload":{"id":"cx-%03d","cwd":"/home/alice/bench"}}`+"\n"+`{"type":"event_msg","payload":{"type":"user_message","message":"Codex bench %d"}}`+"\n", i, i),
			mt,
		)
		writeTestFile(t,
			filepath.Join(home, ".local", "share", "opencode", "imports", fmt.Sprintf("oc-%03d.json", i)),
			fmt.Sprintf(`{"info":{"id":"oc-%03d","title":"OpenCode bench %d","directory":"/home/alice/bench"},"messages":[]}`, i, i),
			mt,
		)
		writeTestFile(t,
			filepath.Join(home, ".grok", "sessions", "%2Fhome%2Falice%2Fbench", fmt.Sprintf("gk-%03d", i), "updates.jsonl"),
			fmt.Sprintf(`{"type":"session_header","session_id":"gk-%03d","cwd":"/home/alice/bench"}`+"\n"+`{"type":"message","role":"user","content":"Grok bench %d"}`+"\n", i, i),
			mt,
		)
		writeTestFile(t,
			filepath.Join(home, ".gemini", "antigravity", "brain", fmt.Sprintf("ag-%03d", i), ".system_generated", "logs", "transcript.jsonl"),
			fmt.Sprintf(`{"type":"user","role":"user","cwd":"/home/alice/bench","content":"Antigravity bench %d"}`+"\n", i),
			mt,
		)
	}

	start := time.Now()
	chats, err := ScanLocalChats(ScanLocalChatsOptions{
		Env: makeIsolatedEnv(map[string]string{"HOME": home}),
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ScanLocalChats failed: %v", err)
	}
	if len(chats) != 250 {
		t.Fatalf("expected 250 chats, got %d", len(chats))
	}
	t.Logf("scanned 250 chats across all 5 programs in %v", elapsed)
}
