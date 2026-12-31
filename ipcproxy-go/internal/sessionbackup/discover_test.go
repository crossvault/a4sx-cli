package sessionbackup

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestDiscoverClaudeCodeConversationFiles(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "claude-cfg")
	workDir := "/workspace/atlas-app"
	encodedCwd := claudeProjectNonAlnumRe.ReplaceAllString(workDir, "-")

	exactFile := filepath.Join(claudeDir, "projects", encodedCwd, "sess-claude-1.jsonl")
	mustWriteFile(t, exactFile, `{"type":"user","message":{"role":"user","content":"hello"}}`+"\n")

	otherProjectFile := filepath.Join(claudeDir, "projects", "-other-repo", "sess-elsewhere.jsonl")
	mustWriteFile(t, otherProjectFile, `{"type":"user","message":{"role":"user","content":"elsewhere"}}`+"\n")

	// Windows-style drive workDir encoding (C:\Users\alice\repo -> C--Users-alice-repo).
	winWorkDir := `C:\Users\alice\repo`
	winEncoded := claudeProjectNonAlnumRe.ReplaceAllString(winWorkDir, "-")
	winFile := filepath.Join(claudeDir, "projects", winEncoded, "sess-win-1.jsonl")
	mustWriteFile(t, winFile, `{"type":"user","message":{"role":"user","content":"windows turn"}}`+"\n")

	// Older and newer files in encodedCwd for blank-sessionID fallback, plus a secret file that must be ignored.
	olderFile := filepath.Join(claudeDir, "projects", encodedCwd, "aaa-older.jsonl")
	newerFile := filepath.Join(claudeDir, "projects", encodedCwd, "zzz-newer.jsonl")
	secretFile := filepath.Join(claudeDir, "projects", encodedCwd, "my-secret-token.jsonl")
	mustWriteFile(t, olderFile, `{"role":"user","text":"older"}`+"\n")
	mustWriteFile(t, newerFile, `{"role":"user","text":"newer"}`+"\n")
	mustWriteFile(t, secretFile, `{"role":"user","text":"must never be discovered"}`+"\n")

	now := time.Now()
	_ = os.Chtimes(olderFile, now.Add(-3*time.Hour), now.Add(-3*time.Hour))
	_ = os.Chtimes(exactFile, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
	_ = os.Chtimes(newerFile, now.Add(-1*time.Hour), now.Add(-1*time.Hour))
	_ = os.Chtimes(secretFile, now, now) // newest, but secret!

	env := mapEnv(map[string]string{
		"CLAUDE_CONFIG_DIR": claudeDir,
		"HOME":              filepath.Join(tmp, "home"),
	})

	// 1. Direct lookup with matching workDir.
	got := DiscoverConversationFiles(ProgramClaudeCode, "sess-claude-1", workDir, env)
	if len(got) != 1 || got[0] != exactFile {
		t.Fatalf("direct claude lookup = %v, want [%s]", got, exactFile)
	}

	// 2. Fallback scan across projects/* when workDir differs.
	got = DiscoverConversationFiles("claude-code", "sess-elsewhere", workDir, env)
	if len(got) != 1 || got[0] != otherProjectFile {
		t.Fatalf("fallback claude scan = %v, want [%s]", got, otherProjectFile)
	}

	// 3. Windows-style path encoding works cross-OS.
	got = DiscoverConversationFiles("claude", "sess-win-1", winWorkDir, env)
	if len(got) != 1 || got[0] != winFile {
		t.Fatalf("windows-cwd claude lookup = %v, want [%s]", got, winFile)
	}

	// 4. Blank sessionID returns newest non-secret .jsonl in encoded-cwd.
	got = DiscoverConversationFiles(ProgramClaudeCode, "", workDir, env)
	if len(got) != 1 || got[0] != newerFile {
		t.Fatalf("blank-session claude lookup = %v, want [%s]", got, newerFile)
	}

	// 5. Default HOME/.claude and USERPROFILE/.claude fallback when CLAUDE_CONFIG_DIR is unset.
	winHome := filepath.Join(tmp, "win-userprofile")
	homeClaudeFile := filepath.Join(winHome, ".claude", "projects", encodedCwd, "sess-home.jsonl")
	mustWriteFile(t, homeClaudeFile, `{"role":"user","text":"from userprofile"}`+"\n")
	got = DiscoverConversationFiles(ProgramClaudeCode, "sess-home", workDir, mapEnv(map[string]string{
		"USERPROFILE": winHome,
	}))
	if len(got) != 1 || got[0] != homeClaudeFile {
		t.Fatalf("USERPROFILE claude fallback = %v, want [%s]", got, homeClaudeFile)
	}
}

func TestDiscoverCodexConversationFiles(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	codexHome := filepath.Join(tmp, "codex-home")
	workDir := "/workspace/codex-proj"

	rollout1 := filepath.Join(codexHome, "sessions", "2026", "12", "26", "rollout-2026-12-26T08-00-00-sid-codex-1.jsonl")
	mustWriteFile(t, rollout1, strings.Join([]string{
		`{"timestamp":"2026-12-26T08:00:00Z","type":"session_meta","payload":{"id":"sid-codex-1","cwd":"` + workDir + `"}}`,
		`{"timestamp":"2026-12-26T08:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Check codex tests"}]}}`,
	}, "\n")+"\n")

	rollout2 := filepath.Join(codexHome, "sessions", "2026", "12", "26", "rollout-2026-12-26T08-10-00-sid-indexed.jsonl")
	mustWriteFile(t, rollout2, strings.Join([]string{
		`{"timestamp":"2026-12-26T08:10:00Z","type":"session_meta","payload":{"id":"sid-indexed","cwd":"/other/cwd"}}`,
		`{"timestamp":"2026-12-26T08:10:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"From index"}]}}`,
	}, "\n")+"\n")

	// Plant auth.json and session_index.jsonl (including a malicious traversal path entry).
	mustWriteFile(t, filepath.Join(codexHome, "auth.json"), `{"token":"DO_NOT_COPY"}`)
	mustWriteFile(t, filepath.Join(codexHome, "session_index.jsonl"), strings.Join([]string{
		`{"id":"sid-indexed","thread_name":"release-thread","updated_at":"2026-12-26T08:10:00Z"}`,
		`{"id":"sid-evil","rollout_path":"../auth.json","updated_at":"2026-12-26T08:11:00Z"}`,
	}, "\n")+"\n")

	env := mapEnv(map[string]string{"CODEX_HOME": codexHome})

	// 1. Direct rollout filename match.
	got := DiscoverConversationFiles(ProgramCodex, "sid-codex-1", workDir, env)
	if len(got) != 1 || got[0] != rollout1 {
		t.Fatalf("direct codex lookup = %v, want [%s]", got, rollout1)
	}

	// 2. Match via session_index.jsonl thread_name must NOT resolve (strictly by ID).
	got = DiscoverConversationFiles("codex-cli", "release-thread", "", env)
	if len(got) != 0 {
		t.Fatalf("codex thread_name lookup = %v, want empty", got)
	}

	// 2b. Real session ID DOES resolve.
	got = DiscoverConversationFiles("codex-cli", "sid-indexed", "", env)
	if len(got) != 1 || got[0] != rollout2 {
		t.Fatalf("codex index id lookup = %v, want [%s]", got, rollout2)
	}

	// 3. Traversal path inside session_index.jsonl must be refused.
	got = DiscoverConversationFiles(ProgramCodex, "sid-evil", "", env)
	if len(got) != 0 {
		t.Fatalf("expected traversal entry to be refused, got %v", got)
	}

	// 4. Blank sessionID matches rollout by session_meta cwd.
	got = DiscoverConversationFiles(ProgramCodex, "", workDir, env)
	if len(got) != 1 || got[0] != rollout1 {
		t.Fatalf("blank-session codex cwd lookup = %v, want [%s]", got, rollout1)
	}
}

func TestDiscoverGrokStrictlyUpdatesJSONLOnly(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	grokHome := filepath.Join(tmp, "grok-home")

	// Windows drive path escaped with %3A for ':'.
	winWorkDir := `C:\Users\alice\grok-repo`
	encWin := strings.ReplaceAll(url.PathEscape(winWorkDir), ":", "%3A")
	if !strings.Contains(encWin, "%3A") {
		t.Fatalf("expected %%3A in encoded Windows path, got %q", encWin)
	}

	sessDir := filepath.Join(grokHome, "sessions", encWin, "grok-sess-1")
	updatesFile := filepath.Join(sessDir, "updates.jsonl")
	mustWriteFile(t, updatesFile, `{"type":"message","role":"user","content":"Hello Grok"}`+"\n")
	// Plant raw sidecars that MUST NEVER be returned.
	mustWriteFile(t, filepath.Join(sessDir, "chat_history.jsonl"), `{"raw":"sidecar"}`+"\n")
	mustWriteFile(t, filepath.Join(sessDir, "system_prompt.txt"), `secret system prompt`)
	mustWriteFile(t, filepath.Join(grokHome, "sessions", "active_sessions.json"), `{}`)

	// Session with ONLY sidecars (no updates.jsonl) must return nil.
	sidecarOnlyDir := filepath.Join(grokHome, "sessions", encWin, "grok-sidecar-only")
	mustWriteFile(t, filepath.Join(sidecarOnlyDir, "chat_history.jsonl"), `{"raw":"sidecar only"}`+"\n")
	mustWriteFile(t, filepath.Join(sidecarOnlyDir, "system_prompt.txt"), `prompt`)

	env := mapEnv(map[string]string{"GROK_HOME": grokHome})

	// 1. Direct lookup returns ONLY updates.jsonl.
	got := DiscoverConversationFiles(ProgramGrok, "grok-sess-1", winWorkDir, env)
	if len(got) != 1 || got[0] != updatesFile {
		t.Fatalf("grok lookup = %v, want [%s]", got, updatesFile)
	}

	// 2. Fallback scan when workDir differs still returns ONLY updates.jsonl.
	got = DiscoverConversationFiles("grok-build", "grok-sess-1", "/different/dir", env)
	if len(got) != 1 || got[0] != updatesFile {
		t.Fatalf("grok fallback lookup = %v, want [%s]", got, updatesFile)
	}

	// 3. Sidecar-only session returns nil (NEVER chat_history.jsonl).
	got = DiscoverConversationFiles(ProgramGrok, "grok-sidecar-only", winWorkDir, env)
	if len(got) != 0 {
		t.Fatalf("expected sidecar-only grok session to return nil, got %v", got)
	}

	// 4. Blank sessionID returns newest updates.jsonl under encoded-cwd.
	got = DiscoverConversationFiles(ProgramGrok, "", winWorkDir, env)
	if len(got) != 1 || got[0] != updatesFile {
		t.Fatalf("grok blank-session lookup = %v, want [%s]", got, updatesFile)
	}
}

func TestDiscoverOpenCodeStrictlyImportsJSONRefusesSQLite(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	xdgData := filepath.Join(tmp, "xdg-data")
	ocDir := filepath.Join(xdgData, "opencode")

	// Plant opencode.db SQLite files that MUST NEVER be returned.
	mustWriteFile(t, filepath.Join(ocDir, "opencode.db"), "SQLite format 3\x00")
	mustWriteFile(t, filepath.Join(ocDir, "imports", "opencode.db"), "SQLite format 3\x00")
	mustWriteFile(t, filepath.Join(ocDir, "imports", "sess-oc-1.db"), "SQLite format 3\x00")

	exportFile := filepath.Join(ocDir, "imports", "sess-oc-1.json")
	mustWriteFile(t, exportFile, `{"info":{"id":"sess-oc-1","directory":"/work/oc"},"messages":[{"info":{"role":"user"},"parts":[{"type":"text","text":"Hi OpenCode"}]}]}`)

	env := mapEnv(map[string]string{"XDG_DATA_HOME": xdgData})

	// 1. Finds exported JSON in imports/.
	got := DiscoverConversationFiles(ProgramOpenCode, "sess-oc-1", "/work/oc", env)
	if len(got) != 1 || got[0] != exportFile {
		t.Fatalf("opencode lookup = %v, want [%s]", got, exportFile)
	}

	// 2. Refuses opencode.db even if passed as sessionID.
	got = DiscoverConversationFiles(ProgramOpenCode, "opencode.db", "", env)
	if len(got) != 0 {
		t.Fatalf("expected opencode.db to be refused, got %v", got)
	}

	// 3. Refuses missing export even when opencode.db exists.
	got = DiscoverConversationFiles(ProgramOpenCode, "sess-only-in-db", "", env)
	if len(got) != 0 {
		t.Fatalf("expected nil when only sqlite exists, got %v", got)
	}
}

func TestDiscoverAntigravitySafeTranscriptAndHandoffOnly(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdgState := filepath.Join(tmp, "xdg-state")

	// 1. Brain transcript.jsonl for bound session.
	sid1 := "11111111-2222-3333-4444-555555555555"
	trFile := filepath.Join(home, ".gemini", "antigravity", "brain", sid1, ".system_generated", "logs", "transcript.jsonl")
	mustWriteFile(t, trFile, `{"role":"user","content":"Antigravity turn 1"}`+"\n")

	// Plant protected config/key files nearby that MUST NEVER be returned.
	mustWriteFile(t, filepath.Join(home, ".agent-mdx", "keys", "cell.key"), "PRIVATE KEY")
	mustWriteFile(t, filepath.Join(home, ".agent-mdx", "config.json"), `{"secret":"nope"}`)
	mustWriteFile(t, filepath.Join(home, ".agent-mdx", "cells.json"), `{}`)
	mustWriteFile(t, filepath.Join(home, ".gemini", "antigravity", "brain", sid1, "credentials.json"), `{}`)

	// 2. Restored handoff session.json (preferred over handoff.md).
	sid2 := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	handoffJSON := filepath.Join(xdgState, "a4sx", "restored-antigravity", sid2, "session.json")
	handoffMD := filepath.Join(xdgState, "a4sx", "restored-antigravity", sid2, "handoff.md")
	mustWriteFile(t, handoffJSON, `{"turns":[{"role":"user","text":"Restored AGY turn"}]}`)
	mustWriteFile(t, handoffMD, "# Restored conversation\n")

	// 3. Handoff-only session (no session.json).
	sid3 := "ffffffff-1111-2222-3333-444444444444"
	handoffOnly := filepath.Join(home, ".agent-mdx", "restored-antigravity", sid3, "handoff.md")
	mustWriteFile(t, handoffOnly, "# Restored conversation\n")

	env := mapEnv(map[string]string{
		"HOME":           home,
		"XDG_STATE_HOME": xdgState,
	})

	if got := DiscoverConversationFiles("agy-attach", sid1, "", env); len(got) != 1 || got[0] != trFile {
		t.Fatalf("antigravity brain transcript = %v, want [%s]", got, trFile)
	}
	if got := DiscoverConversationFiles(ProgramAntigravity, sid2, "", env); len(got) != 1 || got[0] != handoffJSON {
		t.Fatalf("antigravity restored session.json = %v, want [%s]", got, handoffJSON)
	}
	if got := DiscoverConversationFiles(ProgramAntigravity, sid3, "", env); len(got) != 1 || got[0] != handoffOnly {
		t.Fatalf("antigravity restored handoff.md = %v, want [%s]", got, handoffOnly)
	}
	// Blank sessionID must return nil for Antigravity.
	if got := DiscoverConversationFiles(ProgramAntigravity, "", "", env); len(got) != 0 {
		t.Fatalf("expected nil for blank Antigravity sessionID, got %v", got)
	}
}

func TestDiscoverRefusesSecretsTraversalAndSymlinks(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "claude")
	projDir := filepath.Join(claudeDir, "projects", "-proj")

	// Plant secret-named files.
	mustWriteFile(t, filepath.Join(projDir, "credentials.jsonl"), `{"role":"user","text":"secret"}`+"\n")
	mustWriteFile(t, filepath.Join(projDir, "auth-token.jsonl"), `{"role":"user","text":"secret"}`+"\n")
	mustWriteFile(t, filepath.Join(claudeDir, "projects", "keys", "sess-in-keys.jsonl"), `{"role":"user","text":"secret"}`+"\n")

	// Plant a symlinked transcript pointing outside.
	outside := filepath.Join(tmp, "outside.jsonl")
	mustWriteFile(t, outside, `{"role":"user","text":"outside"}`+"\n")
	symlinkPath := filepath.Join(projDir, "sess-symlink.jsonl")
	symlinkCreated := os.Symlink(outside, symlinkPath) == nil

	env := mapEnv(map[string]string{"CLAUDE_CONFIG_DIR": claudeDir})

	for _, badSID := range []string{
		"../outside",
		"../../etc/passwd",
		`..\outside`,
		"a/b",
		"credentials",
		"auth-token",
		"sess-in-keys",
	} {
		if got := DiscoverConversationFiles(ProgramClaudeCode, badSID, "/proj", env); len(got) != 0 {
			t.Errorf("DiscoverConversationFiles(%q) = %v, want nil", badSID, got)
		}
	}

	if symlinkCreated && runtime.GOOS != "windows" {
		if got := DiscoverConversationFiles(ProgramClaudeCode, "sess-symlink", "/proj", env); len(got) != 0 {
			t.Errorf("expected symlinked file to be refused, got %v", got)
		}
	}
}

func TestDiscoverOpenCodeExportsAndRestoredSubdirs(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	xdgData := filepath.Join(tmp, "xdg_data")
	ocDir := filepath.Join(xdgData, "opencode")
	workDir := filepath.Join(tmp, "work", "alpha")

	// Live sqlite database must never be discovered.
	mustWriteFile(t, filepath.Join(ocDir, "opencode.db"), "SQLite format 3\x00dummy")

	exportSID := "ses_a1b2c3d4e5f6ABCDEFGHIJKLMN"
	exportFile := filepath.Join(ocDir, "exports", exportSID+".json")
	mustWriteFile(t, exportFile, `{"info":{"id":"`+exportSID+`","directory":"`+filepath.ToSlash(workDir)+`"},"messages":[]}`)

	restoredSID := "ses_112233445566ZYXWVUTSRQPONM"
	restoredFile := filepath.Join(ocDir, "restored", restoredSID+".json")
	mustWriteFile(t, restoredFile, `{"info":{"id":"`+restoredSID+`","directory":"`+filepath.ToSlash(workDir)+`"},"messages":[]}`)

	env := mapEnv(map[string]string{
		"HOME":          filepath.Join(tmp, "home"),
		"XDG_DATA_HOME": xdgData,
	})

	if got := DiscoverConversationFiles(ProgramOpenCode, exportSID, workDir, env); len(got) != 1 || got[0] != exportFile {
		t.Fatalf("opencode exports discovery = %v, want [%s]", got, exportFile)
	}
	if got := DiscoverConversationFiles(ProgramOpenCode, restoredSID, workDir, env); len(got) != 1 || got[0] != restoredFile {
		t.Fatalf("opencode restored discovery = %v, want [%s]", got, restoredFile)
	}
	if got := DiscoverConversationFiles(ProgramOpenCode, "opencode.db", workDir, env); len(got) != 0 {
		t.Fatalf("expected opencode.db to be refused, got %v", got)
	}
}
