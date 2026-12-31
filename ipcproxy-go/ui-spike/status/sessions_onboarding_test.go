package status

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestIsMirrorCwd(t *testing.T) {
	cases := []struct {
		cwd  string
		want bool
	}{
		{"/a4sx-ipc-mirror/laptop-agy", true},
		{"/a4sx-ipc-mirror", true},
		{`\a4sx-ipc-mirror\laptop-agy`, true},
		{`C:\a4sx-ipc-mirror\winpc-agy`, true},
		{"/A4SX-IPC-MIRROR/Peer-One", true},
		{"  /a4sx-ipc-mirror/bob  ", true},
		{`C:\Users\alice\projects\acmeco`, false},
		{"/home/alice/a4sx-ipc-mirror-backup", false},
		{"/home/alice/my-a4sx-ipc-mirror", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isMirrorCwd(tc.cwd); got != tc.want {
			t.Errorf("isMirrorCwd(%q) = %v, want %v", tc.cwd, got, tc.want)
		}
	}
}

func TestSessionsInDirFiltersMirrorEntries(t *testing.T) {
	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid > 0 }
	t.Cleanup(func() { procAliveFn = origAlive })

	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()

	// Write synthetic a4sx IPC mirror records (POSIX, Windows, drive-prefixed, mixed-case)
	// plus one real local unattached Claude Code session.
	writeJSONFile(t, filepath.Join(claudeDir, "1001.json"), map[string]any{
		"pid": 1001, "sessionId": "mirror-posix-1", "cwd": "/a4sx-ipc-mirror/laptop-agy",
		"name": "laptop-agy", "entrypoint": "claude",
	})
	writeJSONFile(t, filepath.Join(claudeDir, "1002.json"), map[string]any{
		"pid": 1002, "sessionId": "mirror-win-2", "cwd": `\a4sx-ipc-mirror\winpc-agy`,
		"name": "winpc-agy", "entrypoint": "claude",
	})
	writeJSONFile(t, filepath.Join(claudeDir, "1003.json"), map[string]any{
		"pid": 1003, "sessionId": "mirror-drive-3", "cwd": `C:\a4sx-ipc-mirror\peer-3`,
		"name": "peer-3", "entrypoint": "claude",
	})
	writeJSONFile(t, filepath.Join(claudeDir, "1004.json"), map[string]any{
		"pid": 1004, "sessionId": "mirror-case-4", "cwd": "/A4SX-IPC-MIRROR/Peer-4",
		"name": "peer-4", "entrypoint": "claude",
	})
	writeJSONFile(t, filepath.Join(claudeDir, "2001.json"), map[string]any{
		"pid": 2001, "sessionId": "real-local-acmeco", "cwd": `C:\Users\alice\projects\acmeco`,
		"name": "acmeco", "entrypoint": "claude",
	})

	rows := SessionsInDir(a4sxDir, claudeDir)
	if len(rows) != 1 {
		t.Fatalf("expected exactly 1 real local session, got %d: %+v", len(rows), rows)
	}
	if rows[0].SessionID != "real-local-acmeco" || rows[0].Cwd != `C:\Users\alice\projects\acmeco` {
		t.Fatalf("unexpected session row: %+v", rows[0])
	}

	view := DiscoverOpenChatsInDir(a4sxDir, claudeDir)
	foundReal := false
	for _, ch := range view.Chats {
		if ch.SessionID == "real-local-acmeco" {
			foundReal = true
		}
		if isMirrorCwd(ch.Folder) || ch.SessionID == "mirror-posix-1" || ch.SessionID == "mirror-win-2" ||
			ch.SessionID == "mirror-drive-3" || ch.SessionID == "mirror-case-4" {
			t.Fatalf("mirror session leaked into DiscoverOpenChatsInDir: %+v", ch)
		}
	}
	if !foundReal {
		t.Fatalf("real local session missing from DiscoverOpenChatsInDir: %+v", view.Chats)
	}
}

func TestSessionsInDirsDiscoversNoWorkspaceLiveAntigravityConversation(t *testing.T) {
	origAlive := procAliveFn
	origNow := agyBrainNowFn
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	procAliveFn = func(pid int, wantStart string) bool { return pid > 0 }
	agyBrainNowFn = func() time.Time { return now }
	t.Cleanup(func() {
		procAliveFn = origAlive
		agyBrainNowFn = origNow
	})

	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	brainDir := t.TempDir()

	liveNoWsID := "11111111-2222-3333-4444-555555555555"
	attachedID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	hookRegNoWsID := "22222222-3333-4444-5555-666666666666"
	transcriptLiveID := "33333333-4444-5555-6666-777777777777"
	staleID := "99999999-8888-7777-6666-555555555555"

	// 1. Live no-workspace Antigravity conversation (dir mtime 5m ago).
	liveDir := filepath.Join(brainDir, liveNoWsID)
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t5 := now.Add(-5 * time.Minute)
	_ = os.Chtimes(liveDir, t5, t5)

	// 2. Already-attached Antigravity conversation (present in bindings.json + brainDir).
	attDir := filepath.Join(brainDir, attachedID)
	if err := os.MkdirAll(attDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(attDir, t5, t5)

	// 3. Hook-registered live no-workspace Antigravity conversation (in sessions.json with empty cwd & empty harness).
	hookDir := filepath.Join(brainDir, hookRegNoWsID)
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(hookDir, t5, t5)

	// 4. Older brain dir whose transcript.jsonl was updated 2m ago (still live!).
	trDir := filepath.Join(brainDir, transcriptLiveID)
	trLogDir := filepath.Join(trDir, ".system_generated", "logs")
	if err := os.MkdirAll(trLogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trFile := filepath.Join(trLogDir, "transcript.jsonl")
	if err := os.WriteFile(trFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tOld := now.Add(-2 * time.Hour)
	t2 := now.Add(-2 * time.Minute)
	_ = os.Chtimes(trDir, tOld, tOld)
	_ = os.Chtimes(trFile, t2, t2)

	// 5. Stale conversation (2h ago) -> must be ignored.
	staleDir := filepath.Join(brainDir, staleID)
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(staleDir, tOld, tOld)

	// 6. Non-UUID scratch directory -> must be ignored.
	if err := os.MkdirAll(filepath.Join(brainDir, "scratch-not-uuid"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 7. Symlinked UUID directory -> must be ignored (no symlink following).
	symTarget := t.TempDir()
	symUUID := "44444444-5555-6666-7777-888888888888"
	symCreated := true
	if err := os.Symlink(symTarget, filepath.Join(brainDir, symUUID)); err != nil {
		if runtime.GOOS == "windows" {
			symCreated = false
			t.Logf("symlink creation unavailable on this Windows host (skipping symlink sub-case): %v", err)
		} else {
			t.Fatalf("symlink: %v", err)
		}
	}

	// Seed bindings.json for attachedID and sessions.json for hookRegNoWsID.
	writeJSONFile(t, filepath.Join(a4sxDir, "attach", "bindings.json"), map[string]any{
		"sessions": map[string]any{
			attachedID: map[string]any{
				"cell":        "laptop-agy",
				"instance_id": "ins_laptop_agy",
				"mesh_name":   "dev-mesh",
				"harness":     "agy-attach",
				"seq":         10,
			},
		},
	})
	writeJSONFile(t, filepath.Join(a4sxDir, "attach", "sessions.json"), map[string]any{
		"regs": []any{
			map[string]any{
				"host_pid":   4242,
				"proc_start": "12345",
				"session_id": hookRegNoWsID,
				"seq":        11,
				"cwd":        "",
				"at":         "2026-12-25T11:55:00Z",
			},
		},
	})

	rows := SessionsInDirs(a4sxDir, claudeDir, brainDir)
	byID := map[string]Session{}
	counts := map[string]int{}
	for _, r := range rows {
		byID[r.SessionID] = r
		counts[r.SessionID]++
	}

	// No duplicates for any session ID.
	for sid, n := range counts {
		if n != 1 {
			t.Fatalf("duplicate session %s: count=%d", sid, n)
		}
	}

	// liveNoWsID and transcriptLiveID must be discovered as live unattached Antigravity sessions.
	for _, sid := range []string{liveNoWsID, transcriptLiveID} {
		s, ok := byID[sid]
		if !ok {
			t.Fatalf("expected live no-workspace Antigravity session %s in %+v", sid, rows)
		}
		if !s.Live || s.Cell != "" || s.Harness != "agy-attach" || s.Entrypoint != "agy-attach" || s.Cwd != "" {
			t.Fatalf("unexpected discovered Antigravity session %s: %+v", sid, s)
		}
	}

	// hookRegNoWsID must be enriched to agy-attach and not duplicated.
	if s, ok := byID[hookRegNoWsID]; !ok || !s.Live || s.Cell != "" || s.Harness != "agy-attach" {
		t.Fatalf("unexpected hook-registered Antigravity session: ok=%v s=%+v", ok, s)
	}

	// attachedID must remain attached (not duplicated as unattached).
	if s, ok := byID[attachedID]; !ok || s.Cell != "laptop-agy" {
		t.Fatalf("unexpected attached session: ok=%v s=%+v", ok, s)
	}

	// Stale, non-UUID, and symlinked entries must NOT appear.
	badEntries := []string{staleID, "scratch-not-uuid"}
	if symCreated {
		badEntries = append(badEntries, symUUID)
	}
	for _, bad := range badEntries {
		if _, ok := byID[bad]; ok {
			t.Fatalf("unexpected entry %s in sessions: %+v", bad, byID[bad])
		}
	}

	// Verify DiscoverOpenChatsInDirs makes live no-workspace Antigravity sessions onboardable.
	view := DiscoverOpenChatsInDirs(a4sxDir, claudeDir, brainDir)
	openByID := map[string]OpenChat{}
	for _, ch := range view.Chats {
		openByID[ch.SessionID] = ch
	}
	for _, sid := range []string{liveNoWsID, transcriptLiveID, hookRegNoWsID} {
		ch, ok := openByID[sid]
		if !ok {
			t.Fatalf("expected %s in DiscoverOpenChatsInDirs, got %+v", sid, view.Chats)
		}
		if !ch.CanAttach || ch.Harness != "antigravity" || ch.Program != "Antigravity" || ch.NoteCode != AddChatNoteAgyInbox {
			t.Fatalf("expected onboardable Antigravity OpenChat for %s, got %+v", sid, ch)
		}
	}
	if _, ok := openByID[attachedID]; ok {
		t.Fatalf("already-attached %s must not appear in DiscoverOpenChatsInDirs", attachedID)
	}
}

// The plugin's registration of a chat names no program, and Claude Code calls itself "cli" in a terminal. The chat is one
// Claude Code chat, alone and as a cell, and not a chat of a program called "Cli" next to it.
func TestARegisteredTerminalChatIsClaudeCode(t *testing.T) {
	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid > 0 }
	t.Cleanup(func() { procAliveFn = origAlive })
	a4sxDir, claudeDir := t.TempDir(), t.TempDir()
	reg := func(pid int, sid string) map[string]any {
		writeJSONFile(t, filepath.Join(claudeDir, fmt.Sprintf("%d.json", pid)), map[string]any{
			"pid": pid, "sessionId": sid, "cwd": "/work/" + sid, "name": sid, "entrypoint": "cli"})
		return map[string]any{"host_pid": pid, "proc_start": "1", "session_id": sid, "seq": pid, "cwd": "/work/" + sid}
	}
	if err := os.MkdirAll(filepath.Join(a4sxDir, "attach"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, filepath.Join(a4sxDir, "attach", "sessions.json"), map[string]any{"v": 1, "seq": 2, "regs": []any{reg(11, "alone"), reg(12, "cell")}})
	writeJSONFile(t, filepath.Join(a4sxDir, "attach", "bindings.json"), map[string]any{"v": 1, "sessions": map[string]any{
		"cell": map[string]any{"cell": "work", "instance_id": "ins_1", "cc_entrypoint": "cli"}}})
	rows := SessionsInDir(a4sxDir, claudeDir)
	if len(rows) != 2 {
		t.Fatalf("%d rows, want 2: %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.Harness != "claude-code" {
			t.Errorf("%s: program %q", r.SessionID, r.Harness)
		}
	}
}
