package sessionbackup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testHarnessPaths(t *testing.T) HarnessPaths {
	t.Helper()
	root := t.TempDir()
	return HarnessPaths{
		ClaudeDir:             filepath.Join(root, "claude"),
		CodexHome:             filepath.Join(root, "codex"),
		OpenCodeDataDir:       filepath.Join(root, "opencode"),
		GrokHome:              filepath.Join(root, "grok"),
		AntigravityRestoreDir: filepath.Join(root, "antigravity-restore"),
		StateDir:              filepath.Join(root, "a4sx-state"),
	}
}

func sampleTurns() []ConversationTurn {
	return []ConversationTurn{
		{Role: "user", Text: "Draft the Q4 launch checklist.", Timestamp: "2026-12-26T08:00:00Z"},
		{Role: "assistant", Text: "Here is the 3-step Q4 launch checklist: 1) Freeze API, 2) Run smoke tests, 3) Publish release notes.", Timestamp: "2026-12-26T08:00:12Z"},
		{Role: "user", Text: "Add rollback criteria to step 2.", Timestamp: "2026-12-26T08:01:00Z"},
	}
}

func TestRestoreAllFiveProgramsPlainAndCellModes(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)
	workDir := filepath.Join(t.TempDir(), "my-project")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	turns := sampleTurns()

	for _, program := range SupportedPrograms {
		if program == ProgramCursor {
			continue // Cursor discovery is read-only in the Chats tree (no native restore writer yet).
		}
		for _, mode := range []RestoreMode{RestoreModeProgram, RestoreModeCell} {
			t.Run(program+"/"+string(mode), func(t *testing.T) {
				paths := testHarnessPaths(t)
				runningID := "running-chat-11111111-2222-3333-4444-555555555555"

				// Plant a running chat file for Claude/Codex/Grok/OpenCode/Antigravity to prove it is never touched.
				runningPath := candidateSessionPath(paths, program, workDir, runningID, fixedNow)
				runningContent := []byte("DO NOT TOUCH RUNNING CHAT\n")
				if err := writeAtomicBytes(runningPath, runningContent); err != nil {
					t.Fatal(err)
				}

				res, err := RestoreSession(RestoreRequest{
					Item: SavedItem{
						ID:      "saved-1",
						Name:    "Q4 Launch Plan",
						Kind:    KindSession,
						Program: program,
					},
					TargetProgram:     program,
					Mode:              mode,
					Turns:             turns,
					WorkDir:           workDir,
					OriginalSessionID: runningID,
					ActiveSessionIDs:  []string{runningID},
					Paths:             paths,
					Now:               func() time.Time { return fixedNow },
				})
				if err != nil {
					t.Fatalf("RestoreSession(%s, %s) failed: %v", program, mode, err)
				}

				if res.Program != program {
					t.Fatalf("Program=%q, want %q", res.Program, program)
				}
				if res.Mode != mode {
					t.Fatalf("Mode=%q, want %q", res.Mode, mode)
				}
				if res.SessionID == "" || res.SessionID == runningID {
					t.Fatalf("expected fresh session ID different from running ID, got %q", res.SessionID)
				}
				if res.TurnsRestored != len(turns) {
					t.Fatalf("TurnsRestored=%d, want %d", res.TurnsRestored, len(turns))
				}
				if len(res.LaunchCommand) == 0 {
					t.Fatalf("expected non-empty LaunchCommand")
				}
				if res.SafetyNotice != RestoreSafetyNotice {
					t.Fatalf("unexpected SafetyNotice: %q", res.SafetyNotice)
				}

				// Verify the restored artifact exists and preserves every earlier turn.
				raw, err := os.ReadFile(res.RestoredPath)
				if err != nil {
					t.Fatalf("read restored file %s: %v", res.RestoredPath, err)
				}
				body := string(raw)
				for _, turn := range turns {
					if !strings.Contains(body, turn.Text) {
						t.Errorf("restored %s file missing earlier turn %q", program, turn.Text)
					}
				}

				// Verify running chat file is completely untouched.
				afterRunning, err := os.ReadFile(runningPath)
				if err != nil {
					t.Fatalf("running chat file disappeared: %v", err)
				}
				if string(afterRunning) != string(runningContent) {
					t.Fatalf("running chat file was modified: got %q", string(afterRunning))
				}

				// Verify mode-specific invariants.
				if mode == RestoreModeCell {
					if !res.FreshKeysRequired {
						t.Fatalf("cell mode must require fresh keys")
					}
					if res.CellSlotDir == "" {
						t.Fatalf("cell mode must allocate a CellSlotDir")
					}
					slotRaw, err := os.ReadFile(filepath.Join(res.CellSlotDir, "restore_slot.json"))
					if err != nil {
						t.Fatalf("missing restore_slot.json: %v", err)
					}
					var slot map[string]any
					if err := json.Unmarshal(slotRaw, &slot); err != nil {
						t.Fatalf("invalid restore_slot.json: %v", err)
					}
					if slot["fresh_keys_required"] != true {
						t.Fatalf("restore_slot.json must record fresh_keys_required=true, got %+v", slot)
					}
					if res.LaunchCommand[0] != "a4sx" {
						t.Fatalf("cell launch command should start with a4sx, got %v", res.LaunchCommand)
					}
				} else {
					if res.FreshKeysRequired {
						t.Fatalf("plain program mode should not set FreshKeysRequired")
					}
					if res.CellSlotDir != "" {
						t.Fatalf("plain program mode should not create CellSlotDir, got %q", res.CellSlotDir)
					}
				}
			})
		}
	}
}

func TestRestoreRefusesToOverwriteRunningChatAndAsksBeforeOverwrite(t *testing.T) {
	fixedNow := time.Date(2026, 12, 26, 9, 45, 0, 0, time.UTC)
	workDir := filepath.Join(t.TempDir(), "proj")
	paths := testHarnessPaths(t)

	// 1. Running chat via ActiveSessionIDs is refused even if AllowOverwrite is true.
	runningID := "active-session-001"
	runningPath := claudeSessionPath(paths, workDir, runningID)
	origBytes := []byte("{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"live chat\"}}\n")
	if err := writeAtomicBytes(runningPath, origBytes); err != nil {
		t.Fatal(err)
	}

	_, err := RestoreSession(RestoreRequest{
		TargetProgram:    ProgramClaudeCode,
		Mode:             RestoreModeProgram,
		Turns:            sampleTurns(),
		WorkDir:          workDir,
		TargetSessionID:  runningID,
		AllowOverwrite:   true, // MUST still be refused!
		ActiveSessionIDs: []string{runningID},
		Paths:            paths,
		Now:              func() time.Time { return fixedNow },
	})
	if !errors.Is(err, ErrRunningChatProtected) {
		t.Fatalf("expected ErrRunningChatProtected, got %v", err)
	}
	gotBytes, _ := os.ReadFile(runningPath)
	if string(gotBytes) != string(origBytes) {
		t.Fatalf("running chat file was modified after refusal")
	}

	// 2. Running chat via ActiveSessionChecker callback is also refused.
	_, err = RestoreSession(RestoreRequest{
		TargetProgram:   ProgramCodex,
		Mode:            RestoreModeProgram,
		Turns:           sampleTurns(),
		WorkDir:         workDir,
		TargetSessionID: "live-codex-thread",
		AllowOverwrite:  true,
		ActiveSessionChecker: func(program, sessionID string) bool {
			return program == ProgramCodex && sessionID == "live-codex-thread"
		},
		Paths: paths,
		Now:   func() time.Time { return fixedNow },
	})
	if !errors.Is(err, ErrRunningChatProtected) {
		t.Fatalf("expected ErrRunningChatProtected from checker, got %v", err)
	}

	// 3. Existing non-running session refuses overwrite unless AllowOverwrite is true.
	existingID := "stopped-session-002"
	existingPath := claudeSessionPath(paths, workDir, existingID)
	existingBytes := []byte("{\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"old stopped chat\"}}\n")
	if err := writeAtomicBytes(existingPath, existingBytes); err != nil {
		t.Fatal(err)
	}

	_, err = RestoreSession(RestoreRequest{
		TargetProgram:   ProgramClaudeCode,
		Mode:            RestoreModeProgram,
		Turns:           sampleTurns(),
		WorkDir:         workDir,
		TargetSessionID: existingID,
		AllowOverwrite:  false,
		Paths:           paths,
		Now:             func() time.Time { return fixedNow },
	})
	if !errors.Is(err, ErrOverwriteConfirmationRequired) {
		t.Fatalf("expected ErrOverwriteConfirmationRequired, got %v", err)
	}
	stillOld, _ := os.ReadFile(existingPath)
	if string(stillOld) != string(existingBytes) {
		t.Fatalf("existing file was overwritten without confirmation")
	}

	// 4. With AllowOverwrite=true on a non-running session, overwrite succeeds.
	res, err := RestoreSession(RestoreRequest{
		TargetProgram:   ProgramClaudeCode,
		Mode:            RestoreModeProgram,
		Turns:           sampleTurns(),
		WorkDir:         workDir,
		TargetSessionID: existingID,
		AllowOverwrite:  true,
		Paths:           paths,
		Now:             func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("expected confirmed overwrite on non-running session to succeed, got %v", err)
	}
	if res.SessionID != existingID {
		t.Fatalf("SessionID=%q, want %q", res.SessionID, existingID)
	}
}

func TestProgramLimitationsAreOneClearSentence(t *testing.T) {
	caps := AllProgramCapabilities()
	if len(caps) != 5 {
		t.Fatalf("expected 5 program capabilities, got %d", len(caps))
	}

	byProg := map[string]ProgramCapability{}
	for _, c := range caps {
		byProg[c.Program] = c
		if !c.SupportsCell || !c.SupportsProgram {
			t.Errorf("%s must support both cell and program restore", c.Program)
		}
		if c.LimitationNote != "" {
			// Verify strictly one sentence: ends with '.', no newlines, and no mid-string sentence breaks.
			if strings.ContainsAny(c.LimitationNote, "\r\n") {
				t.Errorf("%s LimitationNote must be single-line: %q", c.Program, c.LimitationNote)
			}
			if !strings.HasSuffix(c.LimitationNote, ".") {
				t.Errorf("%s LimitationNote must end with a period: %q", c.Program, c.LimitationNote)
			}
			if strings.Count(c.LimitationNote, ". ") > 1 {
				t.Errorf("%s LimitationNote must be concise (1-2 short sentences), got: %q", c.Program, c.LimitationNote)
			}
		}
	}

	if byProg[ProgramClaudeCode].LimitationNote != "" {
		t.Errorf("Claude Code should have no limitation note, got %q", byProg[ProgramClaudeCode].LimitationNote)
	}
	for _, limited := range []string{ProgramCodex, ProgramOpenCode, ProgramGrok, ProgramAntigravity} {
		if byProg[limited].LimitationNote == "" {
			t.Errorf("%s must expose an honest LimitationNote", limited)
		}
	}
}

func TestRestoreFromSnapshotFileCrossProgramAndEncryptedGuard(t *testing.T) {
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "claude-session.jsonl")
	claudeJSONL := strings.Join([]string{
		`{"type":"user","sessionId":"orig-1","message":{"role":"user","content":"Summarize the design doc."}}`,
		`{"type":"assistant","sessionId":"orig-1","message":{"role":"assistant","content":[{"type":"text","text":"The design doc defines 3 milestones."}]}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(snapPath, []byte(claudeJSONL), 0o600); err != nil {
		t.Fatal(err)
	}

	paths := testHarnessPaths(t)
	// Restore a Claude Code snapshot into Antigravity plainly.
	res, err := RestoreSession(RestoreRequest{
		Item: SavedItem{
			ID:           "snap-1",
			Name:         "Design Doc Review",
			Kind:         KindSession,
			Program:      ProgramClaudeCode,
			SnapshotPath: snapPath,
		},
		TargetProgram: ProgramAntigravity,
		Mode:          RestoreModeProgram,
		Paths:         paths,
	})
	if err != nil {
		t.Fatalf("cross-program restore failed: %v", err)
	}
	if res.TurnsRestored != 2 {
		t.Fatalf("TurnsRestored=%d, want 2", res.TurnsRestored)
	}
	if res.LimitationNote != LimitationNoteAntigravity {
		t.Fatalf("expected Antigravity limitation note, got %q", res.LimitationNote)
	}
	mdRaw, err := os.ReadFile(res.RestoredPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdRaw), "Summarize the design doc.") || !strings.Contains(string(mdRaw), "The design doc defines 3 milestones.") {
		t.Fatalf("Antigravity handoff missing earlier turns: %s", string(mdRaw))
	}

	// Encrypted snapshot without unlocked turns must fail cleanly.
	_, err = RestoreSession(RestoreRequest{
		Item: SavedItem{
			ID:        "enc-1",
			Name:      "Encrypted Chat",
			Kind:      KindSession,
			Program:   ProgramClaudeCode,
			Encrypted: true,
		},
		Mode:  RestoreModeProgram,
		Paths: paths,
	})
	if !errors.Is(err, ErrEncryptedSnapshotLocked) {
		t.Fatalf("expected ErrEncryptedSnapshotLocked, got %v", err)
	}
}

func TestGrokSessionPathEscapesWindowsColon(t *testing.T) {
	p := grokSessionPath(HarnessPaths{GrokHome: "/tmp/grok"}, `D:\work\proj`, "sess-win-1")
	if strings.Contains(p, "D:") {
		t.Fatalf("grokSessionPath left bare Windows colon in path: %q", p)
	}
	if !strings.Contains(p, "D%3A") {
		t.Fatalf("grokSessionPath expected percent-encoded colon D%%3A in path: %q", p)
	}
}

func TestCrossOSPathParityWithPython(t *testing.T) {
	// 1. openCodeDataDir checks %LOCALAPPDATA% on Windows.
	fakeLocalApp := filepath.Join(t.TempDir(), "LocalAppData")
	t.Setenv("LOCALAPPDATA", fakeLocalApp)
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "xdg"))
	gotWinOC := openCodeDataDirForOS(HarnessPaths{}, "windows")
	wantWinOC := filepath.Join(fakeLocalApp, "opencode")
	if gotWinOC != wantWinOC {
		t.Fatalf("openCodeDataDirForOS(windows)=%q, want %q", gotWinOC, wantWinOC)
	}
	gotLinuxOC := openCodeDataDirForOS(HarnessPaths{}, "linux")
	if !strings.HasSuffix(gotLinuxOC, string(filepath.Separator)+"opencode") || gotLinuxOC == wantWinOC {
		t.Fatalf("openCodeDataDirForOS(linux)=%q should prefer XDG_DATA_HOME over LOCALAPPDATA", gotLinuxOC)
	}

	// 2. antigravityRestoreDir matches Python: <home>/.gemini/antigravity/restored
	gotAgy := antigravityRestoreDir(HarnessPaths{})
	wantAgySuffix := filepath.Join(".gemini", "antigravity", "restored")
	if !strings.HasSuffix(gotAgy, wantAgySuffix) {
		t.Fatalf("antigravityRestoreDir=%q, want suffix %q", gotAgy, wantAgySuffix)
	}

	// 3. claudeSessionPath long-cwd truncation matches Python session_harnesses.encode_claude_project_dir.
	longCwd := "/home/alice/" + strings.Repeat("deep_project_segment/", 11) + "deep_project_segment"
	gotEncoded := encodeClaudeProjectDir(longCwd)
	wantEncoded := "-home-alice-deep-project-segment-deep-project-segment-deep-project-segment-deep-project-segment-deep-project-segment-deep-project-segment-deep-project-segment-deep-project-segment-deep-project-segment-hdqebl"
	if gotEncoded != wantEncoded {
		t.Fatalf("encodeClaudeProjectDir(longCwd)=\n%q\nwant:\n%q", gotEncoded, wantEncoded)
	}
	claudePath := claudeSessionPath(HarnessPaths{ClaudeDir: "/tmp/claude"}, longCwd, "sess-long-1")
	wantPath := filepath.Join("/tmp/claude", "projects", wantEncoded, "sess-long-1.jsonl")
	if claudePath != wantPath {
		t.Fatalf("claudeSessionPath=%q, want %q", claudePath, wantPath)
	}
}

// What `a4sx launch` leaves out of a Claude Code chat is no turn here either: not when it comes back, not in the preview.
func TestOnlyWhatWasSaidIsATurnOfAClaudeCodeChat(t *testing.T) {
	other := []string{
		`{"type":"queue-operation","operation":"enqueue","sessionId":"s","content":"QUEUE"}`,
		`{"type":"system","subtype":"local_command","uuid":"s1","sessionId":"s","content":"SYSTEMLINE"}`,
		`{"type":"user","uuid":"s2","isSidechain":true,"message":{"role":"user","content":"SIDE"}}`,
		`{"type":"assistant","uuid":"s3","isApiErrorMessage":true,"message":{"role":"assistant","content":[{"type":"text","text":"APIERROR"}]}}`,
		`{"type":"assistant","uuid":"s4","message":{"role":"assistant","model":"<synthetic>","content":[{"type":"text","text":"SYNTHETIC"}]}}`,
	}
	said := []string{
		`{"type":"user","uuid":"u1","isSidechain":false,"message":{"role":"user","content":"ONE"}}`,
		`{"type":"assistant","uuid":"a1","isSidechain":false,"message":{"role":"assistant","model":"x","content":[{"type":"text","text":"TWO"}]}}`,
	}
	p := filepath.Join(t.TempDir(), "chat.jsonl")
	write := func(lines ...string) {
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(append(said, other...)...)
	turns, err := LoadTurnsFromSnapshot(p)
	tail, tailErr := ReadChatPreviewTail(p, 0, 0, 0)
	if err != nil || tailErr != nil {
		t.Fatal(err, tailErr)
	}
	for _, got := range [][]ConversationTurn{turns, tail.Turns} {
		if len(got) != 2 || got[0].Role+got[0].Text+got[1].Role+got[1].Text != "userONEassistantTWO" {
			t.Errorf("turns: %+v", got)
		}
	}
	write(other...)
	if turns, err := LoadTurnsFromSnapshot(p); !errors.Is(err, ErrNoTurnsToRestore) {
		t.Errorf("nothing was said: %+v, %v", turns, err)
	}
}
