package sessionbackup

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestT14_TwoMachine_Grok_And_Antigravity_NativeE2E simulates two completely clean,
// isolated machines (MACHINE_A and MACHINE_B, zero shared directories or env) and
// verifies real native Grok and Antigravity save -> transfer -> preview -> restore.
func TestT14_TwoMachine_Grok_And_Antigravity_NativeE2E(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 45, 0, 0, time.UTC)
	fixedNow := func() time.Time { return now }

	machineA := t.TempDir()
	machineB := t.TempDir()
	transferDir := t.TempDir()

	// Isolated MACHINE_A paths
	maHome := filepath.Join(machineA, "home")
	maGrokHome := filepath.Join(maHome, ".grok")
	maProj := filepath.Join(machineA, "proj-alpha")
	maState := filepath.Join(machineA, "state", "a4sx")
	if err := os.MkdirAll(maProj, 0o700); err != nil {
		t.Fatal(err)
	}

	// Isolated MACHINE_B paths (different home, different project folder)
	mbHome := filepath.Join(machineB, "home")
	mbGrokHome := filepath.Join(mbHome, ".grok")
	mbProj := filepath.Join(machineB, "proj-beta")
	mbState := filepath.Join(machineB, "state", "a4sx")
	mbAgyRestore := filepath.Join(mbState, "restored-antigravity")
	if err := os.MkdirAll(mbProj, 0o700); err != nil {
		t.Fatal(err)
	}

	envA := map[string]string{
		"HOME":           maHome,
		"GROK_HOME":      maGrokHome,
		"XDG_STATE_HOME": filepath.Join(machineA, "state"),
	}
	getenvA := func(k string) string { return envA[k] }

	// -------------------------------------------------------------------------
	// 1. GROK (native JSON-RPC updates.jsonl): MACHINE_A -> MACHINE_B
	// -------------------------------------------------------------------------
	grokOrigSID := "grok-orig-machine-a-001"
	encCwd := strings.ReplaceAll(url.PathEscape(maProj), ":", "%3A")
	grokDir := filepath.Join(maGrokHome, "sessions", encCwd, grokOrigSID)
	if err := os.MkdirAll(grokDir, 0o700); err != nil {
		t.Fatal(err)
	}
	grokUpdates := filepath.Join(grokDir, "updates.jsonl")
	grokLines := []string{
		`{"method":"session/update","params":{"sessionId":"grok-orig-machine-a-001","update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"Refactor retry loop. Token sk-proj-GROKLEAKTEST1234567890"}}}}`,
		`{"method":"session/update","params":{"sessionId":"grok-orig-machine-a-001","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Use exponential backoff with jitter capped at 5 attempts."}}}}`,
		`{"method":"_x.ai/session/update","params":{"sessionId":"grok-orig-machine-a-001","update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"Add idempotency keys to each retry."}}}}`,
	}
	if err := os.WriteFile(grokUpdates, []byte(strings.Join(grokLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Plant sidecar and credentials that must never be discovered or copied
	if err := os.WriteFile(filepath.Join(grokDir, "chat_history.jsonl"), []byte(`{"sidecar":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(maGrokHome, "credentials.json"), []byte(`{"api_key":"xai-SECRET1234567890123456"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Discover on MACHINE_A
	discoveredGrok := DiscoverConversationFiles(ProgramGrok, grokOrigSID, maProj, getenvA)
	if len(discoveredGrok) != 1 || discoveredGrok[0] != grokUpdates {
		t.Fatalf("Grok discovery mismatch: got %v, want [%s]", discoveredGrok, grokUpdates)
	}

	// Save on MACHINE_A (with catalog + CLI bridge)
	catA := NewCatalog(filepath.Join(maState, "saved-sessions"))
	saveGrokRes, err := SaveChatSnapshot(ChatSnapshotRequest{
		BackupRoot:        catA.SnapshotsDir(),
		Catalog:           catA,
		OwnedByMe:         true,
		ConversationFiles: discoveredGrok,
		Metadata: Metadata{
			Name:      "Grok Retry Refactor",
			Program:   ProgramGrok,
			Computer:  "MACHINE_A",
			SessionID: grokOrigSID,
			Cwd:       maProj,
		},
		NowFn: fixedNow,
	})
	if err != nil {
		t.Fatalf("SaveChatSnapshot(Grok) failed: %v", err)
	}

	// Verify Open/Inspect preview on MACHINE_A parses native Grok turns cleanly (NOT raw JSON!)
	previewGrok, err := catA.Inspect(saveGrokRes.ID)
	if err != nil {
		t.Fatalf("Inspect(Grok) failed: %v", err)
	}
	if len(previewGrok.PreviewTurns) != 3 {
		t.Fatalf("Grok preview turns: got %d (%+v), want 3", len(previewGrok.PreviewTurns), previewGrok.PreviewTurns)
	}
	if previewGrok.PreviewTurns[0].Role != "You" || previewGrok.PreviewTurns[1].Role != "Assistant" || previewGrok.PreviewTurns[2].Role != "You" {
		t.Fatalf("Grok preview roles wrong: %+v", previewGrok.PreviewTurns)
	}
	if strings.Contains(previewGrok.PreviewTurns[0].Text, "GROKLEAKTEST1234567890") {
		t.Fatalf("Grok preview leaked planted secret: %q", previewGrok.PreviewTurns[0].Text)
	}

	// Transfer ONLY the saved .a4sx-backup.json file to MACHINE_B
	cliBackupA := filepath.Join(maState, "backups", saveGrokRes.ID+".a4sx-backup.json")
	rawBackup, err := os.ReadFile(cliBackupA)
	if err != nil {
		t.Fatalf("read synced CLI backup on MACHINE_A: %v", err)
	}
	if strings.Contains(string(rawBackup), "GROKLEAKTEST1234567890") {
		t.Fatalf("transferred Grok backup leaked planted secret")
	}
	grokTransferFile := filepath.Join(transferDir, "grok-transfer.a4sx-backup.json")
	if err := os.WriteFile(grokTransferFile, rawBackup, 0o600); err != nil {
		t.Fatal(err)
	}

	// MACHINE_B: Restore plainly in Grok
	mbPaths := HarnessPaths{
		GrokHome:              mbGrokHome,
		AntigravityRestoreDir: mbAgyRestore,
		StateDir:              mbState,
	}
	grokItemB := SavedItem{
		ID:           saveGrokRes.ID,
		Name:         "Grok Retry Refactor",
		Kind:         KindSession,
		Program:      ProgramGrok,
		ComputerName: "MACHINE_A",
		SnapshotPath: grokTransferFile,
	}
	grokPlainRes, err := RestoreSession(RestoreRequest{
		Item:              grokItemB,
		TargetProgram:     ProgramGrok,
		Mode:              RestoreModeProgram,
		WorkDir:           mbProj,
		OriginalSessionID: grokOrigSID,
		Paths:             mbPaths,
		Now:               fixedNow,
	})
	if err != nil {
		t.Fatalf("RestoreSession(Grok plain) failed: %v", err)
	}
	if grokPlainRes.SessionID == grokOrigSID || grokPlainRes.TurnsRestored != 3 {
		t.Fatalf("unexpected Grok plain result: %+v", grokPlainRes)
	}
	if grokPlainRes.LimitationNote != LimitationNoteGrok {
		t.Fatalf("Grok limitation note mismatch: got %q, want %q", grokPlainRes.LimitationNote, LimitationNoteGrok)
	}
	restoredGrokBytes, err := os.ReadFile(grokPlainRes.RestoredPath)
	if err != nil {
		t.Fatalf("read restored Grok updates.jsonl: %v", err)
	}
	restoredGrokText := string(restoredGrokBytes)
	if !strings.Contains(restoredGrokText, `"role":"assistant"`) {
		t.Fatalf("restored Grok updates.jsonl lost assistant role! content:\n%s", restoredGrokText)
	}
	if !strings.Contains(restoredGrokText, "exponential backoff") || strings.Contains(restoredGrokText, "GROKLEAKTEST1234567890") {
		t.Fatalf("restored Grok updates.jsonl content invalid:\n%s", restoredGrokText)
	}

	// MACHINE_B: Restore as a cell in Grok (fresh keys required)
	grokCellRes, err := RestoreSession(RestoreRequest{
		Item:              grokItemB,
		TargetProgram:     ProgramGrok,
		Mode:              RestoreModeCell,
		WorkDir:           mbProj,
		CellName:          "grok-worker",
		OriginalSessionID: grokOrigSID,
		Paths:             mbPaths,
		Now:               fixedNow,
	})
	if err != nil {
		t.Fatalf("RestoreSession(Grok cell) failed: %v", err)
	}
	if !grokCellRes.FreshKeysRequired || grokCellRes.CellSlotDir == "" {
		t.Fatalf("Grok cell restore missing fresh-keys slot: %+v", grokCellRes)
	}

	// -------------------------------------------------------------------------
	// 2. ANTIGRAVITY (native transcript.jsonl): MACHINE_A -> MACHINE_B
	// -------------------------------------------------------------------------
	agyOrigSID := "agy-orig-machine-a-002"
	agyLogsDir := filepath.Join(maHome, ".gemini", "antigravity", "brain", agyOrigSID, ".system_generated", "logs")
	if err := os.MkdirAll(agyLogsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agyTranscript := filepath.Join(agyLogsDir, "transcript.jsonl")
	agyLines := []string{
		`{"type":"SYSTEM_MESSAGE","source":"SYSTEM","step_index":0,"created_at":"2026-12-26T09:00:00Z","content":"Internal vendor system prompt must be skipped"}`,
		`{"type":"USER_INPUT","source":"USER_EXPLICIT","step_index":1,"created_at":"2026-12-26T09:01:00Z","content":"Plan billing migration. Invite: a4sx_invite_AGYLEAK999"}`,
		`{"type":"PLANNER_RESPONSE","source":"MODEL","step_index":2,"created_at":"2026-12-26T09:01:30Z","content":"Step 1: dual-write v2 columns. Step 2: backfill in 5k batches."}`,
		`{"type":"USER_INPUT","source":"USER_EXPLICIT","step_index":3,"created_at":"2026-12-26T09:02:00Z","content":"Add rollback trigger at 0.1% error rate."}`,
	}
	if err := os.WriteFile(agyTranscript, []byte(strings.Join(agyLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	discoveredAgy := DiscoverConversationFiles(ProgramAntigravity, agyOrigSID, maProj, getenvA)
	if len(discoveredAgy) != 1 || discoveredAgy[0] != agyTranscript {
		t.Fatalf("Antigravity discovery mismatch: got %v, want [%s]", discoveredAgy, agyTranscript)
	}

	saveAgyRes, err := SaveChatSnapshot(ChatSnapshotRequest{
		BackupRoot:        catA.SnapshotsDir(),
		Catalog:           catA,
		OwnedByMe:         true,
		ConversationFiles: discoveredAgy,
		Metadata: Metadata{
			Name:      "AGY Billing Migration",
			Program:   ProgramAntigravity,
			Computer:  "MACHINE_A",
			SessionID: agyOrigSID,
			Cwd:       maProj,
		},
		NowFn: fixedNow,
	})
	if err != nil {
		t.Fatalf("SaveChatSnapshot(Antigravity) failed: %v", err)
	}

	// Verify Open/Inspect preview skips SYSTEM_MESSAGE and labels You / Assistant properly
	previewAgy, err := catA.Inspect(saveAgyRes.ID)
	if err != nil {
		t.Fatalf("Inspect(Antigravity) failed: %v", err)
	}
	if len(previewAgy.PreviewTurns) != 3 {
		t.Fatalf("Antigravity preview turns: got %d (%+v), want 3 (SYSTEM_MESSAGE must be skipped)", len(previewAgy.PreviewTurns), previewAgy.PreviewTurns)
	}
	if previewAgy.PreviewTurns[0].Role != "You" || previewAgy.PreviewTurns[1].Role != "Assistant" || previewAgy.PreviewTurns[2].Role != "You" {
		t.Fatalf("Antigravity preview roles wrong: %+v", previewAgy.PreviewTurns)
	}

	// Transfer ONLY the saved .a4sx-backup.json to MACHINE_B
	agyBackupA := filepath.Join(maState, "backups", saveAgyRes.ID+".a4sx-backup.json")
	rawAgyBackup, err := os.ReadFile(agyBackupA)
	if err != nil {
		t.Fatalf("read synced Antigravity CLI backup on MACHINE_A: %v", err)
	}
	if strings.Contains(string(rawAgyBackup), "AGYLEAK999") {
		t.Fatalf("transferred Antigravity backup leaked planted invite code")
	}
	agyTransferFile := filepath.Join(transferDir, "agy-transfer.a4sx-backup.json")
	if err := os.WriteFile(agyTransferFile, rawAgyBackup, 0o600); err != nil {
		t.Fatal(err)
	}

	agyItemB := SavedItem{
		ID:           saveAgyRes.ID,
		Name:         "AGY Billing Migration",
		Kind:         KindSession,
		Program:      ProgramAntigravity,
		ComputerName: "MACHINE_A",
		SnapshotPath: agyTransferFile,
	}
	agyPlainRes, err := RestoreSession(RestoreRequest{
		Item:              agyItemB,
		TargetProgram:     ProgramAntigravity,
		Mode:              RestoreModeProgram,
		WorkDir:           mbProj,
		OriginalSessionID: agyOrigSID,
		Paths:             mbPaths,
		Now:               fixedNow,
	})
	if err != nil {
		t.Fatalf("RestoreSession(Antigravity plain) failed: %v", err)
	}
	if agyPlainRes.LimitationNote != LimitationNoteAntigravity {
		t.Fatalf("Antigravity limitation note mismatch: got %q", agyPlainRes.LimitationNote)
	}
	if agyPlainRes.TurnsRestored != 3 {
		t.Fatalf("Antigravity TurnsRestored: got %d, want 3", agyPlainRes.TurnsRestored)
	}
	handoffBytes, err := os.ReadFile(agyPlainRes.RestoredPath)
	if err != nil {
		t.Fatalf("read Antigravity handoff.md: %v", err)
	}
	handoffText := string(handoffBytes)
	if !strings.Contains(handoffText, "### 1. User") || !strings.Contains(handoffText, "### 2. Assistant") || !strings.Contains(handoffText, "### 3. User") {
		t.Fatalf("Antigravity handoff.md roles wrong:\n%s", handoffText)
	}
	if strings.Contains(handoffText, "Internal vendor system prompt") || strings.Contains(handoffText, "AGYLEAK999") {
		t.Fatalf("Antigravity handoff.md leaked vendor prompt or secret:\n%s", handoffText)
	}

	// Verify companion session.json has canonical lowercase roles
	metaBytes, err := os.ReadFile(filepath.Join(filepath.Dir(agyPlainRes.RestoredPath), "session.json"))
	if err != nil {
		t.Fatalf("read Antigravity session.json: %v", err)
	}
	var metaDoc struct {
		Turns []ConversationTurn `json:"turns"`
	}
	if err := json.Unmarshal(metaBytes, &metaDoc); err != nil {
		t.Fatalf("unmarshal session.json: %v", err)
	}
	if len(metaDoc.Turns) != 3 || metaDoc.Turns[1].Role != "assistant" {
		t.Fatalf("Antigravity session.json turns wrong: %+v", metaDoc.Turns)
	}

	// MACHINE_B: Restore as a cell in Antigravity
	agyCellRes, err := RestoreSession(RestoreRequest{
		Item:              agyItemB,
		TargetProgram:     ProgramAntigravity,
		Mode:              RestoreModeCell,
		WorkDir:           mbProj,
		CellName:          "agy-migrator",
		OriginalSessionID: agyOrigSID,
		Paths:             mbPaths,
		Now:               fixedNow,
	})
	if err != nil {
		t.Fatalf("RestoreSession(Antigravity cell) failed: %v", err)
	}
	if !agyCellRes.FreshKeysRequired || agyCellRes.CellSlotDir == "" {
		t.Fatalf("Antigravity cell restore missing fresh-keys slot: %+v", agyCellRes)
	}
}
