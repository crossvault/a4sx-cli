package sessionbackup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestPlantedSecretsNeverAppearInSnapshotOrLogs is the mandatory proof test:
// it plants a secret key, bearer token, sign-in cookie, and invite code across
// conversation history, metadata/rules, sibling key files, and auth blobs,
// then proves NONE of them appear anywhere in the saved snapshot files OR in any log output.
func TestPlantedSecretsNeverAppearInSnapshotOrLogs(t *testing.T) {
	t.Parallel()

	const (
		plantedPEMKey       = "MIIEowIBAAKCAQEAPLANTED_PRIVATE_KEY_MATERIAL_998877665544"
		plantedCellKey      = "a4sx_mcc_PLANTED_CELL_KEY_99887766"
		plantedBearerToken  = "PLANTED_BEARER_TOKEN_44556677"
		plantedSignInCookie = "PLANTED_SIGNIN_COOKIE_11223344"
		plantedSecureCookie = "PLANTED_SECURE_COOKIE_33445566"
		plantedRefreshBlob  = "PLANTED_REFRESH_BLOB_66778899"
		plantedInviteCode   = "a4sx_minv_PLANTED_INVITE_CODE_55667788"
		plantedInviteRaw    = "PLANTED_INVITE_RAW_99001122"
	)
	plantedSecrets := []string{
		plantedPEMKey,
		plantedCellKey,
		plantedBearerToken,
		plantedSignInCookie,
		plantedSecureCookie,
		plantedRefreshBlob,
		plantedInviteCode,
		plantedInviteRaw,
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "cell-src")
	backupRoot := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(filepath.Join(srcDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Plant a live conversation JSONL containing every secret category alongside real text.
	convPath := filepath.Join(srcDir, "conversation.jsonl")
	convLines := strings.Join([]string{
		`{"role":"user","text":"Keep this normal message intact."}`,
		fmt.Sprintf(`{"role":"assistant","text":"Authorization: Bearer %s"}`, plantedBearerToken),
		fmt.Sprintf(`{"role":"assistant","text":"Cookie: a4sx_session=%s; __Secure-auth=%s"}`, plantedSignInCookie, plantedSecureCookie),
		fmt.Sprintf(`{"role":"assistant","text":"Join with invite %s or invite_code=%s"}`, plantedInviteCode, plantedInviteRaw),
		fmt.Sprintf(`{"role":"assistant","text":"Key %s and refresh_token: \"%s\""}`, plantedCellKey, plantedRefreshBlob),
		fmt.Sprintf(`{"role":"assistant","text":"-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----"}`, plantedPEMKey),
	}, "\n") + "\n"
	if err := os.WriteFile(convPath, []byte(convLines), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant secret sibling files that must be skipped entirely.
	secretFiles := map[string]string{
		filepath.Join(srcDir, "keys", "cell.key"): "-----BEGIN PRIVATE KEY-----\n" + plantedPEMKey + "\n-----END PRIVATE KEY-----\n",
		filepath.Join(srcDir, "mesh-join.key"):    plantedCellKey,
		filepath.Join(srcDir, "binding.json"):     `{"token":"` + plantedBearerToken + `"}`,
		filepath.Join(srcDir, "credentials.json"): `{"refresh_token":"` + plantedRefreshBlob + `"}`,
		filepath.Join(srcDir, "session.cookie"):   "a4sx_session=" + plantedSignInCookie,
		filepath.Join(srcDir, "invite-code.txt"):  plantedInviteCode,
		filepath.Join(srcDir, "notes.txt"):        "Normal note. Token: Bearer " + plantedBearerToken,
	}
	for p, content := range secretFiles {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var logBuf bytes.Buffer
	logger := func(format string, args ...any) {
		fmt.Fprintf(&logBuf, format+"\n", args...)
	}

	cellRes, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:        backupRoot,
		OwnedByMe:         true,
		OwnerID:           "user-alice",
		CurrentUserID:     "user-alice",
		ConversationFiles: []string{convPath, filepath.Join(srcDir, "mesh-join.key")},
		SourceDirs:        []string{srcDir},
		Metadata: Metadata{
			Name:      "work-cell-" + plantedInviteCode,
			Program:   "Claude Code",
			Computer:  "laptop-1",
			CellName:  "work-cell",
			Mesh:      "home-mesh",
			Rules:     []string{"Be helpful", "Bearer " + plantedBearerToken, "invite_code=" + plantedInviteRaw},
			WakeMode:  "auto",
			AutoWake:  true,
			Autostart: true,
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("SaveCellSnapshot failed: %v", err)
	}

	chatRes, err := SaveChatSnapshot(ChatSnapshotRequest{
		BackupRoot:        backupRoot,
		OwnedByMe:         true,
		OwnerID:           "user-alice",
		CurrentUserID:     "user-alice",
		ConversationFiles: []string{convPath},
		InlineHistory:     []byte("Cookie: a4sx_session=" + plantedSignInCookie + "\nBearer " + plantedBearerToken + "\n"),
		Metadata: Metadata{
			Name:      "open-chat",
			Program:   "Antigravity",
			Computer:  "laptop-1",
			SessionID: "sess-123",
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("SaveChatSnapshot failed: %v", err)
	}

	// Verify EVERY file in BOTH snapshots contains zero planted secrets AND no secret filenames were copied.
	for _, snapDir := range []string{cellRes.Dir, chatRes.Dir} {
		foundNormalText := false
		err := filepath.WalkDir(snapDir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.EqualFold(d.Name(), "keys") {
					t.Errorf("secret directory %q was copied into %s", path, snapDir)
				}
				return nil
			}
			if d.Name() != "manifest.json" && IsSecretFileName(d.Name()) {
				t.Errorf("secret file %q was copied into %s", path, snapDir)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			content := string(b)
			if strings.Contains(content, "Keep this normal message intact.") {
				foundNormalText = true
			}
			for _, secret := range plantedSecrets {
				if strings.Contains(content, secret) {
					t.Errorf("PLANTED SECRET %q LEAKED into snapshot file %s", secret, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk snapshot %s: %v", snapDir, err)
		}
		if !foundNormalText {
			t.Errorf("snapshot %s did not preserve normal conversation text", snapDir)
		}
	}

	// Verify captured log output contains zero planted secrets.
	logs := logBuf.String()
	for _, secret := range plantedSecrets {
		if strings.Contains(logs, secret) {
			t.Errorf("PLANTED SECRET %q LEAKED into log output: %s", secret, logs)
		}
	}
}

// TestSaveCellSnapshotRefusesOtherPersonsCell enforces the private-only rule.
func TestSaveCellSnapshotRefusesOtherPersonsCell(t *testing.T) {
	t.Parallel()

	backupRoot := filepath.Join(t.TempDir(), "backups")

	// Case 1: OwnedByMe == false
	_, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot: backupRoot,
		OwnedByMe:  false,
		Metadata:   Metadata{Name: "teammate-cell", Program: "Claude Code"},
	})
	if !errors.Is(err, ErrNotOwned) {
		t.Fatalf("expected ErrNotOwned when OwnedByMe=false, got %v", err)
	}

	// Case 2: OwnerID differs from CurrentUserID
	_, err = SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:    backupRoot,
		OwnedByMe:     true,
		OwnerID:       "user-bob",
		CurrentUserID: "user-alice",
		Metadata:      Metadata{Name: "bob-cell", Program: "Codex"},
	})
	if !errors.Is(err, ErrNotOwned) {
		t.Fatalf("expected ErrNotOwned when OwnerID != CurrentUserID, got %v", err)
	}

	// Ensure no backup directory or files were created.
	if _, statErr := os.Stat(backupRoot); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("backupRoot should not exist after refused save, statErr=%v", statErr)
	}
}

// TestSaveCellSnapshotWhileActivelyAppending verifies that saving works while a
// simulated cell is continuously appending JSONL turns, without locking, truncating,
// or corrupting either the live file or the atomic snapshot.
func TestSaveCellSnapshotWhileActivelyAppending(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	livePath := filepath.Join(tmp, "live-cell.jsonl")
	backupRoot := filepath.Join(tmp, "backups")

	if err := os.WriteFile(livePath, []byte(`{"turn":0,"text":"initial"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const totalTurns = 200
	var writerErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f, err := os.OpenFile(livePath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			writerErr = err
			return
		}
		defer f.Close()
		for i := 1; i <= totalTurns; i++ {
			// Write in two chunks to deliberately create partial-line windows while saving.
			part1 := fmt.Sprintf(`{"turn":%d,`, i)
			part2 := fmt.Sprintf(`"text":"active turn %d"}`+"\n", i)
			if _, err := f.WriteString(part1); err != nil {
				writerErr = err
				return
			}
			time.Sleep(100 * time.Microsecond)
			if _, err := f.WriteString(part2); err != nil {
				writerErr = err
				return
			}
		}
	}()

	// Take several snapshots concurrently while the cell is writing.
	var results []SnapshotResult
	for i := 0; i < 6; i++ {
		res, err := SaveCellSnapshot(CellSnapshotRequest{
			BackupRoot:        backupRoot,
			OwnedByMe:         true,
			ConversationFiles: []string{livePath},
			Metadata: Metadata{
				Name:      "running-cell",
				Program:   "Claude Code",
				Computer:  "dev-box",
				CellName:  "running-cell",
				WakeMode:  "auto",
				AutoWake:  true,
				Autostart: false,
			},
		})
		if err != nil {
			t.Fatalf("concurrent SaveCellSnapshot #%d failed: %v", i, err)
		}
		results = append(results, res)
		time.Sleep(2 * time.Millisecond)
	}

	wg.Wait()
	if writerErr != nil {
		t.Fatalf("live writer disturbed during save: %v", writerErr)
	}

	// Verify the live file has all 201 turns intact (0..200).
	liveBytes, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	liveLines := strings.Split(strings.TrimSpace(string(liveBytes)), "\n")
	if len(liveLines) != totalTurns+1 {
		t.Fatalf("live file expected %d lines, got %d", totalTurns+1, len(liveLines))
	}

	// Verify every snapshot has valid manifest.json, valid JSONL lines, and no leftover .tmp dirs.
	for idx, res := range results {
		mb, err := os.ReadFile(res.ManifestPath)
		if err != nil {
			t.Fatalf("snapshot #%d manifest read failed: %v", idx, err)
		}
		var m Manifest
		if err := json.Unmarshal(mb, &m); err != nil {
			t.Fatalf("snapshot #%d manifest invalid JSON: %v", idx, err)
		}
		if !m.PrivateOnly || !m.SecretsStripped {
			t.Fatalf("snapshot #%d manifest flags wrong: %+v", idx, m)
		}
		histPath := filepath.Join(res.Dir, "history", "live-cell.jsonl")
		hb, err := os.ReadFile(histPath)
		if err != nil {
			t.Fatalf("snapshot #%d history read failed: %v", idx, err)
		}
		for ln, line := range strings.Split(strings.TrimSpace(string(hb)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !json.Valid([]byte(line)) {
				t.Fatalf("snapshot #%d line %d is invalid JSON: %q", idx, ln, line)
			}
		}
	}

	entries, err := os.ReadDir(backupRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("leftover temp staging dir found: %s", e.Name())
		}
	}
}

// TestDailyAutoSaveOffByDefaultAndCadence verifies that daily auto-save is OFF by default,
// persists cleanly when turned on, runs at most once per 24 hours, skips non-owned cells,
// and saves all owned cells on the next day.
func TestDailyAutoSaveOffByDefaultAndCadence(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")

	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	enumerator := func(ctx context.Context) ([]CellSnapshotRequest, error) {
		return []CellSnapshotRequest{
			{
				OwnedByMe:     true,
				InlineHistory: []byte(`{"role":"user","text":"hello daily"}` + "\n"),
				Metadata:      Metadata{Name: "my-cell", Program: "Claude Code", Computer: "pc1"},
			},
			{
				OwnedByMe:     false,
				InlineHistory: []byte(`{"role":"user","text":"not mine"}` + "\n"),
				Metadata:      Metadata{Name: "other-cell", Program: "Codex", Computer: "pc2"},
			},
		}, nil
	}

	sched := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))

	// 1. OFF by default.
	if sched.Enabled() {
		t.Fatal("DailyAutoSave must be OFF by default")
	}
	if _, ran := sched.Tick(context.Background()); ran {
		t.Fatal("DailyAutoSave must not run while OFF")
	}

	// 2. Turn ON and verify persistence across reload.
	st, err := sched.SetEnabled(true)
	if err != nil {
		t.Fatalf("SetEnabled(true) failed: %v", err)
	}
	if !st.Enabled {
		t.Fatal("expected Status.Enabled=true after SetEnabled(true)")
	}
	reloaded := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))
	if !reloaded.Enabled() {
		t.Fatal("enabled setting did not persist across reload")
	}

	// 3. First tick runs immediately and saves only the owned cell.
	sum, ran := reloaded.Tick(context.Background())
	if !ran {
		t.Fatal("expected first Tick after enabling to run")
	}
	if sum.Saved != 1 || sum.Skipped != 1 {
		t.Fatalf("expected Saved=1 Skipped=1, got %+v", sum)
	}

	// 4. Same day (12 hours later): must NOT run again.
	now = now.Add(12 * time.Hour)
	if _, ran := reloaded.Tick(context.Background()); ran {
		t.Fatal("DailyAutoSave should not run twice within 24 hours")
	}

	// 5. Next day (+24h from first run): runs again.
	now = now.Add(12 * time.Hour)
	sum2, ran := reloaded.Tick(context.Background())
	if !ran {
		t.Fatal("expected DailyAutoSave to run again after 24 hours")
	}
	if sum2.Saved != 1 || sum2.Skipped != 1 {
		t.Fatalf("day 2 expected Saved=1 Skipped=1, got %+v", sum2)
	}

	// 6. Turning OFF persists cleanly and stops future ticks.
	if _, err := reloaded.SetEnabled(false); err != nil {
		t.Fatalf("SetEnabled(false) failed: %v", err)
	}
	now = now.Add(48 * time.Hour)
	if _, ran := reloaded.Tick(context.Background()); ran {
		t.Fatal("DailyAutoSave should not run after being turned OFF")
	}
}

func TestSaveCellAndChatRegisterInCatalog(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cat := NewCatalog(filepath.Join(tmp, "saved-sessions"))

	cellRes, err := SaveCellSnapshot(CellSnapshotRequest{
		Catalog:       cat,
		OwnedByMe:     true,
		InlineHistory: []byte(`{"role":"user","text":"hello from cell"}` + "\n"),
		Metadata: Metadata{
			Name:     "dev-cell",
			Program:  "claude-code",
			Computer: "laptop-1",
			CellName: "dev-cell",
		},
	})
	if err != nil {
		t.Fatalf("SaveCellSnapshot with catalog failed: %v", err)
	}
	if cellRes.CatalogItem == nil || cellRes.CatalogItem.Program != ProgramClaudeCode {
		t.Fatalf("unexpected catalog item: %+v", cellRes.CatalogItem)
	}

	chatRes, err := SaveChatSnapshot(ChatSnapshotRequest{
		Catalog:       cat,
		OwnedByMe:     true,
		InlineHistory: []byte(`{"role":"user","text":"hello from open chat"}` + "\n"),
		Metadata: Metadata{
			Name:      "open-chat",
			Program:   "Antigravity",
			Computer:  "laptop-1",
			SessionID: "sess-99",
		},
	})
	if err != nil {
		t.Fatalf("SaveChatSnapshot with catalog failed: %v", err)
	}
	if chatRes.CatalogItem == nil || chatRes.CatalogItem.Kind != KindSession {
		t.Fatalf("unexpected chat catalog item: %+v", chatRes.CatalogItem)
	}

	items, err := cat.List()
	if err != nil {
		t.Fatalf("cat.List() failed: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items in catalog, got %d", len(items))
	}
	detail, err := cat.Inspect(cellRes.ID)
	if err != nil || !detail.SnapshotAvailable || len(detail.PreviewTurns) == 0 {
		t.Fatalf("expected previewable turns from catalog Inspect, got err=%v detail=%+v", err, detail)
	}
}

func TestCheckOwnershipSignedOutAndExplicitFalse(t *testing.T) {
	t.Parallel()

	// (a) Signed-out person saving their own chat -> ALLOWED.
	if err := checkOwnership(true, "", ""); err != nil {
		t.Fatalf("signed-out own save should be allowed, got %v", err)
	}
	if err := checkOwnership(true, "user-alice", ""); err != nil {
		t.Fatalf("signed-out save with owner set should be allowed, got %v", err)
	}

	// (b) Signed-in different user -> REFUSED.
	if err := checkOwnership(true, "user-bob", "user-alice"); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("signed-in mismatch expected ErrNotOwned, got %v", err)
	}

	// (c) Explicit owned_by_me: false -> REFUSED even when signed out.
	if err := checkOwnership(false, "", ""); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("explicit owned_by_me=false while signed out expected ErrNotOwned, got %v", err)
	}
	if err := checkOwnership(false, "user-alice", "user-alice"); !errors.Is(err, ErrNotOwned) {
		t.Fatalf("explicit owned_by_me=false while signed in expected ErrNotOwned, got %v", err)
	}
}
