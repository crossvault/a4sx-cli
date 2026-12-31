package sessionbackup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
)

func TestBridgeCLIToAppRoundTrip(t *testing.T) {
	stateRoot := t.TempDir()
	storeDir := backup.StoreDir(stateRoot)
	cat := NewCatalog(filepath.Join(stateRoot, "saved-sessions"))

	// Write a chat file with real turns and a planted secret.
	chatDir := filepath.Join(t.TempDir(), ".claude", "projects", "demo")
	if err := os.MkdirAll(chatDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plantedSecret := "sk-ant-api03-BRIDGECLISECRET1234567890"
	chatFile := filepath.Join(chatDir, "sprint.jsonl")
	chatBody := strings.Join([]string{
		`{"role":"user","text":"hello from cli backup"}`,
		`{"role":"assistant","text":"here is a secret: ` + plantedSecret + ` and normal reply"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(chatFile, []byte(chatBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. CLI saves a backup via `a4sx backup`.
	res, err := backup.Create(backup.CreateOptions{
		StoreDir:   storeDir,
		SourceFile: chatFile,
		Name:       "CLI Sprint Chat",
		Now:        time.Date(2026, 12, 26, 8, 30, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("backup.Create failed: %v", err)
	}
	cliID := res.Snapshot.ID

	// 2. App's Saved page immediately discovers it via List & Search, with zero duplicates.
	items, err := cat.List()
	if err != nil {
		t.Fatalf("Catalog.List failed: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item in App catalog, got %d", len(items))
	}
	if items[0].ID != cliID || items[0].Name != "CLI Sprint Chat" || items[0].Program != ProgramClaudeCode {
		t.Fatalf("unexpected bridged item: %+v", items[0])
	}

	found, err := cat.Search("sprint")
	if err != nil || len(found) != 1 || found[0].ID != cliID {
		t.Fatalf("Catalog.Search('sprint') = %+v, err=%v", found, err)
	}

	// 3. App Open (Inspect) previews scrubbed turns from the CLI backup.
	detail, err := cat.Inspect(cliID)
	if err != nil {
		t.Fatalf("Catalog.Inspect failed: %v", err)
	}
	if !detail.SnapshotAvailable || len(detail.PreviewTurns) < 2 {
		t.Fatalf("expected previewable CLI backup turns, got available=%v turns=%+v note=%q", detail.SnapshotAvailable, detail.PreviewTurns, detail.PreviewNote)
	}
	for _, turn := range detail.PreviewTurns {
		if strings.Contains(turn.Text, plantedSecret) {
			t.Fatalf("planted secret leaked in preview turn: %q", turn.Text)
		}
	}

	// 4. App Bring Back (LoadTurnsFromSnapshot) loads full turns from the CLI backup.
	turns, err := LoadTurnsFromSnapshot(detail.Item.SnapshotPath)
	if err != nil {
		t.Fatalf("LoadTurnsFromSnapshot failed: %v", err)
	}
	if len(turns) != 2 || !strings.Contains(turns[0].Text, "hello from cli backup") {
		t.Fatalf("unexpected restored turns: %+v", turns)
	}

	// 5. App Rename updates BOTH App catalog and CLI `a4sx backups`.
	renamed, err := cat.Rename(cliID, "Renamed From App")
	if err != nil {
		t.Fatalf("Catalog.Rename failed: %v", err)
	}
	if renamed.Name != "Renamed From App" {
		t.Fatalf("expected renamed name, got %q", renamed.Name)
	}
	cliList, err := backup.List(storeDir, "")
	if err != nil || len(cliList) != 1 || cliList[0].Name != "Renamed From App" {
		t.Fatalf("CLI backup.List did not reflect rename: %+v, err=%v", cliList, err)
	}

	// 6. App Delete requires confirmation, then removes from BOTH App and CLI.
	if err := cat.Delete(cliID, false); err != ErrConfirmationRequired {
		t.Fatalf("expected ErrConfirmationRequired, got %v", err)
	}
	if err := cat.Delete(cliID, true); err != nil {
		t.Fatalf("Catalog.Delete failed: %v", err)
	}
	itemsAfter, err := cat.List()
	if err != nil || len(itemsAfter) != 0 {
		t.Fatalf("expected 0 items in App after delete, got %+v, err=%v", itemsAfter, err)
	}
	cliAfter, err := backup.List(storeDir, "")
	if err != nil || len(cliAfter) != 0 {
		t.Fatalf("expected 0 items in CLI after delete, got %+v, err=%v", cliAfter, err)
	}
}

func TestBridgeAppToCLIRoundTrip(t *testing.T) {
	stateRoot := t.TempDir()
	storeDir := backup.StoreDir(stateRoot)
	cat := NewCatalog(filepath.Join(stateRoot, "saved-sessions"))

	plantedSecret := "a4sx_mcc_BRIDGEAPPSECRET987654321"
	inline := []byte(
		`{"role":"user","text":"saved inside desktop app"}` + "\n" +
			`{"role":"assistant","text":"token=` + plantedSecret + ` ok"}` + "\n",
	)

	// 1. App saves a cell and a chat.
	cellRes, err := SaveCellSnapshot(CellSnapshotRequest{
		Catalog:   cat,
		OwnedByMe: true,
		Metadata: Metadata{
			Name:     "Builder Cell",
			CellName: "builder01",
			Program:  ProgramClaudeCode,
			Mesh:     "team-mesh",
			Rules:    []string{"never leak " + plantedSecret},
		},
		InlineHistory: inline,
		NowFn:         func() time.Time { return time.Date(2026, 12, 26, 8, 31, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("SaveCellSnapshot failed: %v", err)
	}

	chatRes, err := SaveChatSnapshot(ChatSnapshotRequest{
		Catalog:   cat,
		OwnedByMe: true,
		Metadata: Metadata{
			Name:    "Open Codex Chat",
			Program: ProgramCodex,
		},
		InlineHistory: inline,
		NowFn:         func() time.Time { return time.Date(2026, 12, 26, 8, 32, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("SaveChatSnapshot failed: %v", err)
	}

	// 2. CLI `a4sx backups` immediately lists both, with zero duplicates.
	cliItems, err := backup.List(storeDir, "")
	if err != nil {
		t.Fatalf("backup.List failed: %v", err)
	}
	if len(cliItems) != 2 {
		t.Fatalf("expected 2 items in CLI backup.List, got %d: %+v", len(cliItems), cliItems)
	}
	if cliItems[0].ID != chatRes.ID || cliItems[0].Program != "codex" || cliItems[0].Kind != "chat" {
		t.Fatalf("unexpected newest CLI item: %+v", cliItems[0])
	}
	if cliItems[1].ID != cellRes.ID || cliItems[1].Program != "claude-code" || cliItems[1].Kind != "cell" {
		t.Fatalf("unexpected second CLI item: %+v", cliItems[1])
	}

	// 3. App `Catalog.List` also has zero duplicates (deduplicated by ID).
	appItems, err := cat.List()
	if err != nil {
		t.Fatalf("Catalog.List failed: %v", err)
	}
	if len(appItems) != 2 {
		t.Fatalf("expected 2 deduplicated items in App catalog, got %d: %+v", len(appItems), appItems)
	}

	// 4. CLI `a4sx restore` restores the App-saved chat cleanly and secret-free.
	restoreDest := filepath.Join(t.TempDir(), "restored-from-app")
	rres, err := backup.Restore(backup.RestoreOptions{
		StoreDir:  storeDir,
		StateRoot: stateRoot,
		IDOrFile:  chatRes.ID,
		Mode:      "plain",
		DestDir:   restoreDest,
		Yes:       true,
	})
	if err != nil {
		t.Fatalf("backup.Restore failed: %v", err)
	}
	if len(rres.Files) == 0 {
		t.Fatalf("expected restored files, got none")
	}
	restoredBytes, err := os.ReadFile(rres.Files[0])
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if !strings.Contains(string(restoredBytes), "saved inside desktop app") {
		t.Fatalf("restored file missing conversation text: %q", string(restoredBytes))
	}
	if strings.Contains(string(restoredBytes), plantedSecret) {
		t.Fatalf("planted secret leaked into CLI restore: %q", string(restoredBytes))
	}

	// 5. App Rename & Delete stay synchronized with CLI.
	if _, err := cat.Rename(cellRes.ID, "Builder Cell v2"); err != nil {
		t.Fatalf("Catalog.Rename failed: %v", err)
	}
	cliSearched, err := backup.List(storeDir, "v2")
	if err != nil || len(cliSearched) != 1 || cliSearched[0].ID != cellRes.ID {
		t.Fatalf("CLI search after App rename = %+v, err=%v", cliSearched, err)
	}
	if err := cat.Delete(cellRes.ID, true); err != nil {
		t.Fatalf("Catalog.Delete failed: %v", err)
	}
	cliAfterDelete, err := backup.List(storeDir, "")
	if err != nil || len(cliAfterDelete) != 1 || cliAfterDelete[0].ID != chatRes.ID {
		t.Fatalf("CLI list after App delete = %+v, err=%v", cliAfterDelete, err)
	}
}

func TestBridgeCatalogOnlyVisibleInCLI(t *testing.T) {
	stateRoot := t.TempDir()
	storeDir := backup.StoreDir(stateRoot)
	cat := NewCatalog(filepath.Join(stateRoot, "saved-sessions"))

	// Create a catalog-only entry (no file in backups/ yet) via direct Upsert.
	snapPath := filepath.Join(cat.SnapshotsDir(), "legacy-chat.jsonl")
	if err := os.MkdirAll(filepath.Dir(snapPath), 0o700); err != nil {
		t.Fatal(err)
	}
	planted := "ghp_LEGACYCATALOGSECRET12345678901234"
	if err := os.WriteFile(snapPath, []byte(`{"role":"user","text":"legacy app entry `+planted+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	item, err := cat.Upsert(SavedItem{
		ID:           "legacy-app-01",
		Name:         "Legacy App Entry",
		Kind:         KindSession,
		Program:      ProgramOpenCode,
		SnapshotPath: snapPath,
	})
	if err != nil {
		t.Fatalf("Catalog.Upsert failed: %v", err)
	}

	// CLI backup.List discovers it even though storeDir does not exist yet.
	cliItems, err := backup.List(storeDir, "")
	if err != nil {
		t.Fatalf("backup.List failed: %v", err)
	}
	if len(cliItems) != 1 || cliItems[0].ID != item.ID || cliItems[0].Program != "opencode" {
		t.Fatalf("expected legacy catalog item in CLI list, got %+v", cliItems)
	}

	// CLI backup.Restore loads and scrubs it cleanly.
	dest := filepath.Join(t.TempDir(), "restored-legacy")
	rres, err := backup.Restore(backup.RestoreOptions{
		StoreDir:  storeDir,
		StateRoot: stateRoot,
		IDOrFile:  item.ID,
		Mode:      "plain",
		DestDir:   dest,
		Yes:       true,
	})
	if err != nil {
		t.Fatalf("backup.Restore on catalog-only item failed: %v", err)
	}
	got, err := os.ReadFile(rres.Files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "legacy app entry") || strings.Contains(string(got), planted) {
		t.Fatalf("unexpected restored legacy content: %q", string(got))
	}
}
