package sessionbackup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
)

func assertNoTmpEntries(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") || strings.HasPrefix(name, ".tmp-save-") || strings.HasPrefix(name, stagingPrefix) {
			t.Fatalf("unexpected leftover temp entry in %s: %s", dir, name)
		}
	}
}

func TestT13CatalogMidWriteENOSPCAndTruncationRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)

	item1, err := cat.Upsert(SavedItem{
		ID:           "good-save-1",
		Name:         "Prior Good Save",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		SavedAt:      time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC),
		SizeBytes:    1024,
		ComputerName: "workstation",
	})
	if err != nil {
		t.Fatalf("Upsert item1: %v", err)
	}
	origCatalogBytes, err := os.ReadFile(cat.IndexPath())
	if err != nil {
		t.Fatalf("ReadFile catalog.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, catalogBackupName)); err != nil {
		t.Fatalf("expected shadow backup %s to exist: %v", catalogBackupName, err)
	}

	// 1a. Inject ENOSPC mid-write during Upsert(item2).
	origReplace := writePrivateReplaceFn
	t.Cleanup(func() { writePrivateReplaceFn = origReplace })
	writePrivateReplaceFn = func(tmp, path, text string) error {
		// Simulate partial write to tmp before hitting ENOSPC, then cleanup like fsx.WritePrivateReplace.
		_ = os.WriteFile(tmp, []byte(text[:min(len(text), 16)]), 0o600)
		_ = os.Remove(tmp)
		return &os.PathError{Op: "write", Path: tmp, Err: syscall.ENOSPC}
	}

	_, err = cat.Upsert(SavedItem{
		ID:           "enospc-save-2",
		Name:         "Should Fail ENOSPC",
		Kind:         KindSession,
		Program:      ProgramCodex,
		SizeBytes:    2048,
		ComputerName: "workstation",
	})
	if err == nil {
		t.Fatal("expected ENOSPC error on Upsert(item2)")
	}
	if !IsNoSpaceError(err) {
		t.Fatalf("expected IsNoSpaceError, got: %v", err)
	}
	var fe *FailureError
	if !errors.As(err, &fe) || fe.Kind != FailureNoRoom {
		t.Fatalf("expected FailureNoRoom, got %T: %v", err, err)
	}
	assertNoTmpEntries(t, dir)

	// Restore normal writer and verify prior catalog is byte-for-byte intact.
	writePrivateReplaceFn = origReplace
	afterENOSPC, err := os.ReadFile(cat.IndexPath())
	if err != nil {
		t.Fatalf("ReadFile after ENOSPC: %v", err)
	}
	if !bytes.Equal(afterENOSPC, origCatalogBytes) {
		t.Fatalf("catalog.json changed after failed ENOSPC write")
	}

	// 1b. Pulled plug leaves 0-byte catalog.json -> MUST recover item1 from catalog.json.bak, never silently wipe!
	if err := os.Truncate(cat.IndexPath(), 0); err != nil {
		t.Fatalf("Truncate catalog.json to 0: %v", err)
	}
	items, err := cat.List()
	if err != nil {
		t.Fatalf("List after 0-byte truncation failed: %v", err)
	}
	if len(items) != 1 || items[0].ID != item1.ID {
		t.Fatalf("expected item1 recovered from .bak after 0-byte truncation, got %+v", items)
	}

	// Subsequent Upsert must preserve item1 AND add item2 (not wipe item1!).
	item2, err := cat.Upsert(SavedItem{
		ID:           "good-save-2",
		Name:         "Second Good Save",
		Kind:         KindCell,
		Program:      ProgramAntigravity,
		SavedAt:      time.Date(2026, 12, 26, 9, 5, 0, 0, time.UTC),
		SizeBytes:    4096,
		ComputerName: "workstation",
	})
	if err != nil {
		t.Fatalf("Upsert item2 after 0-byte recovery: %v", err)
	}
	items, err = cat.List()
	if err != nil || len(items) != 2 {
		t.Fatalf("expected 2 items after recovery + upsert, got %d (err=%v)", len(items), err)
	}

	// 1c. Pulled plug truncates catalog.json mid-JSON -> recovers BOTH item1 and item2 from .bak.
	fullBytes, err := os.ReadFile(cat.IndexPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cat.IndexPath(), fullBytes[:len(fullBytes)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	items, err = cat.List()
	if err != nil {
		t.Fatalf("List after mid-JSON truncation failed: %v", err)
	}
	if len(items) != 2 || items[0].ID != item2.ID || items[1].ID != item1.ID {
		t.Fatalf("expected both items recovered after mid-JSON truncation, got %+v", items)
	}

	// 1d. 0-byte catalog.json with NO .bak must return ErrCorruptCatalog (never silently wipe!).
	if err := os.Remove(filepath.Join(dir, catalogBackupName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(cat.IndexPath(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.List(); !errors.Is(err, ErrCorruptCatalog) {
		t.Fatalf("expected ErrCorruptCatalog for 0-byte catalog.json without .bak, got %v", err)
	}

	// 1e. ENOSPC during shadow .bak write does not break primary catalog.json commit and leaves zero .tmp files.
	dir2 := filepath.Join(t.TempDir(), "saved-sessions-bak-enospc")
	cat2 := NewCatalog(dir2)
	writePrivateReplaceFn = func(tmp, path, text string) error {
		if strings.HasSuffix(path, catalogBackupName) {
			return &os.PathError{Op: "write", Path: tmp, Err: syscall.ENOSPC}
		}
		return fsx.WritePrivateReplace(tmp, path, text)
	}
	if _, err := cat2.Upsert(item1); err != nil {
		t.Fatalf("Upsert should succeed when only best-effort .bak hits ENOSPC: %v", err)
	}
	writePrivateReplaceFn = origReplace
	assertNoTmpEntries(t, dir2)
	got2, err := cat2.List()
	if err != nil || len(got2) != 1 || got2[0].ID != item1.ID {
		t.Fatalf("expected item1 persisted despite .bak ENOSPC, got %+v (err=%v)", got2, err)
	}
}

func TestT13SaverMidWriteENOSPCAndCatalogRollback(t *testing.T) {
	stateRoot := t.TempDir()
	cat := NewCatalog(filepath.Join(stateRoot, "saved-sessions"))

	srcDir := t.TempDir()
	conv1 := filepath.Join(srcDir, "chat1.jsonl")
	conv2 := filepath.Join(srcDir, "chat2.jsonl")
	if err := os.WriteFile(conv1, []byte(`{"role":"user","text":"prior good turn"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conv2, []byte(`{"role":"assistant","text":"second file turn"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Save a prior good snapshot.
	goodRes, err := SaveCellSnapshot(CellSnapshotRequest{
		Catalog:           cat,
		OwnedByMe:         true,
		ConversationFiles: []string{conv1},
		Metadata: Metadata{
			Name:     "prior-cell",
			CellName: "prior-cell",
			Program:  ProgramClaudeCode,
			Computer: "dev-box",
		},
		NowFn: func() time.Time { return time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("prior SaveCellSnapshot failed: %v", err)
	}

	// 2a. Inject ENOSPC halfway through staging snapshot #2 (on the 2nd file write).
	origWriteFile := writePrivateFileFn
	t.Cleanup(func() { writePrivateFileFn = origWriteFile })
	writeCalls := 0
	writePrivateFileFn = func(path string, data []byte) error {
		writeCalls++
		if writeCalls == 2 {
			// Simulate partial write before ENOSPC.
			_ = os.WriteFile(path, data[:min(len(data), 8)], 0o600)
			return &os.PathError{Op: "write", Path: path, Err: syscall.ENOSPC}
		}
		return origWriteFile(path, data)
	}

	_, err = SaveCellSnapshot(CellSnapshotRequest{
		Catalog:           cat,
		OwnedByMe:         true,
		ConversationFiles: []string{conv1, conv2},
		Metadata: Metadata{
			Name:     "enospc-mid-stage",
			CellName: "enospc-mid-stage",
			Program:  ProgramClaudeCode,
			Computer: "dev-box",
		},
		NowFn: func() time.Time { return time.Date(2026, 12, 26, 10, 1, 0, 0, time.UTC) },
	})
	writePrivateFileFn = origWriteFile
	if err == nil || !IsNoSpaceError(err) {
		t.Fatalf("expected ENOSPC error during mid-stage write, got: %v", err)
	}
	assertNoTmpEntries(t, cat.SnapshotsDir())

	// Only goodRes.Dir should exist inside snapshots/.
	snapEntries, err := os.ReadDir(cat.SnapshotsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapEntries) != 1 || snapEntries[0].Name() != filepath.Base(goodRes.Dir) {
		t.Fatalf("expected only prior snapshot dir %s, got %+v", filepath.Base(goodRes.Dir), snapEntries)
	}

	// 2b. Inject ENOSPC during Catalog.Upsert AFTER stageDir was renamed to finalDir.
	// Verify finalDir is ROLLED BACK and zero orphan snapshot dirs remain!
	origReplace := writePrivateReplaceFn
	t.Cleanup(func() { writePrivateReplaceFn = origReplace })
	writePrivateReplaceFn = func(tmp, path, text string) error {
		return &os.PathError{Op: "write", Path: tmp, Err: syscall.ENOSPC}
	}

	_, err = SaveCellSnapshot(CellSnapshotRequest{
		Catalog:           cat,
		OwnedByMe:         true,
		ConversationFiles: []string{conv1},
		Metadata: Metadata{
			Name:     "enospc-catalog-upsert",
			CellName: "enospc-catalog-upsert",
			Program:  ProgramCodex,
			Computer: "dev-box",
		},
		NowFn: func() time.Time { return time.Date(2026, 12, 26, 10, 2, 0, 0, time.UTC) },
	})
	writePrivateReplaceFn = origReplace
	if err == nil || !IsNoSpaceError(err) {
		t.Fatalf("expected ENOSPC error during catalog upsert, got: %v", err)
	}
	assertNoTmpEntries(t, cat.SnapshotsDir())
	assertNoTmpEntries(t, cat.Dir())

	snapEntries, err = os.ReadDir(cat.SnapshotsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapEntries) != 1 || snapEntries[0].Name() != filepath.Base(goodRes.Dir) {
		t.Fatalf("orphan snapshot directory was NOT rolled back on catalog upsert failure: %+v", snapEntries)
	}

	items, err := cat.List()
	if err != nil || len(items) != 1 || items[0].ID != goodRes.ID {
		t.Fatalf("prior catalog item should remain intact, got %+v (err=%v)", items, err)
	}
}

func TestT13CLIBackupBridgeTruncatedAndENOSPC(t *testing.T) {
	stateRoot := t.TempDir()
	storeDir := backup.StoreDir(stateRoot)
	cat := NewCatalog(filepath.Join(stateRoot, "saved-sessions"))

	chatFile := filepath.Join(t.TempDir(), "chat.jsonl")
	if err := os.WriteFile(chatFile, []byte(`{"role":"user","text":"keep cli backup safe"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	goodCLI, err := backup.Create(backup.CreateOptions{
		StoreDir:   storeDir,
		SourceFile: chatFile,
		Name:       "Good CLI Backup",
		Now:        time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("backup.Create: %v", err)
	}
	goodBytes, err := os.ReadFile(goodCLI.Path)
	if err != nil {
		t.Fatal(err)
	}

	// Plant a mid-write truncated a4sx.backup/1 file, a 0-byte one, and a leftover .tmp file.
	if err := os.WriteFile(filepath.Join(storeDir, "truncated"+backup.FileSuffix), goodBytes[:len(goodBytes)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storeDir, "zero"+backup.FileSuffix), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storeDir, "crashed"+backup.FileSuffix+".1234.abcd.tmp"), []byte(`{"schema":`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Catalog.List must skip truncated/0-byte/.tmp files cleanly and return Good CLI Backup.
	items, err := cat.List()
	if err != nil {
		t.Fatalf("Catalog.List with truncated CLI files failed: %v", err)
	}
	if len(items) != 1 || items[0].ID != goodCLI.Snapshot.ID {
		t.Fatalf("expected only Good CLI Backup, got %+v", items)
	}

	// Inject ENOSPC during Catalog.Rename on the CLI backup -> original file must stay byte-for-byte intact!
	origReplace := writePrivateReplaceFn
	t.Cleanup(func() { writePrivateReplaceFn = origReplace })
	writePrivateReplaceFn = func(tmp, path, text string) error {
		return &os.PathError{Op: "write", Path: tmp, Err: syscall.ENOSPC}
	}
	_, err = cat.Rename(goodCLI.Snapshot.ID, "Should Fail ENOSPC")
	writePrivateReplaceFn = origReplace
	if err == nil || !IsNoSpaceError(err) {
		t.Fatalf("expected ENOSPC on Rename of CLI backup, got: %v", err)
	}
	afterBytes, err := os.ReadFile(goodCLI.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterBytes, goodBytes) {
		t.Fatalf("CLI backup file was modified/corrupted on failed ENOSPC rename")
	}
}

type failAfterNWriter struct {
	w         io.Writer
	remaining int
	err       error
}

func (f *failAfterNWriter) Write(p []byte) (int, error) {
	if f.remaining <= 0 {
		return 0, f.err
	}
	if len(p) <= f.remaining {
		n, err := f.w.Write(p)
		f.remaining -= n
		return n, err
	}
	n, err := f.w.Write(p[:f.remaining])
	f.remaining -= n
	if err != nil {
		return n, err
	}
	return n, f.err
}

func TestT13ResilienceLoadCatalogRecoveryAndMidWriteENOSPC(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "resilience-cat")

	// 1. Save a good record via SaveWithConflictProtection.
	payload1 := bytes.Repeat([]byte("good-save-payload-1\n"), 200)
	out1, err := SaveWithConflictProtection(
		context.Background(),
		dir,
		SaveRecord{
			CellID:       "cell-alpha",
			CellName:     "Alpha",
			ComputerName: "laptop-a",
			SavedAt:      time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		},
		bytes.NewReader(payload1),
		TransferOptions{SkipSpaceCheck: true},
	)
	if err != nil {
		t.Fatalf("SaveWithConflictProtection #1: %v", err)
	}

	// 2. Simulate ENOSPC halfway through streaming save #2.
	payload2 := bytes.Repeat([]byte("enospc-payload-2\n"), 200)
	_, err = SaveWithConflictProtection(
		context.Background(),
		dir,
		SaveRecord{
			CellID:       "cell-alpha",
			CellName:     "Alpha",
			ComputerName: "laptop-b",
			SavedAt:      time.Date(2026, 12, 26, 12, 5, 0, 0, time.UTC),
		},
		bytes.NewReader(payload2),
		TransferOptions{
			SkipSpaceCheck: true,
			ChunkSize:      512,
			WrapWriter: func(w io.Writer) io.Writer {
				return &failAfterNWriter{w: w, remaining: 1024, err: syscall.ENOSPC}
			},
		},
	)
	if err == nil || !IsNoSpaceError(err) {
		t.Fatalf("expected ENOSPC during mid-stream save #2, got: %v", err)
	}
	assertNoTmpEntries(t, dir)

	// Verify only rec1 exists in catalog and on disk.
	idx, err := LoadCatalog(dir)
	if err != nil || len(idx.Records) != 1 || idx.Records[0].SnapshotID != out1.SavedRecord.SnapshotID {
		t.Fatalf("expected only rec1 after ENOSPC, got %+v (err=%v)", idx, err)
	}

	// 3. Truncate catalog.json mid-JSON and to 0 bytes -> LoadCatalog recovers rec1 from catalog.json.bak.
	catPath := filepath.Join(dir, catalogIndexFileName)
	raw, err := os.ReadFile(catPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(catPath, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := LoadCatalog(dir)
	if err != nil || len(recovered.Records) != 1 || recovered.Records[0].SnapshotID != out1.SavedRecord.SnapshotID {
		t.Fatalf("LoadCatalog failed to recover from mid-JSON truncation: %+v (err=%v)", recovered, err)
	}

	if err := os.Truncate(catPath, 0); err != nil {
		t.Fatal(err)
	}
	recovered, err = LoadCatalog(dir)
	if err != nil || len(recovered.Records) != 1 || recovered.Records[0].SnapshotID != out1.SavedRecord.SnapshotID {
		t.Fatalf("LoadCatalog failed to recover from 0-byte truncation: %+v (err=%v)", recovered, err)
	}
}
