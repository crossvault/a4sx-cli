package sessionbackup

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSavedCatalogCRUDAndSearch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)

	// Empty catalog returns empty slice without error.
	items, err := cat.List()
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected 0 items, got %d", len(items))
	}

	t1 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 26, 8, 30, 0, 0, time.UTC)

	first, err := cat.Upsert(SavedItem{
		Name:         "Release notes draft",
		Kind:         KindSession,
		Program:      "claude",
		SavedAt:      t1,
		SizeBytes:    2048,
		ComputerName: "work-laptop",
	})
	if err != nil {
		t.Fatalf("Upsert first: %v", err)
	}
	if first.ID == "" || first.Program != ProgramClaudeCode {
		t.Fatalf("unexpected normalized first item: %+v", first)
	}

	second, err := cat.Upsert(SavedItem{
		Name:             "Billing helper cell",
		Kind:             KindCell,
		Program:          ProgramAntigravity,
		SavedAt:          t2,
		SizeBytes:        5 * 1024 * 1024,
		ComputerName:     "home-desktop",
		Encrypted:        true,
		ServerSnapshotID: "srv-snap-01",
	})
	if err != nil {
		t.Fatalf("Upsert second: %v", err)
	}

	// List returns newest-first.
	items, err = cat.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 2 || items[0].ID != second.ID || items[1].ID != first.ID {
		t.Fatalf("expected newest-first order, got %+v", items)
	}

	// Search by name, program, and computer.
	for _, tc := range []struct {
		q    string
		want string
	}{
		{"billing", second.ID},
		{"claude", first.ID},
		{"work-laptop", first.ID},
		{"antigravity home-desktop", second.ID},
	} {
		got, err := cat.Search(tc.q)
		if err != nil {
			t.Fatalf("Search(%q): %v", tc.q, err)
		}
		if len(got) != 1 || got[0].ID != tc.want {
			t.Fatalf("Search(%q) = %+v, want ID %s", tc.q, got, tc.want)
		}
	}

	// Rename persists atomically.
	renamed, err := cat.Rename(first.ID, "Release notes final")
	if err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if renamed.Name != "Release notes final" {
		t.Fatalf("expected updated name, got %q", renamed.Name)
	}
	reloaded, err := NewCatalog(dir).Get(first.ID)
	if err != nil || reloaded.Name != "Release notes final" {
		t.Fatalf("reloaded item mismatch: item=%+v err=%v", reloaded, err)
	}

	// Delete without confirmation MUST fail and keep item intact.
	if err := cat.Delete(first.ID, false); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("Delete(confirmed=false) = %v, want ErrConfirmationRequired", err)
	}
	if _, err := cat.Get(first.ID); err != nil {
		t.Fatalf("item should still exist after unconfirmed Delete: %v", err)
	}

	// Delete with confirmation succeeds.
	if err := cat.Delete(first.ID, true); err != nil {
		t.Fatalf("Delete(confirmed=true): %v", err)
	}
	if _, err := cat.Get(first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
}

func TestSavedCatalogInspectPreviewAndEncrypted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// Unencrypted JSONL snapshot.
	snapFile := filepath.Join(cat.SnapshotsDir(), "sample.jsonl")
	content := "{\"role\":\"user\",\"text\":\"Summarize the launch checklist\"}\n{\"role\":\"assistant\",\"text\":\"Here are the 3 remaining items.\"}\n"
	if err := os.WriteFile(snapFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	plainItem, err := cat.Upsert(SavedItem{
		Name:         "Launch checklist",
		Kind:         KindSession,
		Program:      ProgramCodex,
		SizeBytes:    int64(len(content)),
		ComputerName: "office-pc",
		SnapshotPath: snapFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	detail, err := cat.Inspect(plainItem.ID)
	if err != nil {
		t.Fatalf("Inspect plain: %v", err)
	}
	if !detail.SnapshotAvailable || len(detail.PreviewTurns) != 2 {
		t.Fatalf("expected 2 preview turns, got %+v", detail)
	}
	if detail.PreviewTurns[0].Role != "You" || detail.PreviewTurns[1].Role != "Assistant" {
		t.Fatalf("unexpected roles: %+v", detail.PreviewTurns)
	}

	// Encrypted item never exposes preview turns.
	encItem, err := cat.Upsert(SavedItem{
		Name:         "Secret notebook",
		Kind:         KindCell,
		Program:      ProgramGrok,
		SizeBytes:    4096,
		ComputerName: "office-pc",
		SnapshotPath: snapFile,
		Encrypted:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	encDetail, err := cat.Inspect(encItem.ID)
	if err != nil {
		t.Fatalf("Inspect encrypted: %v", err)
	}
	if len(encDetail.PreviewTurns) != 0 || encDetail.PreviewNote == "" {
		t.Fatalf("encrypted item should not leak preview turns: %+v", encDetail)
	}

	// Deleting managed snapshot removes the file inside snapshots/.
	if err := cat.Delete(plainItem.ID, true); err != nil {
		t.Fatalf("Delete plainItem: %v", err)
	}
	if _, err := os.Stat(snapFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected managed snapshot to be removed, stat err=%v", err)
	}
}

func TestSavedCatalogAtomicConcurrentPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)

	var wg sync.WaitGroup
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := cat.Upsert(SavedItem{
				Name:         "Concurrent item",
				Kind:         KindSession,
				Program:      ProgramOpenCode,
				SizeBytes:    int64(100 + idx),
				ComputerName: "builder-1",
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Upsert failed: %v", err)
	}

	items, err := NewCatalog(dir).List()
	if err != nil {
		t.Fatalf("List after concurrent writes: %v", err)
	}
	if len(items) != n {
		t.Fatalf("expected %d items after concurrent writes, got %d", n, len(items))
	}

	// No leftover .tmp files in catalog dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}
}
