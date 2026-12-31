package sessionbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeDiskSpace struct {
	mu    sync.Mutex
	avail uint64
	err   error
}

func (f *fakeDiskSpace) SetAvailable(b uint64) {
	f.mu.Lock()
	f.avail = b
	f.err = nil
	f.mu.Unlock()
}

func (f *fakeDiskSpace) AvailableBytes(_ string) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.avail, f.err
}

type enospcAfterWriter struct {
	dst       io.Writer
	remaining int
}

func (w *enospcAfterWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, syscall.ENOSPC
	}
	if len(p) <= w.remaining {
		n, err := w.dst.Write(p)
		w.remaining -= n
		return n, err
	}
	n, _ := w.dst.Write(p[:w.remaining])
	w.remaining -= n
	return n, syscall.ENOSPC
}

func listSnapshotEntries(t *testing.T, backupRoot string) (goodDirs []string, tempEntries []string) {
	t.Helper()
	entries, err := os.ReadDir(backupRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		t.Fatalf("read backupRoot %q: %v", backupRoot, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".tmp-save-") || strings.HasPrefix(name, ".") {
			tempEntries = append(tempEntries, name)
			continue
		}
		if e.IsDir() {
			goodDirs = append(goodDirs, name)
		}
	}
	return goodDirs, tempEntries
}

func verifyAllSnapshotsHealthy(t *testing.T, backupRoot string, wantCount int) {
	t.Helper()
	goodDirs, tempEntries := listSnapshotEntries(t, backupRoot)
	if len(tempEntries) != 0 {
		t.Fatalf("expected 0 leftover temp/corrupt entries in %q, found %v", backupRoot, tempEntries)
	}
	if len(goodDirs) != wantCount {
		t.Fatalf("expected %d healthy snapshot dirs in %q, found %d (%v)", wantCount, backupRoot, len(goodDirs), goodDirs)
	}
	for _, dir := range goodDirs {
		mPath := filepath.Join(backupRoot, dir, "manifest.json")
		b, err := os.ReadFile(mPath)
		if err != nil {
			t.Fatalf("snapshot %q missing manifest.json: %v", dir, err)
		}
		var m Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("snapshot %q has corrupt manifest.json: %v", dir, err)
		}
		if m.ID == "" || m.SavedAt == "" || len(m.Files) == 0 {
			t.Fatalf("snapshot %q has incomplete manifest: %+v", dir, m)
		}
		for _, sf := range m.Files {
			fp := filepath.Join(backupRoot, dir, filepath.FromSlash(sf.RelPath))
			fi, err := os.Stat(fp)
			if err != nil {
				t.Fatalf("snapshot %q missing recorded file %q: %v", dir, sf.RelPath, err)
			}
			if fi.Size() != sf.SizeBytes {
				t.Fatalf("snapshot %q file %q size mismatch: got %d, want %d", dir, sf.RelPath, fi.Size(), sf.SizeBytes)
			}
		}
	}
}

// TestDailyAutoSave_SevenDayDeterministicSimulation exercises 7 full simulated days
// of daily auto-save with an injected fake clock:
//   - Day 1: Normal active chat -> 1 good backup created.
//   - Day 2: App restarted twice mid-day -> still exact 1 backup (no duplicate, no missed day).
//   - Day 3: Laptop sleeps across midnight and wakes 18h later -> catches up cleanly with 1 good backup.
//   - Day 4: No network (offline) -> local backup succeeds and library sync reports "Waiting for connection — saved locally".
//   - Day 5: Full disk (ENOSPC mid-write) -> 0 corrupt/half files written, honest failure status recorded.
//   - Day 6: Disk space freed -> recovers automatically with 1 good backup and clears failure banner.
//   - Day 7: Chat unchanged since Day 6 -> smartly skips duplicate without writing a redundant copy.
func TestDailyAutoSave_SevenDayDeterministicSimulation(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")
	cat := NewCatalog(filepath.Join(tmp, "saved-catalog"))
	chatFile := filepath.Join(tmp, "chat.jsonl")

	appendChat := func(line string) {
		t.Helper()
		f, err := os.OpenFile(chatFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("open chat file: %v", err)
		}
		defer f.Close()
		if _, err := fmt.Fprintf(f, "%s\n", line); err != nil {
			t.Fatalf("append chat line: %v", err)
		}
	}

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		now = ts.UTC()
		clockMu.Unlock()
	}

	space := &fakeDiskSpace{avail: 500 * 1024 * 1024}

	var envMu sync.Mutex
	online := true
	injectMidWriteENOSPC := false
	var syncedIDs []string

	librarySync := func(_ context.Context, res SnapshotResult) error {
		envMu.Lock()
		isOnline := online
		envMu.Unlock()
		if !isOnline {
			return syscall.ECONNRESET
		}
		envMu.Lock()
		syncedIDs = append(syncedIDs, res.ID)
		envMu.Unlock()
		return nil
	}

	wrapWriter := func(w io.Writer) io.Writer {
		envMu.Lock()
		fail := injectMidWriteENOSPC
		envMu.Unlock()
		if !fail {
			return w
		}
		return &enospcAfterWriter{dst: w, remaining: 32}
	}

	enumerator := func(_ context.Context) ([]CellSnapshotRequest, error) {
		return []CellSnapshotRequest{
			{
				OwnedByMe:         true,
				ConversationFiles: []string{chatFile},
				Metadata: Metadata{
					Name:     "daily-work-chat",
					CellName: "cell-daily",
					Program:  ProgramClaudeCode,
					Computer: "laptop-linux",
				},
			},
		}, nil
	}

	newScheduler := func() *DailyAutoSave {
		return NewDailyAutoSave(
			prefsDir,
			backupRoot,
			enumerator,
			WithCatalog(cat),
			WithNowFn(clock),
			WithLibrarySync(librarySync),
			WithDiskSpaceChecker(space),
			WithWrapWriter(wrapWriter),
			WithSkipUnchanged(true),
		)
	}

	sched := newScheduler()
	ctx := context.Background()

	// OFF by default before Day 1 opt-in.
	if sched.Enabled() {
		t.Fatal("DailyAutoSave must be OFF by default")
	}
	if _, ran := sched.Tick(ctx); ran {
		t.Fatal("DailyAutoSave must not run while OFF")
	}
	if _, err := sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true) failed: %v", err)
	}

	// =========================================================================
	// Day 1: Normal active chat -> 1 good backup created.
	// =========================================================================
	appendChat(`{"day":1,"role":"user","text":"Start project roadmap"}`)
	appendChat(`{"day":1,"role":"assistant","text":"Here is the initial plan."}`)

	sum1, ran1 := sched.Tick(ctx)
	if !ran1 || sum1.Saved != 1 || len(sum1.Errors) != 0 || sum1.SyncNotice != "" {
		t.Fatalf("Day 1 unexpected result: ran=%v sum=%+v", ran1, sum1)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 1)
	if st := sched.Status(); st.LastError != "" || st.SyncNotice != "" || st.LastSavedCnt != 1 {
		t.Fatalf("Day 1 unexpected status: %+v", st)
	}
	// Additional ticks later on Day 1 must not duplicate.
	setClock(time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC))
	if _, ran := sched.Tick(ctx); ran {
		t.Fatal("Day 1 should not run twice within 24h")
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 1)

	// =========================================================================
	// Day 2: App restarted twice mid-day -> exact 1 backup (no duplicate, no missed day).
	// =========================================================================
	appendChat(`{"day":2,"role":"user","text":"Refactor parser and add unit tests"}`)

	// Restart #1 before 24h window (Day 2 06:00 UTC, 21h after Day 1 09:00).
	setClock(time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC))
	sched = newScheduler()
	if _, ran := sched.Tick(ctx); ran {
		t.Fatal("Day 2 restart #1 (21h elapsed) must not trigger early backup")
	}

	// Scheduled 24h mark (Day 2 09:00 UTC) -> exact 1 backup.
	setClock(time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC))
	sum2, ran2 := sched.Tick(ctx)
	if !ran2 || sum2.Saved != 1 || len(sum2.Errors) != 0 {
		t.Fatalf("Day 2 unexpected result: ran=%v sum=%+v", ran2, sum2)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 2)

	// Restart #2 mid-day (Day 2 14:30 UTC) -> must NOT duplicate.
	setClock(time.Date(2026, 12, 27, 14, 30, 0, 0, time.UTC))
	sched = newScheduler()
	if _, ran := sched.Tick(ctx); ran {
		t.Fatal("Day 2 restart #2 (5.5h after Day 2 backup) must not duplicate")
	}
	// Late evening tick -> still exact 1 backup for Day 2.
	setClock(time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC))
	if _, ran := sched.Tick(ctx); ran {
		t.Fatal("Day 2 evening tick must not duplicate")
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 2)

	// =========================================================================
	// Day 3: Laptop sleeps across midnight (22:00 -> +18h -> Day 3 16:00) -> catches up cleanly.
	// =========================================================================
	appendChat(`{"day":3,"role":"user","text":"Back from sleep across midnight"}`)
	// Sleep from 2026-12-27 22:00 UTC for 18 hours -> wake at 2026-12-28 16:00 UTC (31h since Day 2 09:00).
	setClock(time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC))

	sum3, ran3 := sched.Tick(ctx)
	if !ran3 || sum3.Saved != 1 || len(sum3.Errors) != 0 {
		t.Fatalf("Day 3 catch-up unexpected result: ran=%v sum=%+v", ran3, sum3)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 3)
	if st := sched.Status(); st.LastRunAt != "2026-12-28T16:00:00Z" || st.LastError != "" {
		t.Fatalf("Day 3 unexpected status: %+v", st)
	}
	// Immediate post-wake ticks must not double-fire.
	setClock(time.Date(2026, 12, 28, 16, 15, 0, 0, time.UTC))
	if _, ran := sched.Tick(ctx); ran {
		t.Fatal("Day 3 post-wake tick must not duplicate catch-up")
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 3)

	// =========================================================================
	// Day 4: No network (offline) -> local backup succeeds + honest offline sync status.
	// =========================================================================
	appendChat(`{"day":4,"role":"user","text":"Working on a flight with no Wi-Fi"}`)
	envMu.Lock()
	online = false
	envMu.Unlock()

	setClock(time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC))
	sum4, ran4 := sched.Tick(ctx)
	if !ran4 || sum4.Saved != 1 || len(sum4.Errors) != 0 {
		t.Fatalf("Day 4 offline local backup must succeed without errors: ran=%v sum=%+v", ran4, sum4)
	}
	if sum4.SyncNotice != AutoSaveOfflineNotice {
		t.Fatalf("Day 4 SyncNotice = %q, want %q", sum4.SyncNotice, AutoSaveOfflineNotice)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 4)
	if st := sched.Status(); st.LastError != "" || st.SyncNotice != AutoSaveOfflineNotice || st.LastSavedCnt != 1 {
		t.Fatalf("Day 4 unexpected status: %+v", st)
	}

	// =========================================================================
	// Day 5: Full disk (ENOSPC mid-write) -> 0 corrupt/half files, honest failure status.
	// =========================================================================
	appendChat(`{"day":5,"role":"user","text":"Disk is completely full today"}`)
	envMu.Lock()
	online = true
	injectMidWriteENOSPC = true
	envMu.Unlock()

	setClock(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))
	sum5, ran5 := sched.Tick(ctx)
	if !ran5 || sum5.Saved != 0 || len(sum5.Errors) != 1 {
		t.Fatalf("Day 5 ENOSPC unexpected summary: ran=%v sum=%+v", ran5, sum5)
	}
	if sum5.Errors[0] != PlainAutoSaveError(syscall.ENOSPC) {
		t.Fatalf("Day 5 error = %q, want %q", sum5.Errors[0], PlainAutoSaveError(syscall.ENOSPC))
	}
	// Verify 0 corrupt/half files, 0 temp dirs, and all 4 prior backups intact.
	verifyAllSnapshotsHealthy(t, backupRoot, 4)
	if items, err := cat.List(); err != nil || len(items) != 4 {
		t.Fatalf("Day 5 catalog must remain intact with 4 items, got len=%d err=%v", len(items), err)
	}
	if st := sched.Status(); st.LastError != PlainAutoSaveError(syscall.ENOSPC) || st.LastSavedCnt != 0 {
		t.Fatalf("Day 5 unexpected status: %+v", st)
	}

	// =========================================================================
	// Day 6: Disk space freed -> recovers automatically with 1 good backup & clears failure banner.
	// =========================================================================
	envMu.Lock()
	injectMidWriteENOSPC = false
	envMu.Unlock()
	space.SetAvailable(500 * 1024 * 1024)

	setClock(time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC))
	sum6, ran6 := sched.Tick(ctx)
	if !ran6 || sum6.Saved != 1 || len(sum6.Errors) != 0 || sum6.SyncNotice != "" {
		t.Fatalf("Day 6 recovery unexpected result: ran=%v sum=%+v", ran6, sum6)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 5)
	if items, err := cat.List(); err != nil || len(items) != 5 {
		t.Fatalf("Day 6 catalog expected 5 items, got len=%d err=%v", len(items), err)
	}
	if st := sched.Status(); st.LastError != "" || st.SyncNotice != "" || st.LastSavedCnt != 1 {
		t.Fatalf("Day 6 must clear failure banner and offline notice, got: %+v", st)
	}

	// =========================================================================
	// Day 7: Chat unchanged since Day 6 -> smartly skips duplicate.
	// =========================================================================
	setClock(time.Date(2027, 1, 1, 16, 0, 0, 0, time.UTC))
	sum7, ran7 := sched.Tick(ctx)
	if !ran7 || sum7.Saved != 0 || sum7.Skipped != 1 || sum7.Unchanged != 1 || len(sum7.Errors) != 0 {
		t.Fatalf("Day 7 unchanged chat unexpected result: ran=%v sum=%+v", ran7, sum7)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 5)
	if items, err := cat.List(); err != nil || len(items) != 5 {
		t.Fatalf("Day 7 catalog expected 5 items (no duplicate), got len=%d err=%v", len(items), err)
	}
	if st := sched.Status(); st.LastError != "" || st.LastRunAt != "2027-01-01T16:00:00Z" {
		t.Fatalf("Day 7 unexpected status: %+v", st)
	}

	// Verify library sync ran on Days 1, 2, 3, and 6 (skipped offline Day 4, failed Day 5, unchanged Day 7).
	envMu.Lock()
	gotSynced := len(syncedIDs)
	envMu.Unlock()
	if gotSynced != 4 {
		t.Fatalf("expected 4 online library syncs (Days 1, 2, 3, 6), got %d", gotSynced)
	}
}

// TestDailyAutoSave_PreFlightDiskFullRecordsHonestFailure verifies that pre-flight
// disk-space exhaustion (0 bytes free) writes zero temp/corrupt files and records
// the exact honest PlainAutoSaveError(syscall.ENOSPC) message.
func TestDailyAutoSave_PreFlightDiskFullRecordsHonestFailure(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")
	space := &fakeDiskSpace{avail: 0}
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	sched := NewDailyAutoSave(
		prefsDir,
		backupRoot,
		func(_ context.Context) ([]CellSnapshotRequest, error) {
			return []CellSnapshotRequest{{
				OwnedByMe:     true,
				InlineHistory: []byte(`{"role":"user","text":"hello"}` + "\n"),
				Metadata:      Metadata{Name: "preflight-chat", Program: ProgramCodex, Computer: "pc1"},
			}}, nil
		},
		WithNowFn(func() time.Time { return now }),
		WithDiskSpaceChecker(space),
	)
	if _, err := sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled failed: %v", err)
	}
	sum, ran := sched.Tick(context.Background())
	if !ran || sum.Saved != 0 || len(sum.Errors) != 1 || sum.Errors[0] != PlainAutoSaveError(syscall.ENOSPC) {
		t.Fatalf("unexpected pre-flight ENOSPC result: ran=%v sum=%+v", ran, sum)
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 0)
	if st := sched.Status(); st.LastError != PlainAutoSaveError(syscall.ENOSPC) {
		t.Fatalf("Status.LastError = %q, want %q", st.LastError, PlainAutoSaveError(syscall.ENOSPC))
	}
}

// TestDailyAutoSave_DefaultModeUnchangedChatRecordsSingleCleanCopy verifies that
// without WithSkipUnchanged, an unchanged chat on Day 7 records a single clean copy
// and does not duplicate on further ticks within 24h.
func TestDailyAutoSave_DefaultModeUnchangedChatRecordsSingleCleanCopy(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)

	sched := NewDailyAutoSave(
		prefsDir,
		backupRoot,
		func(_ context.Context) ([]CellSnapshotRequest, error) {
			return []CellSnapshotRequest{{
				OwnedByMe:     true,
				InlineHistory: []byte(`{"role":"user","text":"unchanged"}` + "\n"),
				Metadata:      Metadata{Name: "steady-chat", Program: ProgramClaudeCode, Computer: "pc1"},
			}}, nil
		},
		WithNowFn(func() time.Time { return now }),
	)
	if _, err := sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled failed: %v", err)
	}
	// Day 6
	if sum, ran := sched.Tick(context.Background()); !ran || sum.Saved != 1 {
		t.Fatalf("Day 6 expected 1 saved, got ran=%v sum=%+v", ran, sum)
	}
	// Day 7 (+24h), unchanged content
	now = now.Add(24 * time.Hour)
	if sum, ran := sched.Tick(context.Background()); !ran || sum.Saved != 1 {
		t.Fatalf("Day 7 default mode expected 1 clean copy, got ran=%v sum=%+v", ran, sum)
	}
	// Same day (+2h) -> no duplicate
	now = now.Add(2 * time.Hour)
	if _, ran := sched.Tick(context.Background()); ran {
		t.Fatal("Day 7 second tick within 24h must not duplicate")
	}
	verifyAllSnapshotsHealthy(t, backupRoot, 2)
}
