package sessionbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type stubDiskSpaceChecker struct {
	avail uint64
	err   error
}

func (s stubDiskSpaceChecker) AvailableBytes(_ string) (uint64, error) {
	return s.avail, s.err
}

func TestAutoSaveStatusPersistsSuccessAcrossRestart(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")

	now := time.Date(2026, 12, 26, 9, 15, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	enumerator := func(_ context.Context) ([]CellSnapshotRequest, error) {
		return []CellSnapshotRequest{
			{
				OwnedByMe:     true,
				InlineHistory: []byte(`{"role":"user","text":"daily status test"}` + "\n"),
				Metadata:      Metadata{Name: "alpha-cell", Program: "Claude Code", Computer: "workstation"},
			},
		}, nil
	}

	sched := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))
	if _, err := sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}

	// Before first run: clear status saying it has not run yet.
	before := sched.Status()
	if before.LastAutoSaveStatus != "Automatic backup has not run yet." {
		t.Fatalf("unexpected pre-run LastAutoSaveStatus: %q", before.LastAutoSaveStatus)
	}

	sum, ran := sched.Tick(context.Background())
	if !ran || sum.Saved != 1 || len(sum.Errors) != 0 {
		t.Fatalf("expected successful tick, got ran=%v summary=%+v", ran, sum)
	}

	// Simulate app restart with a fresh scheduler instance reading session-autosave.json.
	restarted := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))
	st := restarted.Status()
	wantTS := now.Format(time.RFC3339)
	if st.LastAttemptAt != wantTS {
		t.Errorf("LastAttemptAt = %q, want %q", st.LastAttemptAt, wantTS)
	}
	if st.LastSuccessAt != wantTS {
		t.Errorf("LastSuccessAt = %q, want %q", st.LastSuccessAt, wantTS)
	}
	if st.LastError != "" {
		t.Errorf("LastError = %q, want empty", st.LastError)
	}
	if !strings.HasPrefix(st.LastAutoSaveStatus, "Today's automatic backup succeeded at ") {
		t.Errorf("unexpected same-day LastAutoSaveStatus: %q", st.LastAutoSaveStatus)
	}

	// Simulate sleep/restart the next day before the next run has happened.
	nextDay := now.Add(25 * time.Hour)
	afterSleep := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(func() time.Time { return nextDay }))
	stNext := afterSleep.Status()
	if !strings.HasPrefix(stNext.LastAutoSaveStatus, "Last automatic backup succeeded: ") {
		t.Errorf("unexpected next-day LastAutoSaveStatus: %q", stNext.LastAutoSaveStatus)
	}
	if stNext.LastSuccessAt != wantTS {
		t.Errorf("LastSuccessAt changed across sleep: %q", stNext.LastSuccessAt)
	}
}

func TestAutoSaveStatusPersistsDiskFullFailureAcrossRestart(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")

	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	enumerator := func(_ context.Context) ([]CellSnapshotRequest, error) {
		return []CellSnapshotRequest{
			{
				OwnedByMe:     true,
				InlineHistory: []byte(`{"role":"user","text":"hello"}` + "\n"),
				Metadata:      Metadata{Name: "my-cell", Program: "Claude Code", Computer: "pc1"},
			},
		}, nil
	}

	// Day 1: succeeds.
	day1Sched := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))
	if _, err := day1Sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if sum, ran := day1Sched.Tick(context.Background()); !ran || sum.Saved != 1 {
		t.Fatalf("day 1 tick failed: ran=%v sum=%+v", ran, sum)
	}
	day1TS := now.Format(time.RFC3339)

	// Day 2: drive is full (0 bytes available).
	now = now.Add(24 * time.Hour)
	day2TS := now.Format(time.RFC3339)
	fullDiskSched := NewDailyAutoSave(
		prefsDir,
		backupRoot,
		enumerator,
		WithNowFn(clock),
		WithDiskSpaceChecker(stubDiskSpaceChecker{avail: 0}),
	)
	sum2, ran := fullDiskSched.Tick(context.Background())
	if !ran || sum2.Saved != 0 || len(sum2.Errors) != 1 {
		t.Fatalf("expected day 2 disk-full failure, got ran=%v sum=%+v", ran, sum2)
	}

	// Restart app and inspect persisted status.
	restarted := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))
	st := restarted.Status()
	wantErr := "Today's automatic backup did not run: not enough free space on this drive."
	if st.LastError != wantErr {
		t.Errorf("LastError = %q, want %q", st.LastError, wantErr)
	}
	if st.LastAutoSaveStatus != wantErr {
		t.Errorf("LastAutoSaveStatus = %q, want %q", st.LastAutoSaveStatus, wantErr)
	}
	if st.LastAttemptAt != day2TS {
		t.Errorf("LastAttemptAt = %q, want %q", st.LastAttemptAt, day2TS)
	}
	if st.LastSuccessAt != day1TS {
		t.Errorf("LastSuccessAt = %q, want preserved day 1 %q", st.LastSuccessAt, day1TS)
	}

	// Verify session-autosave.json on disk contains the fields and zero raw OS error strings.
	raw, err := os.ReadFile(filepath.Join(prefsDir, AutoSavePrefsFilename))
	if err != nil {
		t.Fatalf("read session-autosave.json: %v", err)
	}
	rawStr := string(raw)
	for _, forbidden := range []string{"ENOSPC", "no space left on device", "syscall", backupRoot} {
		if strings.Contains(rawStr, forbidden) {
			t.Errorf("raw/internal text %q leaked into session-autosave.json: %s", forbidden, rawStr)
		}
	}

	// Day 3: user frees disk space; next run succeeds and clears LastError.
	now = now.Add(24 * time.Hour)
	day3TS := now.Format(time.RFC3339)
	recovered := NewDailyAutoSave(prefsDir, backupRoot, enumerator, WithNowFn(clock))
	sum3, ran := recovered.Tick(context.Background())
	if !ran || sum3.Saved != 1 || len(sum3.Errors) != 0 {
		t.Fatalf("day 3 recovery tick failed: ran=%v sum=%+v", ran, sum3)
	}
	st3 := recovered.Status()
	if st3.LastError != "" {
		t.Errorf("expected LastError cleared on recovery, got %q", st3.LastError)
	}
	if st3.LastSuccessAt != day3TS || st3.LastAttemptAt != day3TS {
		t.Errorf("expected day 3 timestamps %q, got attempt=%q success=%q", day3TS, st3.LastAttemptAt, st3.LastSuccessAt)
	}
	if !strings.HasPrefix(st3.LastAutoSaveStatus, "Today's automatic backup succeeded at ") {
		t.Errorf("unexpected recovered LastAutoSaveStatus: %q", st3.LastAutoSaveStatus)
	}
}

func TestPlainAutoSaveErrorNeverExposesRawOSError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "nil",
			err:  nil,
			want: "",
		},
		{
			name: "disk full sentinel",
			err:  fmt.Errorf("write /secret/path: %w", ErrDiskFull),
			want: "Today's automatic backup did not run: not enough free space on this drive.",
		},
		{
			name: "syscall ENOSPC",
			err:  &os.PathError{Op: "write", Path: "/home/alice/file", Err: syscall.ENOSPC},
			want: "Today's automatic backup did not run: not enough free space on this drive.",
		},
		{
			name: "permission denied",
			err:  &os.PathError{Op: "open", Path: "/private/backup", Err: os.ErrPermission},
			want: "Today's automatic backup did not run: permission was denied for the backup folder.",
		},
		{
			name: "connection error",
			err:  &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")},
			want: "Today's automatic backup did not run: the connection dropped before it could finish.",
		},
		{
			name: "context canceled",
			err:  context.Canceled,
			want: "Today's automatic backup did not run: the backup was interrupted before it finished.",
		},
		{
			name: "missing folder",
			err:  ErrEmptyBackupRoot,
			want: "Today's automatic backup did not run: the backup folder is not available.",
		},
		{
			name: "unknown raw OS error with path and secret",
			err:  errors.New("open /Users/alice/Bearer sk-ant-api03-SECRET1234567890: input/output error"),
			want: "Today's automatic backup did not run: could not finish saving your chats.",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := PlainAutoSaveError(tc.err)
			if got != tc.want {
				t.Fatalf("PlainAutoSaveError(%v) = %q, want %q", tc.err, got, tc.want)
			}
			for _, leak := range []string{"/Users/", "/home/", "/secret/", "/private/", "ENOSPC", "sk-ant-", "input/output error"} {
				if strings.Contains(got, leak) {
					t.Errorf("PlainAutoSaveError leaked %q in %q", leak, got)
				}
			}
		})
	}
}

func TestAutoSavePrefsAtomicWriteAndLegacyBackfill(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")

	// Write a legacy session-autosave.json with only last_run_at.
	if err := os.MkdirAll(prefsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{
		"enabled":     true,
		"last_run_at": "2026-12-25T10:00:00Z",
	}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(prefsDir, AutoSavePrefsFilename), b, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded := LoadAutoSavePrefs(prefsDir)
	if loaded.LastAttemptAt != "2026-12-25T10:00:00Z" || loaded.LastSuccessAt != "2026-12-25T10:00:00Z" {
		t.Fatalf("legacy backfill failed: %+v", loaded)
	}

	// Verify SaveAutoSavePrefs leaves zero temporary staging files behind.
	loaded.LastError = "Today's automatic backup did not run: not enough free space on this drive."
	if err := SaveAutoSavePrefs(prefsDir, loaded); err != nil {
		t.Fatalf("SaveAutoSavePrefs: %v", err)
	}
	entries, err := os.ReadDir(prefsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != AutoSavePrefsFilename {
		t.Fatalf("unexpected files in prefsDir after atomic save: %v", entries)
	}
}

func TestAutoSaveConcurrentStatusAndRunRace(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	prefsDir := filepath.Join(tmp, "prefs")
	backupRoot := filepath.Join(tmp, "backups")

	sched := NewDailyAutoSave(prefsDir, backupRoot, func(_ context.Context) ([]CellSnapshotRequest, error) {
		return []CellSnapshotRequest{
			{
				OwnedByMe:     true,
				InlineHistory: []byte(`{"role":"user","text":"concurrent"}` + "\n"),
				Metadata:      Metadata{Name: "race-cell", Program: "Claude Code", Computer: "pc1"},
			},
		}, nil
	})
	if _, err := sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if idx%2 == 0 {
					_ = sched.RunOnce(context.Background())
				} else {
					_ = sched.Status()
				}
			}
		}(i)
	}
	wg.Wait()
}
