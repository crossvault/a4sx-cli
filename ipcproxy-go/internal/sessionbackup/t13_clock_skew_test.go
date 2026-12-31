package sessionbackup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestT13DailyAutoSaveForwardThenBackwardJumpDoesNotStick(t *testing.T) {
	prefsDir := t.TempDir()
	backupRoot := t.TempDir()

	// Start with clock jumped +10 years into the future.
	now := time.Date(2036, 12, 26, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	runs := 0
	enum := func(ctx context.Context) ([]CellSnapshotRequest, error) {
		runs++
		return []CellSnapshotRequest{
			{
				OwnedByMe: true,
				Metadata: Metadata{
					Name:     "ClockSkewCell",
					Program:  ProgramClaudeCode,
					CellName: "clock-skew-cell",
				},
				InlineHistory: []byte("{\"role\":\"user\",\"text\":\"clock test\"}\n"),
			},
		}, nil
	}

	sched := NewDailyAutoSave(prefsDir, backupRoot, enum, WithNowFn(clock))
	if _, err := sched.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}

	// 1. First pass runs at +10 years (2036).
	sum, ran := sched.Tick(context.Background())
	if !ran || sum.Saved != 1 || runs != 1 {
		t.Fatalf("expected +10y pass to run: ran=%v sum=%+v runs=%d", ran, sum, runs)
	}
	stFuture := sched.Status()
	if stFuture.LastRunAt != "2036-12-26T10:00:00Z" {
		t.Fatalf("LastRunAt = %q, want 2036-12-26T10:00:00Z", stFuture.LastRunAt)
	}

	// 2. Clock jumps BACKWARD -10 years to real time (2026).
	now = time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// Status must NOT report NextRunAt 10 years in the future; it is due now.
	stBack := sched.Status()
	if stBack.NextRunAt != "2026-12-26T10:00:00Z" {
		t.Fatalf("Status().NextRunAt after backward jump = %q, want %q", stBack.NextRunAt, "2026-12-26T10:00:00Z")
	}

	// Tick MUST NOT be permanently stuck; it must run and re-anchor LastRunAt.
	sum, ran = sched.Tick(context.Background())
	if !ran || sum.Saved != 1 || runs != 2 {
		t.Fatalf("DailyAutoSave got stuck after +10y -> real-time backward jump: ran=%v sum=%+v runs=%d", ran, sum, runs)
	}
	if got := sched.Status().LastRunAt; got != "2026-12-26T10:00:00Z" {
		t.Fatalf("LastRunAt not re-anchored after backward jump: got %q", got)
	}

	// 3. Normal cadence is restored: +1h skips, +24h runs.
	now = now.Add(1 * time.Hour)
	if _, ran := sched.Tick(context.Background()); ran {
		t.Fatalf("expected Tick to skip 1h after re-anchored pass")
	}
	now = now.Add(23 * time.Hour)
	if _, ran := sched.Tick(context.Background()); !ran || runs != 3 {
		t.Fatalf("expected Tick to run after 24h: ran=%v runs=%d", ran, runs)
	}

	// 4. Clock jumps -5 years (2021) -> runs immediately and re-anchors.
	now = time.Date(2021, 12, 26, 10, 0, 0, 0, time.UTC)
	if _, ran := sched.Tick(context.Background()); !ran || runs != 4 {
		t.Fatalf("expected Tick to run on -5y backward jump: ran=%v runs=%d", ran, runs)
	}

	// 5. Clock jumps to epoch 0 (1970-01-01T00:00:00Z) -> runs and respects 24h cadence.
	now = time.Unix(0, 0).UTC()
	if _, ran := sched.Tick(context.Background()); !ran || runs != 5 {
		t.Fatalf("expected Tick to run at epoch 0: ran=%v runs=%d", ran, runs)
	}
	now = time.Unix(3600, 0).UTC()
	if _, ran := sched.Tick(context.Background()); ran {
		t.Fatalf("expected Tick to skip 1h after epoch-0 run")
	}

	// 6. Malformed / empty LastRunAt and overflowing IntervalHours in prefs file.
	for _, badTS := range []string{"", "not-a-date", "Invalid Date", "2026-13-45T99:99:99Z", "99999-01-01T00:00:00Z"} {
		now = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
		if err := SaveAutoSavePrefs(prefsDir, AutoSavePrefs{
			Enabled:       true,
			LastRunAt:     badTS,
			IntervalHours: 999999999, // would overflow int64 time.Duration if uncapped
		}); err != nil {
			t.Fatalf("SaveAutoSavePrefs: %v", err)
		}
		st := sched.Status()
		if st.LastRunAt != "" || st.NextRunAt != "" {
			t.Fatalf("Status() leaked malformed timestamp %q: %+v", badTS, st)
		}
		prevRuns := runs
		if _, ran := sched.Tick(context.Background()); !ran || runs != prevRuns+1 {
			t.Fatalf("Tick failed to recover from malformed LastRunAt=%q: ran=%v", badTS, ran)
		}
	}

	// 7. Non-UTC timezone offset / DST skew: UTC comparison prevents spurious re-runs.
	plus530 := time.FixedZone("IST", 5*3600+30*60)
	minus0800 := time.FixedZone("PST", -8*3600)
	now = time.Date(2026, 3, 8, 12, 0, 0, 0, plus530) // DST spring-forward day in US
	if err := SaveAutoSavePrefs(prefsDir, AutoSavePrefs{
		Enabled:       true,
		LastRunAt:     now.Add(-2 * time.Hour).In(minus0800).Format(time.RFC3339),
		IntervalHours: 24,
	}); err != nil {
		t.Fatalf("SaveAutoSavePrefs TZ: %v", err)
	}
	if _, ran := sched.Tick(context.Background()); ran {
		t.Fatalf("expected Tick to skip when only 2h elapsed across TZ/DST skew")
	}
}

func TestT13RecordLibraryVersionNeverEvictsNewestOnBackwardClockJump(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	makeFullItem := func(anchor time.Time) SavedItem {
		vers := []SavedVersion{
			{VersionID: "v5", SavedAt: anchor.Add(-1 * time.Hour), ContentHash: "h5"},
			{VersionID: "v4", SavedAt: anchor.Add(-24 * time.Hour), ContentHash: "h4"},
			{VersionID: "v3", SavedAt: anchor.Add(-48 * time.Hour), ContentHash: "h3"},
			{VersionID: "v2", SavedAt: anchor.Add(-72 * time.Hour), ContentHash: "h2"},
			{VersionID: "v1", SavedAt: anchor.Add(-96 * time.Hour), ContentHash: "h1"},
		}
		return SavedItem{
			ID:              "srv-clock-1",
			Name:            "Clock jump item",
			Kind:            KindSession,
			Program:         ProgramCodex,
			SavedAt:         vers[0].SavedAt,
			StorageKind:     StorageLibrary,
			VersionCount:    5,
			MaxVersions:     5,
			OldestVersionAt: vers[4].SavedAt,
			Versions:        vers,
		}
	}

	cases := []struct {
		name     string
		anchor   time.Time
		next     SavedVersion
		wantEvID string
	}{
		{
			name:   "clock_jumped_minus_5_years",
			anchor: base,
			next: SavedVersion{
				VersionID:   "v6-minus5y",
				SavedAt:     base.AddDate(-5, 0, 0),
				ContentHash: "h6-minus5y",
			},
			wantEvID: "v1",
		},
		{
			name:   "clock_at_epoch_0",
			anchor: base,
			next: SavedVersion{
				VersionID:   "v6-epoch0",
				SavedAt:     time.Unix(0, 0).UTC(),
				ContentHash: "h6-epoch0",
			},
			wantEvID: "v1",
		},
		{
			name:   "zero_saved_at",
			anchor: base,
			next: SavedVersion{
				VersionID:   "v6-zero",
				SavedAt:     time.Time{},
				ContentHash: "h6-zero",
			},
			wantEvID: "v1",
		},
		{
			name:   "out_of_range_year_10050",
			anchor: base,
			next: SavedVersion{
				VersionID:   "v6-y10050",
				SavedAt:     time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
				ContentHash: "h6-y10050",
			},
			wantEvID: "v1",
		},
		{
			name:   "existing_saved_at_plus_10y_now_back_to_2026",
			anchor: base.AddDate(10, 0, 0),
			next: SavedVersion{
				VersionID:   "v6-back2026",
				SavedAt:     base,
				ContentHash: "h6-back2026",
			},
			wantEvID: "v1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			item := makeFullItem(tc.anchor)
			updated, evicted, created := RecordLibraryVersion(item, tc.next)
			if !created {
				t.Fatalf("expected new version to be created")
			}
			if evicted == nil || evicted.VersionID != tc.wantEvID {
				t.Fatalf("evicted = %+v, want %q (must NEVER evict newest version %q)", evicted, tc.wantEvID, tc.next.VersionID)
			}
			if len(updated.Versions) != 5 {
				t.Fatalf("len(Versions) = %d, want 5", len(updated.Versions))
			}
			if updated.Versions[0].VersionID != tc.next.VersionID {
				t.Fatalf("Versions[0] = %q, want newly recorded %q", updated.Versions[0].VersionID, tc.next.VersionID)
			}
			if updated.Versions[4].VersionID != "v2" || !updated.Versions[4].IsOldest || !updated.Versions[4].ReplacedNext {
				t.Fatalf("expected v2 marked IsOldest & ReplacedNext, got %+v", updated.Versions[4])
			}
		})
	}
}

func TestT13RetentionStatusWildClockJumpsAndInvalidTimestamps(t *testing.T) {
	origLocal := time.Local
	defer func() { time.Local = origLocal }()

	tzs := []*time.Location{
		time.UTC,
		time.FixedZone("EST-5", -5*3600),
		time.FixedZone("JST+9", 9*3600),
	}
	if ny, err := time.LoadLocation("America/New_York"); err == nil {
		tzs = append(tzs, ny)
	}

	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	nows := []time.Time{
		base,
		base.AddDate(-5, 0, 0), // -5 years
		base.AddDate(10, 0, 0), // +10 years
		time.Unix(0, 0).UTC(),  // epoch 0
		{},                     // zero time
		time.Date(10050, 6, 15, 12, 0, 0, 0, time.UTC), // year > 9999
		time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC),      // negative year
		time.Date(2026, 3, 8, 7, 30, 0, 0, time.UTC),   // US DST spring-forward
		time.Date(2026, 11, 1, 6, 30, 0, 0, time.UTC),  // US DST fall-back
	}

	items := []SavedItem{
		{
			ID:                "wild-1",
			Name:              "Wild timestamps",
			Kind:              KindSession,
			Program:           ProgramCodex,
			SavedAt:           time.Unix(0, 0).UTC(),
			StorageKind:       StorageLibrary,
			VersionCount:      5,
			MaxVersions:       5,
			OldestVersionAt:   time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
			DeletesOn:         base.Add(48 * time.Hour),
			LastCheckedAt:     time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC),
			IsLastLibraryCopy: true,
			Offline:           true,
			Versions: []SavedVersion{
				{VersionID: "v3", SavedAt: base.AddDate(10, 0, 0)},
				{VersionID: "v2", SavedAt: time.Time{}},
				{VersionID: "v1", SavedAt: base.AddDate(-5, 0, 0)},
			},
		},
		{
			ID:            "wild-2",
			Name:          "Out of range deletes_on",
			Kind:          KindCell,
			Program:       ProgramClaudeCode,
			SavedAt:       time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
			StorageKind:   StorageLibrary,
			VersionCount:  2,
			MaxVersions:   5,
			DeletesOn:     time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
			LastCheckedAt: time.Unix(0, 0).UTC(),
			Offline:       true,
		},
		{
			ID:           "wild-3",
			Name:         "All zero times",
			Kind:         KindSession,
			Program:      ProgramGrok,
			StorageKind:  StorageLibrary,
			VersionCount: 5,
			MaxVersions:  5,
			Offline:      true,
		},
	}

	assertSafeStr := func(t *testing.T, label, val string) {
		t.Helper()
		low := strings.ToLower(val)
		if strings.Contains(low, "invalid date") || strings.Contains(low, "nan") || strings.Contains(val, "Deletes  unless") {
			t.Fatalf("%s produced unsafe string %q", label, val)
		}
	}
	assertOptionalRFC3339 := func(t *testing.T, label, val string) {
		t.Helper()
		if val == "" {
			return
		}
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			t.Fatalf("%s = %q is not valid RFC3339: %v", label, val, err)
		}
	}

	for _, tz := range tzs {
		time.Local = tz
		for _, now := range nows {
			for _, it := range items {
				rep := RetentionStatus(it, now)
				assertOptionalRFC3339(t, "OldestVersionAt", rep.OldestVersionAt)
				assertOptionalRFC3339(t, "DeletesOn", rep.DeletesOn)
				assertOptionalRFC3339(t, "LastCheckedAt", rep.LastCheckedAt)
				assertSafeStr(t, "OldestVersionLabel", rep.OldestVersionLabel)
				assertSafeStr(t, "CapacityWarning", rep.CapacityWarning)
				assertSafeStr(t, "DeletesOnDate", rep.DeletesOnDate)
				assertSafeStr(t, "DeletesOnLabel", rep.DeletesOnLabel)
				assertSafeStr(t, "LastCheckedLabel", rep.LastCheckedLabel)

				when := FormatSavedWhen(it.SavedAt, now)
				assertSafeStr(t, "FormatSavedWhen", when)
				exact := FormatExactLocalTimestamp(it.SavedAt)
				assertSafeStr(t, "FormatExactLocalTimestamp", exact)

				ann := AnnotatedVersions(it, now)
				for _, v := range ann {
					assertSafeStr(t, "version.FormatSavedWhen", FormatSavedWhen(v.SavedAt, now))
					assertSafeStr(t, "version.FormatExactLocalTimestamp", FormatExactLocalTimestamp(v.SavedAt))
				}
			}
		}
	}
}

func TestT13CatalogResilientToMalformedAndEmptyTimestamps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cat := NewCatalog(dir)

	// Write catalog.json with empty, invalid RFC3339, epoch 0, +10y, -5y, and non-UTC TZ timestamps.
	raw := `{
  "version": 1,
  "items": [
    {
      "id": "empty-ts",
      "name": "Empty timestamp item",
      "kind": "session",
      "program": "Claude Code",
      "saved_at": "",
      "deletes_on": "",
      "oldest_version_at": "",
      "last_checked_at": "",
      "computer_name": "pc-1",
      "storage_kind": "library",
      "version_count": 2,
      "max_versions": 5,
      "versions": [
        {"version_id": "v1", "saved_at": "", "deletes_on": "not-a-date"},
        {"version_id": "v2", "saved_at": "2026-12-26T12:00:00+02:00"}
      ]
    },
    {
      "id": "malformed-ts",
      "name": "Malformed timestamp item",
      "kind": "cell",
      "program": "Codex",
      "saved_at": "Invalid Date",
      "deletes_on": "2026-13-45T99:99:99Z",
      "oldest_version_at": "garbage",
      "last_checked_at": "99999-01-01T00:00:00Z",
      "computer_name": "pc-2",
      "storage_kind": "library",
      "offline": true
    },
    {
      "id": "epoch-zero",
      "name": "Epoch zero item",
      "kind": "session",
      "program": "Grok",
      "saved_at": "1970-01-01T00:00:00Z",
      "computer_name": "pc-3"
    },
    {
      "id": "future-10y",
      "name": "Future 10y item",
      "kind": "session",
      "program": "Antigravity",
      "saved_at": "2036-12-26T10:00:00Z",
      "computer_name": "pc-4"
    }
  ]
}`
	if err := os.WriteFile(cat.IndexPath(), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	items, err := cat.List()
	if err != nil {
		t.Fatalf("Catalog.List failed on malformed/empty timestamps: %v", err)
	}
	if len(items) != 4 {
		t.Fatalf("expected 4 items, got %d", len(items))
	}
	// Newest-first: future-10y (2036) -> epoch-zero (1970) -> empty-ts / malformed-ts (zero).
	if items[0].ID != "future-10y" || items[1].ID != "epoch-zero" {
		t.Fatalf("unexpected sort order: %+v", []string{items[0].ID, items[1].ID, items[2].ID, items[3].ID})
	}

	// Verify malformed item degrades gracefully in RetentionStatus and formatting.
	mal, err := cat.Get("malformed-ts")
	if err != nil {
		t.Fatalf("Get(malformed-ts): %v", err)
	}
	if !mal.SavedAt.IsZero() || !mal.DeletesOn.IsZero() || !mal.OldestVersionAt.IsZero() || !mal.LastCheckedAt.IsZero() {
		t.Fatalf("expected malformed timestamps to degrade to zero, got %+v", mal)
	}
	rep := RetentionStatus(mal, time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC))
	if rep.LastCheckedLabel != "Last checked time unavailable" || rep.DeletesOnLabel != "" {
		t.Fatalf("unexpected RetentionStatus on malformed item: %+v", rep)
	}

	// Verify empty-ts item's valid version with +02:00 offset was normalized to UTC.
	emp, err := cat.Get("empty-ts")
	if err != nil {
		t.Fatalf("Get(empty-ts): %v", err)
	}
	if len(emp.Versions) != 2 || !emp.Versions[0].SavedAt.IsZero() || emp.Versions[1].SavedAt.Format(time.RFC3339) != "2026-12-26T10:00:00Z" {
		t.Fatalf("unexpected versions on empty-ts: %+v", emp.Versions)
	}

	// Upserting an item with out-of-range years must NOT fail JSON marshaling.
	up, err := cat.Upsert(SavedItem{
		Name:            "Year 10050 item",
		Kind:            KindSession,
		Program:         ProgramCodex,
		SavedAt:         time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
		DeletesOn:       time.Date(-5, 1, 1, 0, 0, 0, 0, time.UTC),
		OldestVersionAt: time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
		LastCheckedAt:   time.Date(-10, 1, 1, 0, 0, 0, 0, time.UTC),
		ComputerName:    "pc-5",
	})
	if err != nil {
		t.Fatalf("Upsert with out-of-range years failed: %v", err)
	}
	if !IsValidTimestamp(up.SavedAt) || !up.DeletesOn.IsZero() || !up.OldestVersionAt.IsZero() || !up.LastCheckedAt.IsZero() {
		t.Fatalf("expected out-of-range timestamps to be sanitized: %+v", up)
	}
	if _, err := json.Marshal(up); err != nil {
		t.Fatalf("json.Marshal(up) failed: %v", err)
	}

	// Truly corrupt JSON must still return ErrCorruptCatalog.
	corruptCat := NewCatalog(filepath.Join(t.TempDir(), "saved-sessions"))
	if err := os.MkdirAll(corruptCat.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptCat.IndexPath(), []byte("{broken json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := corruptCat.List(); !errors.Is(err, ErrCorruptCatalog) {
		t.Fatalf("expected ErrCorruptCatalog on broken JSON, got %v", err)
	}
}
