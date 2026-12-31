package sessionbackup

import (
	"strings"
	"testing"
	"time"
)

func TestRetentionStatusFiveVersionsUnchangedAndSixthDistinct(t *testing.T) {
	// Pin UTC so formatted absolute local dates are deterministic across machines.
	origLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = origLocal }()

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	oldestAt := time.Date(2026, 12, 4, 9, 15, 0, 0, time.UTC)
	secondOldestAt := time.Date(2026, 12, 10, 14, 30, 0, 0, time.UTC)

	versions := []SavedVersion{
		{VersionID: "v5", SavedAt: time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC), ContentHash: "hash-5", ComputerName: "Windows PC"},
		{VersionID: "v4", SavedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), ContentHash: "hash-4", ComputerName: "MacBook"},
		{VersionID: "v3", SavedAt: time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC), ContentHash: "hash-3", ComputerName: "Windows PC"},
		{VersionID: "v2", SavedAt: secondOldestAt, ContentHash: "hash-2", ComputerName: "Windows PC"},
		{VersionID: "v1", SavedAt: oldestAt, ContentHash: "hash-1", ComputerName: "MacBook"},
	}

	item := SavedItem{
		ID:              "bak-5v",
		Name:            "Windows installer",
		Kind:            KindSession,
		Program:         ProgramCodex,
		SavedAt:         versions[0].SavedAt,
		ComputerName:    "Windows PC",
		StorageKind:     StorageLibrary,
		VersionCount:    5,
		MaxVersions:     DefaultServerMaxVersions,
		OldestVersionAt: oldestAt,
		Versions:        versions,
	}

	// 1. At capacity (5 of 5 versions): warns which oldest copy will be replaced and marks it "Replaced next".
	rep := RetentionStatus(item, now)
	if !rep.AtCapacity || !rep.EvictsOnNextBackup {
		t.Fatalf("expected AtCapacity & EvictsOnNextBackup, got %+v", rep)
	}
	if rep.VersionSummary != "5 of 5 versions" {
		t.Errorf("VersionSummary = %q, want %q", rep.VersionSummary, "5 of 5 versions")
	}
	wantWarn := "A new version replaces the oldest · 4 Dec, 09:15"
	if rep.CapacityWarning != wantWarn {
		t.Errorf("CapacityWarning = %q, want %q", rep.CapacityWarning, wantWarn)
	}
	if rep.OldestVersionNote != "Replaced next" {
		t.Errorf("OldestVersionNote = %q, want %q", rep.OldestVersionNote, "Replaced next")
	}
	ann := AnnotatedVersions(item, now)
	if len(ann) != 5 || !ann[4].IsOldest || !ann[4].ReplacedNext || ann[4].VersionID != "v1" {
		t.Fatalf("expected v1 marked IsOldest & ReplacedNext, got %+v", ann)
	}
	for i := 0; i < 4; i++ {
		if ann[i].ReplacedNext || ann[i].IsOldest {
			t.Errorf("version %d should not be oldest/replaced_next: %+v", i, ann[i])
		}
	}

	// 2. Unchanged backup: same ContentHash as latest -> does NOT create a new version or evict v1.
	unchangedItem, evicted, created := RecordLibraryVersion(item, SavedVersion{
		VersionID:   "v5-dup",
		SavedAt:     now,
		ContentHash: "hash-5",
	})
	if created || evicted != nil {
		t.Fatalf("unchanged backup must not create or evict: created=%v evicted=%+v", created, evicted)
	}
	if unchangedItem.VersionCount != 5 || len(unchangedItem.Versions) != 5 || !unchangedItem.HasUnchangedCopy {
		t.Fatalf("unexpected unchanged item state: %+v", unchangedItem)
	}
	unchangedRep := RetentionStatus(unchangedItem, now)
	if !unchangedRep.AtCapacity || unchangedRep.EvictsOnNextBackup {
		t.Fatalf("unchanged backup at capacity should not warn of eviction: %+v", unchangedRep)
	}
	if unchangedRep.CapacityWarning != "" || unchangedRep.OldestVersionNote != "" {
		t.Errorf("unchanged backup must omit eviction copy, got warn=%q note=%q", unchangedRep.CapacityWarning, unchangedRep.OldestVersionNote)
	}

	// 3. Sixth distinct version: evicts oldest (v1, 4 Dec) and shifts "Replaced next" to v2 (10 Dec).
	sixthItem, evicted6, created6 := RecordLibraryVersion(unchangedItem, SavedVersion{
		VersionID:    "v6",
		SavedAt:      now,
		ContentHash:  "hash-6",
		ComputerName: "Windows PC",
	})
	if !created6 || evicted6 == nil || evicted6.VersionID != "v1" {
		t.Fatalf("expected v6 created and v1 evicted, got created=%v evicted=%+v", created6, evicted6)
	}
	if sixthItem.VersionCount != 5 || len(sixthItem.Versions) != 5 {
		t.Fatalf("expected version count capped at 5, got %d / %d", sixthItem.VersionCount, len(sixthItem.Versions))
	}
	if !sixthItem.OldestVersionAt.Equal(secondOldestAt) {
		t.Fatalf("OldestVersionAt = %v, want %v", sixthItem.OldestVersionAt, secondOldestAt)
	}
	sixthRep := RetentionStatus(sixthItem, now)
	wantWarn6 := "A new version replaces the oldest · 10 Dec, 14:30"
	if sixthRep.CapacityWarning != wantWarn6 || sixthRep.OldestVersionNote != "Replaced next" {
		t.Errorf("unexpected 6th-version retention: %+v", sixthRep)
	}
	ann6 := AnnotatedVersions(sixthItem, now)
	if ann6[0].VersionID != "v6" || ann6[4].VersionID != "v2" || !ann6[4].ReplacedNext {
		t.Fatalf("expected v6 newest and v2 marked ReplacedNext, got %+v", ann6)
	}
}

func TestRetentionStatusExpiringTomorrowLastCopyAndNeverFabricated(t *testing.T) {
	origLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = origLocal }()

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	tomorrow := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	// Last library copy expiring tomorrow (<= 7 days).
	expiring := SavedItem{
		ID:                "bak-exp",
		Name:              "Release checklist",
		Kind:              KindSession,
		Program:           ProgramCodex,
		SavedAt:           now.Add(-29 * 24 * time.Hour),
		ComputerName:      "MacBook",
		StorageKind:       StorageLibrary,
		VersionCount:      1,
		MaxVersions:       DefaultServerMaxVersions,
		DeletesOn:         tomorrow,
		IsLastLibraryCopy: true,
	}
	rep := RetentionStatus(expiring, now)
	if !rep.ExpiringSoon {
		t.Fatalf("expected ExpiringSoon=true for tomorrow expiry, got %+v", rep)
	}
	if rep.DeletesOnLabel != "Deletes 27 Dec unless used" {
		t.Errorf("DeletesOnLabel = %q, want %q", rep.DeletesOnLabel, "Deletes 27 Dec unless used")
	}
	if rep.LastCopyLabel != "Last library copy" {
		t.Errorf("LastCopyLabel = %q, want %q", rep.LastCopyLabel, "Last library copy")
	}
	if rep.PreserveAction != "Restore a local copy" {
		t.Errorf("PreserveAction = %q, want %q", rep.PreserveAction, "Restore a local copy")
	}
	if rep.VersionSummary != "1 of 5 versions" {
		t.Errorf("VersionSummary = %q, want %q", rep.VersionSummary, "1 of 5 versions")
	}

	// Confirmed expiry > 7 days away: ExpiringSoon must be false, while DeletesOnLabel is still available for details.
	later := expiring
	later.DeletesOn = time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)
	laterRep := RetentionStatus(later, now)
	if laterRep.ExpiringSoon {
		t.Errorf("expected ExpiringSoon=false for 20 days away, got %+v", laterRep)
	}
	if laterRep.DeletesOnLabel != "Deletes 15 Jan 2027 unless used" {
		t.Errorf("DeletesOnLabel = %q, want %q", laterRep.DeletesOnLabel, "Deletes 15 Jan 2027 unless used")
	}

	// Missing server-confirmed DeletesOn: NEVER fabricate from SavedAt even if 29 days old!
	unconfirmed := expiring
	unconfirmed.DeletesOn = time.Time{}
	unconfRep := RetentionStatus(unconfirmed, now)
	if unconfRep.DeletesOn != "" || unconfRep.DeletesOnLabel != "" || unconfRep.ExpiringSoon {
		t.Fatalf("must NEVER fabricate expiry when DeletesOn is missing: %+v", unconfRep)
	}

	// Local copy never expires even if SavedAt is 60 days ago.
	localItem := SavedItem{
		ID:           "loc-1",
		Name:         "Local draft",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		SavedAt:      now.Add(-60 * 24 * time.Hour),
		ComputerName: "Windows PC",
		StorageKind:  StorageLocal,
	}
	localRep := RetentionStatus(localItem, now)
	if localRep.StorageKind != StorageLocal || localRep.ExpiringSoon || localRep.DeletesOnLabel != "" || localRep.VersionSummary != "" {
		t.Fatalf("unexpected retention on local copy: %+v", localRep)
	}
}

func TestRetentionStatusOfflineLastChecked(t *testing.T) {
	origLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = origLocal }()

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	checkedAt := time.Date(2026, 12, 26, 8, 30, 0, 0, time.UTC)

	offlineItem := SavedItem{
		ID:            "bak-off",
		Name:          "Offline library item",
		Kind:          KindCell,
		Program:       ProgramClaudeCode,
		SavedAt:       now.Add(-2 * time.Hour),
		ComputerName:  "Windows PC",
		StorageKind:   StorageLibrary,
		VersionCount:  3,
		MaxVersions:   5,
		DeletesOn:     now.Add(48 * time.Hour),
		LastCheckedAt: checkedAt,
		Offline:       true,
	}
	rep := RetentionStatus(offlineItem, now)
	if !rep.Offline {
		t.Fatalf("expected Offline=true, got %+v", rep)
	}
	if rep.LastCheckedLabel != "Last checked 26 Dec, 08:30" {
		t.Errorf("LastCheckedLabel = %q, want %q", rep.LastCheckedLabel, "Last checked 26 Dec, 08:30")
	}
	if !strings.HasPrefix(rep.DeletesOnLabel, "Deletes 28 Dec") || !rep.ExpiringSoon {
		t.Errorf("expected cached confirmed expiry to remain visible with offline label: %+v", rep)
	}

	// Online item does not show stale "Last checked" warning label.
	onlineItem := offlineItem
	onlineItem.Offline = false
	onlineRep := RetentionStatus(onlineItem, now)
	if onlineRep.LastCheckedLabel != "" {
		t.Errorf("online item should not emit offline LastCheckedLabel, got %q", onlineRep.LastCheckedLabel)
	}
}
