package sessionbackup

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// RetentionReport holds the pure retention and expiry cues for a SavedItem.
//
// Deletion dates are ONLY surfaced when confirmed by the server (SavedItem.DeletesOn);
// expiry is never fabricated from SavedAt alone.
type RetentionReport struct {
	StorageKind        string `json:"storage_kind"`
	StorageLabel       string `json:"storage_label"`
	VersionCount       int    `json:"version_count,omitempty"`
	MaxVersions        int    `json:"max_versions,omitempty"`
	VersionSummary     string `json:"version_summary,omitempty"`
	AtCapacity         bool   `json:"at_capacity"`
	EvictsOnNextBackup bool   `json:"evicts_on_next_backup"`
	CapacityWarning    string `json:"capacity_warning,omitempty"`
	OldestVersionAt    string `json:"oldest_version_at,omitempty"`
	OldestVersionLabel string `json:"oldest_version_label,omitempty"`
	OldestVersionNote  string `json:"oldest_version_note,omitempty"`
	UnchangedLabel     string `json:"unchanged_label,omitempty"`
	DeletesOn          string `json:"deletes_on,omitempty"`
	DeletesOnDate      string `json:"deletes_on_date,omitempty"`
	DeletesOnLabel     string `json:"deletes_on_label,omitempty"`
	ExpiringSoon       bool   `json:"expiring_soon"`
	LastCopyLabel      string `json:"last_copy_label,omitempty"`
	Offline            bool   `json:"offline"`
	LastCheckedAt      string `json:"last_checked_at,omitempty"`
	LastCheckedLabel   string `json:"last_checked_label,omitempty"`
	PreserveAction     string `json:"preserve_action,omitempty"`
}

// StorageDisplayLabel returns the human-readable storage label for a storage kind.
func StorageDisplayLabel(kind string) string {
	switch kind {
	case StorageLibrary:
		return "Private library"
	case StorageEncryptedFile:
		return "Encrypted file"
	default:
		return "On this computer"
	}
}

// RetentionStatus computes the G4 retention, capacity, expiry, and offline cues
// for item relative to now. It is completely pure and never fabricates DeletesOn
// from SavedAt when the server has not confirmed an expiry timestamp.
func RetentionStatus(item SavedItem, now time.Time) RetentionReport {
	storageKind := EffectiveStorageKind(item)
	rep := RetentionReport{
		StorageKind:  storageKind,
		StorageLabel: StorageDisplayLabel(storageKind),
		Offline:      item.Offline,
	}

	verCount := item.VersionCount
	if verCount <= 0 && len(item.Versions) > 0 {
		verCount = len(item.Versions)
	}
	maxVer := item.MaxVersions
	if maxVer < 0 {
		maxVer = 0
	}
	rep.VersionCount = verCount
	rep.MaxVersions = maxVer
	if maxVer > 0 && verCount > 0 {
		rep.VersionSummary = fmt.Sprintf("%d of %d versions", verCount, maxVer)
	}

	oldestAt := oldestVersionTime(item)
	if IsValidTimestamp(oldestAt) {
		rep.OldestVersionAt = oldestAt.UTC().Format(time.RFC3339)
		rep.OldestVersionLabel = FormatAbsoluteLocalDateTime(oldestAt, now)
	}

	if item.HasUnchangedCopy {
		rep.UnchangedLabel = "No new changes since last backup"
	}

	if maxVer > 0 && verCount >= maxVer {
		rep.AtCapacity = true
		if !item.HasUnchangedCopy {
			rep.EvictsOnNextBackup = true
			if rep.OldestVersionLabel != "" {
				rep.CapacityWarning = fmt.Sprintf("A new version replaces the oldest · %s", rep.OldestVersionLabel)
			} else {
				rep.CapacityWarning = "A new version replaces the oldest"
			}
			rep.OldestVersionNote = "Replaced next"
		}
	}

	// Local copies on this computer never expire automatically.
	// Server-backed copies only show an expiry date when server-confirmed (never fabricated).
	if storageKind != StorageLocal && IsValidTimestamp(item.DeletesOn) {
		rep.DeletesOn = item.DeletesOn.UTC().Format(time.RFC3339)
		rep.DeletesOnDate = FormatAbsoluteLocalDate(item.DeletesOn, now)
		if rep.DeletesOnDate != "" {
			rep.DeletesOnLabel = fmt.Sprintf("Deletes %s unless used", rep.DeletesOnDate)
		}
		if IsValidTimestamp(now) && item.DeletesOn.Sub(now) <= ExpiringSoonWindow {
			rep.ExpiringSoon = true
		}
	}

	if item.IsLastLibraryCopy {
		rep.LastCopyLabel = "Last library copy"
	}

	if IsValidTimestamp(item.LastCheckedAt) {
		rep.LastCheckedAt = item.LastCheckedAt.UTC().Format(time.RFC3339)
	}
	if item.Offline {
		if IsValidTimestamp(item.LastCheckedAt) {
			rep.LastCheckedLabel = "Last checked " + FormatAbsoluteLocalDateTime(item.LastCheckedAt, now)
		} else {
			rep.LastCheckedLabel = "Last checked time unavailable"
		}
	}

	if storageKind == StorageLibrary && (rep.ExpiringSoon || item.IsLastLibraryCopy || rep.DeletesOn != "") {
		rep.PreserveAction = "Restore a local copy"
	}

	return rep
}

// AnnotatedVersions returns item.Versions sorted newest-first with IsOldest and
// ReplacedNext flags aligned to RetentionStatus(item, now).
func AnnotatedVersions(item SavedItem, now time.Time) []SavedVersion {
	if len(item.Versions) == 0 {
		return nil
	}
	rep := RetentionStatus(item, now)
	out := make([]SavedVersion, len(item.Versions))
	copy(out, item.Versions)
	sort.SliceStable(out, func(i, j int) bool {
		return versionNewerThan(out[i], out[j])
	})
	for i := range out {
		out[i].IsOldest = false
		out[i].ReplacedNext = false
	}
	oldestIdx := len(out) - 1
	out[oldestIdx].IsOldest = true
	if rep.EvictsOnNextBackup {
		out[oldestIdx].ReplacedNext = true
	}
	return out
}

// RecordLibraryVersion applies a backup attempt to a server-backed SavedItem.
//
//   - If next.ContentHash matches the latest stored version, it is treated as an
//     unchanged backup: no new version is added, nothing is evicted, and
//     HasUnchangedCopy is set to true so the UI avoids false eviction warnings.
//   - Otherwise, a distinct version is recorded at the head of Versions. When the
//     item exceeds MaxVersions (defaulting to DefaultServerMaxVersions if unset),
//     the oldest version is evicted and returned.
func RecordLibraryVersion(item SavedItem, next SavedVersion) (SavedItem, *SavedVersion, bool) {
	updated := item
	if strings.TrimSpace(updated.StorageKind) == "" {
		updated.StorageKind = StorageLibrary
	}
	if updated.MaxVersions <= 0 {
		updated.MaxVersions = DefaultServerMaxVersions
	}

	versions := make([]SavedVersion, len(item.Versions))
	copy(versions, item.Versions)
	sort.SliceStable(versions, func(i, j int) bool {
		return versionNewerThan(versions[i], versions[j])
	})

	nextHash := strings.TrimSpace(next.ContentHash)
	if nextHash != "" && len(versions) > 0 && strings.TrimSpace(versions[0].ContentHash) == nextHash {
		updated.Versions = versions
		updated.VersionCount = len(versions)
		updated.HasUnchangedCopy = true
		if len(versions) > 0 && IsValidTimestamp(versions[len(versions)-1].SavedAt) {
			updated.OldestVersionAt = versions[len(versions)-1].SavedAt.UTC()
		}
		markVersionFlags(updated.Versions, false)
		return updated, nil, false
	}

	if IsValidTimestamp(next.SavedAt) {
		next.SavedAt = next.SavedAt.UTC()
	} else {
		next.SavedAt = time.Time{}
	}
	if IsValidTimestamp(next.DeletesOn) {
		next.DeletesOn = next.DeletesOn.UTC()
	} else {
		next.DeletesOn = time.Time{}
	}

	// Evict from existing versions before inserting next so a backward clock jump
	// (e.g. -5 years, epoch 0, or zero SavedAt) can NEVER evict the newly saved version.
	var evicted *SavedVersion
	if len(versions) >= updated.MaxVersions {
		ev := versions[len(versions)-1]
		ev.IsOldest = false
		ev.ReplacedNext = false
		evicted = &ev
		keep := updated.MaxVersions - 1
		if keep < 0 {
			keep = 0
		}
		versions = versions[:keep]
	}

	versions = append([]SavedVersion{next}, versions...)

	updated.Versions = versions
	updated.VersionCount = len(versions)
	updated.HasUnchangedCopy = false
	if len(versions) > 0 {
		if IsValidTimestamp(versions[0].SavedAt) {
			updated.SavedAt = versions[0].SavedAt.UTC()
		}
		if IsValidTimestamp(versions[len(versions)-1].SavedAt) {
			updated.OldestVersionAt = versions[len(versions)-1].SavedAt.UTC()
		} else {
			updated.OldestVersionAt = time.Time{}
		}
	}
	markVersionFlags(updated.Versions, updated.VersionCount >= updated.MaxVersions)
	return updated, evicted, true
}

func markVersionFlags(versions []SavedVersion, evictsNext bool) {
	if len(versions) == 0 {
		return
	}
	for i := range versions {
		versions[i].IsOldest = false
		versions[i].ReplacedNext = false
	}
	last := len(versions) - 1
	versions[last].IsOldest = true
	versions[last].ReplacedNext = evictsNext
}

func versionNewerThan(a, b SavedVersion) bool {
	va := IsValidTimestamp(a.SavedAt)
	vb := IsValidTimestamp(b.SavedAt)
	if va != vb {
		return va
	}
	if !va {
		return false
	}
	return a.SavedAt.After(b.SavedAt)
}

func oldestVersionTime(item SavedItem) time.Time {
	var oldest time.Time
	if IsValidTimestamp(item.OldestVersionAt) {
		oldest = item.OldestVersionAt
	}
	for _, v := range item.Versions {
		if !IsValidTimestamp(v.SavedAt) {
			continue
		}
		if oldest.IsZero() || v.SavedAt.Before(oldest) {
			oldest = v.SavedAt
		}
	}
	return oldest
}
