// Package sessionbackup manages the private local catalog of saved sessions and cells.
//
// Nothing in this package is shared, published, or sent over the mesh automatically.
// Index mutations use a cross-process file lock and atomic private-file replacement.
package sessionbackup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// KindSession represents a standalone saved conversation from a supported program.
	KindSession = "session"
	// KindCell represents a saved a4sx mesh cell (conversation + cell settings).
	KindCell = "cell"
)

const (
	// StorageLocal is a private copy stored only on this computer (does not expire).
	StorageLocal = "local"
	// StorageLibrary is a server-backed copy in the user's private library.
	StorageLibrary = "library"
	// StorageEncryptedFile is a local password-encrypted backup file.
	StorageEncryptedFile = "encrypted_file"
)

const (
	// DefaultServerMaxVersions is the default server-backed version cap per chat.
	DefaultServerMaxVersions = 5
	// DefaultServerRetentionDays is the default inactivity retention window for unused server backups.
	DefaultServerRetentionDays = 30
	// ExpiringSoonWindow is the lead time before server-confirmed deletion when list warnings appear.
	ExpiringSoonWindow = 7 * 24 * time.Hour
)

const (
	ProgramClaudeCode  = "Claude Code"
	ProgramCodex       = "Codex"
	ProgramOpenCode    = "OpenCode"
	ProgramGrok        = "Grok"
	ProgramAntigravity = "Antigravity"
	ProgramCursor      = "Cursor"
)

// SupportedPrograms lists every writable/restorable program accepted by the Saved catalog and restore flows.
// Cursor is intentionally excluded so it remains read-only in the Chats scanner.
var SupportedPrograms = []string{
	ProgramClaudeCode,
	ProgramCodex,
	ProgramOpenCode,
	ProgramGrok,
	ProgramAntigravity,
}

// ReadOnlyChatPrograms lists programs discovered strictly read-only by the Chats scanner.
var ReadOnlyChatPrograms = []string{
	ProgramCursor,
}

// ScanSupportedPrograms lists every program scanned by ScanLocalChats (writable + read-only).
var ScanSupportedPrograms = []string{
	ProgramClaudeCode,
	ProgramCodex,
	ProgramOpenCode,
	ProgramGrok,
	ProgramAntigravity,
	ProgramCursor,
}

var (
	// ErrNotFound is returned when a saved item ID is not in the catalog.
	ErrNotFound = errors.New("saved item not found")
	// ErrConfirmationRequired is returned when a destructive operation is called without explicit confirmation.
	ErrConfirmationRequired = errors.New("explicit confirmation is required before deleting a saved item")
	// ErrInvalidItem is returned when a saved item is missing required metadata or has unsupported values.
	ErrInvalidItem = errors.New("invalid saved item")
	// ErrCorruptCatalog is returned when the on-disk catalog JSON cannot be parsed.
	ErrCorruptCatalog = errors.New("saved catalog file is unreadable")
)

// SavedVersion describes one confirmed version of a saved backup (newest first).
type SavedVersion struct {
	VersionID    string    `json:"version_id,omitempty"`
	SavedAt      time.Time `json:"saved_at"`
	ComputerName string    `json:"computer_name,omitempty"`
	SizeBytes    int64     `json:"size_bytes,omitempty"`
	ContentHash  string    `json:"content_hash,omitempty"`
	DeletesOn    time.Time `json:"deletes_on,omitempty"`
	IsOldest     bool      `json:"is_oldest,omitempty"`
	ReplacedNext bool      `json:"replaced_next,omitempty"`
}

// SavedItem is one entry in the user's private local Saved catalog.
type SavedItem struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	Kind              string         `json:"kind"`
	Program           string         `json:"program"`
	SavedAt           time.Time      `json:"saved_at"`
	SizeBytes         int64          `json:"size_bytes"`
	ComputerName      string         `json:"computer_name"`
	SessionID         string         `json:"session_id,omitempty"`
	CellName          string         `json:"cell_name,omitempty"`
	SourcePath        string         `json:"source_path,omitempty"`
	SnapshotPath      string         `json:"snapshot_path,omitempty"`
	Encrypted         bool           `json:"encrypted"`
	ServerSnapshotID  string         `json:"server_snapshot_id,omitempty"`
	StorageKind       string         `json:"storage_kind,omitempty"`
	VersionCount      int            `json:"version_count,omitempty"`
	MaxVersions       int            `json:"max_versions,omitempty"`
	OldestVersionAt   time.Time      `json:"oldest_version_at,omitempty"`
	DeletesOn         time.Time      `json:"deletes_on,omitempty"`
	LastCheckedAt     time.Time      `json:"last_checked_at,omitempty"`
	IsLastLibraryCopy bool           `json:"is_last_library_copy,omitempty"`
	Offline           bool           `json:"offline,omitempty"`
	HasUnchangedCopy  bool           `json:"has_unchanged_copy,omitempty"`
	Versions          []SavedVersion `json:"versions,omitempty"`
}

// PreviewTurn is a single conversation turn shown when opening a saved item for inspection.
type PreviewTurn struct {
	Role      string `json:"role"`
	Text      string `json:"text"`
	Timestamp string `json:"timestamp,omitempty"`
}

// SavedItemDetail is returned by Inspect/Open for a saved item.
type SavedItemDetail struct {
	Item              SavedItem     `json:"item"`
	SnapshotAvailable bool          `json:"snapshot_available"`
	PreviewTurns      []PreviewTurn `json:"preview_turns,omitempty"`
	PreviewNote       string        `json:"preview_note,omitempty"`
}

// NormalizeProgram maps common case/spacing variants to the canonical display name
// for writable/restorable programs only. Read-only programs (such as Cursor) are rejected.
func NormalizeProgram(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "claude code", "claude-code", "claude", "claudecode", "claude-attach", "claude-desktop":
		return ProgramClaudeCode, nil
	case "codex", "openai codex", "openai-codex", "codex-cli", "codex cli", "codex-desktop":
		return ProgramCodex, nil
	case "opencode", "open code", "open-code":
		return ProgramOpenCode, nil
	case "grok", "grok-build", "grok build":
		return ProgramGrok, nil
	case "antigravity", "agy", "agy-attach":
		return ProgramAntigravity, nil
	default:
		return "", fmt.Errorf("%w: unsupported program %q", ErrInvalidItem, raw)
	}
}

// NormalizeScanProgram maps common case/spacing variants to the canonical display name
// for read-only chat discovery, including read-only programs such as Cursor.
func NormalizeScanProgram(raw string) (string, error) {
	if norm, err := NormalizeProgram(raw); err == nil {
		return norm, nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cursor", "cursor-ide", "cursor ide":
		return ProgramCursor, nil
	default:
		return "", fmt.Errorf("%w: unsupported program %q", ErrInvalidItem, raw)
	}
}

// NormalizeKind validates and normalizes a saved item kind ("session" or "cell").
func NormalizeKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case KindSession:
		return KindSession, nil
	case KindCell:
		return KindCell, nil
	default:
		return "", fmt.Errorf("%w: unsupported kind %q (must be %q or %q)", ErrInvalidItem, raw, KindSession, KindCell)
	}
}

// NormalizeStorageKind validates and normalizes StorageKind ("local", "library", or "encrypted_file").
// An empty input returns ("", nil) so callers can fall back to EffectiveStorageKind.
func NormalizeStorageKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case StorageLocal:
		return StorageLocal, nil
	case StorageLibrary, "private_library", "server":
		return StorageLibrary, nil
	case StorageEncryptedFile, "encrypted":
		return StorageEncryptedFile, nil
	default:
		return "", fmt.Errorf("%w: unsupported storage_kind %q", ErrInvalidItem, raw)
	}
}

// EffectiveStorageKind resolves the storage kind for an item without mutating legacy records.
func EffectiveStorageKind(item SavedItem) string {
	if norm, err := NormalizeStorageKind(item.StorageKind); err == nil && norm != "" {
		return norm
	}
	if strings.TrimSpace(item.ServerSnapshotID) != "" || !item.DeletesOn.IsZero() || item.IsLastLibraryCopy || item.MaxVersions > 0 {
		return StorageLibrary
	}
	if item.Encrypted {
		return StorageEncryptedFile
	}
	return StorageLocal
}

// FormatSizeBytes formats a byte count in plain, human-friendly units.
func FormatSizeBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// IsValidTimestamp reports whether t is non-zero and represents a valid RFC3339
// calendar year ([1, 9999]) in both UTC and local time so formatting and JSON
// marshaling can never fail or produce "Invalid Date".
func IsValidTimestamp(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	u := t.UTC()
	if u.Year() < 1 || u.Year() > 9999 {
		return false
	}
	lt := t.Local()
	return lt.Year() >= 1 && lt.Year() <= 9999
}

// parseRFC3339Safe parses an RFC3339 / RFC3339Nano timestamp string into UTC,
// returning (zero, false) for empty, malformed, or out-of-range inputs.
func parseRFC3339Safe(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, false
		}
	}
	if !IsValidTimestamp(t) {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// flexibleTime decodes a JSON timestamp tolerating empty, null, or malformed
// strings by degrading them to zero time.Time{} instead of failing the whole catalog.
type flexibleTime struct {
	time.Time
}

func (ft *flexibleTime) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		ft.Time = time.Time{}
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		ft.Time = time.Time{}
		return nil
	}
	if parsed, ok := parseRFC3339Safe(s); ok {
		ft.Time = parsed
	} else {
		ft.Time = time.Time{}
	}
	return nil
}

// UnmarshalJSON decodes a SavedVersion while gracefully degrading empty or
// malformed timestamps to zero time.Time{} instead of corrupting the catalog.
func (v *SavedVersion) UnmarshalJSON(b []byte) error {
	type alias SavedVersion
	var aux struct {
		*alias
		SavedAt   flexibleTime `json:"saved_at"`
		DeletesOn flexibleTime `json:"deletes_on"`
	}
	aux.alias = (*alias)(v)
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	v.SavedAt = aux.SavedAt.Time
	v.DeletesOn = aux.DeletesOn.Time
	return nil
}

// UnmarshalJSON decodes a SavedItem while gracefully degrading empty or
// malformed timestamps to zero time.Time{} instead of corrupting the catalog.
func (it *SavedItem) UnmarshalJSON(b []byte) error {
	type alias SavedItem
	var aux struct {
		*alias
		SavedAt         flexibleTime `json:"saved_at"`
		OldestVersionAt flexibleTime `json:"oldest_version_at"`
		DeletesOn       flexibleTime `json:"deletes_on"`
		LastCheckedAt   flexibleTime `json:"last_checked_at"`
	}
	aux.alias = (*alias)(it)
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	it.SavedAt = aux.SavedAt.Time
	it.OldestVersionAt = aux.OldestVersionAt.Time
	it.DeletesOn = aux.DeletesOn.Time
	it.LastCheckedAt = aux.LastCheckedAt.Time
	return nil
}

// FormatSavedWhen formats a timestamp in a human-friendly way relative to now.
func FormatSavedWhen(t, now time.Time) string {
	if !IsValidTimestamp(t) {
		return "Unknown time"
	}
	lt := t.Local()
	if !IsValidTimestamp(now) {
		return lt.Format("2 Jan 2006, 15:04")
	}
	ln := now.Local()
	ty, tm, td := lt.Date()
	ny, nm, nd := ln.Date()
	if ty == ny && tm == nm && td == nd {
		return "Today, " + lt.Format("15:04")
	}
	yest := ln.AddDate(0, 0, -1)
	yy, ym, yd := yest.Date()
	if ty == yy && tm == ym && td == yd {
		return "Yesterday, " + lt.Format("15:04")
	}
	if ty == ny {
		return lt.Format("2 Jan, 15:04")
	}
	return lt.Format("2 Jan 2006, 15:04")
}

// FormatAbsoluteLocalDate formats a timestamp as an unambiguous absolute local date
// (e.g. "28 Dec", or "2 Jan 2027" when in a different year from now).
func FormatAbsoluteLocalDate(t, now time.Time) string {
	if !IsValidTimestamp(t) {
		return ""
	}
	lt := t.Local()
	if !IsValidTimestamp(now) {
		return lt.Format("2 Jan 2006")
	}
	ln := now.Local()
	if lt.Year() == ln.Year() {
		return lt.Format("2 Jan")
	}
	return lt.Format("2 Jan 2006")
}

// FormatAbsoluteLocalDateTime formats a timestamp as an absolute local date and time
// (e.g. "4 Dec, 09:15", or "4 Dec 2025, 09:15" when in a different year from now).
func FormatAbsoluteLocalDateTime(t, now time.Time) string {
	if !IsValidTimestamp(t) {
		return ""
	}
	lt := t.Local()
	if !IsValidTimestamp(now) {
		return lt.Format("2 Jan 2006, 15:04")
	}
	ln := now.Local()
	if lt.Year() == ln.Year() {
		return lt.Format("2 Jan, 15:04")
	}
	return lt.Format("2 Jan 2006, 15:04")
}

// FormatExactLocalTimestamp formats a timestamp with full date, time, and local timezone
// for details views and duplicate disambiguation (e.g. "26 Dec 2026, 10:00 UTC").
func FormatExactLocalTimestamp(t time.Time) string {
	if !IsValidTimestamp(t) {
		return ""
	}
	return t.Local().Format("2 Jan 2006, 15:04 MST")
}
