// Package updatejournal implements the shared leaf post-update rollback journal
// for a4sx CLI updates, desktop file-set updates, and macOS .app bundle updates.
//
// It maintains a primary v2 journal (update-state-v2.json) alongside a lockstep
// v1 journal (update-state.json) under a short-lived exclusive file lock
// (update-state.lock) so an older v1 watchdog running after rollback can still
// decode update-state.json with DisallowUnknownFields() and retain bad_versions.
//
// Lock ordering:
//  1. update.lock (held by updaters across download/verify/swap, or TryLock by watchdog)
//  2. update-state.lock (acquired exclusively per journal read-modify-write here)
//
// Never acquire update.lock while holding update-state.lock.
//
// Honest threat model:
//   - PrevSHA256 pinning detects file corruption, truncated swaps, and mismatched
//     sibling binary sets; it does not defend against a same-user attacker with
//     full write privileges to the user's install directory.
//   - Rollback operations never execute any restored binary and must never be
//     invoked with elevated privileges on user-writable directories.
package updatejournal

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// State is the lifecycle state of the post-update verification journal.
type State string

const (
	StateIdle          State = "idle"
	StatePendingVerify State = "pending_verify"
	StateRollingBack   State = "rolling_back"
	StateCommitted     State = "committed"
	StateRolledBack    State = "rolled_back"
)

// Kind identifies the installation layout tracked by a journal entry.
type Kind string

const (
	KindCLI           Kind = "cli"
	KindDesktopFiles  Kind = "desktop_files"
	KindDesktopBundle Kind = "desktop_bundle"
)

const (
	// JournalV1Version is the schema version of lockstep update-state.json.
	JournalV1Version = 1

	// JournalV2Version is the schema version of update-state-v2.json.
	JournalV2Version = 2

	// DefaultMaxAttempts is the maximum number of failed startup attempts
	// allowed while pending_verify before triggering automatic rollback.
	DefaultMaxAttempts = 3

	// DefaultVerifyWindow is the default active-runtime verification window.
	DefaultVerifyWindow = 90 * time.Second

	// DefaultSoakWindow is the default continuous healthy soak required to commit.
	DefaultSoakWindow = 10 * time.Second

	// MaxActiveTickDelta clamps each AccumulateActiveVerify tick so laptop
	// sleep/suspend wall-clock jumps cannot falsely expire VerifyWindow.
	MaxActiveTickDelta = 15 * time.Second

	// MaxJournalBytes bounds both v1 and v2 journal files (64 KiB).
	MaxJournalBytes = 64 * 1024

	// MaxBadVersions caps the known-bad version denylist length.
	MaxBadVersions = 16

	// MaxFileEntries bounds the number of tracked files in a matched set.
	MaxFileEntries = 64

	failedInfix = ".failed."
)

// Sentinel errors returned by updatejournal operations.
var (
	ErrInvalidJournal   = errors.New("updatejournal: invalid_journal")
	ErrInvalidState     = errors.New("updatejournal: invalid_state")
	ErrNewerJournal     = errors.New("updatejournal: newer_journal") // comes together with ErrInvalidJournal
	ErrPathEscape       = errors.New("updatejournal: path_escape")
	ErrSymlinkRefused   = errors.New("updatejournal: symlink_refused")
	ErrNotRegularFile   = errors.New("updatejournal: not_regular")
	ErrUnsafeDir        = errors.New("updatejournal: unsafe_dir")
	ErrBadVersion       = errors.New("updatejournal: bad_version")
	ErrPendingUpdate    = errors.New("updatejournal: pending_update")
	ErrPrevHashMismatch = errors.New("updatejournal: prev_hash_mismatch")
	ErrPrevBelowFloor   = errors.New("updatejournal: prev_below_floor")
	ErrRollbackFailed   = errors.New("updatejournal: rollback_failed")
)

// BadVersionEntry records a rolled-back version so automatic updates never loop on it.
// Manual updates (`a4sx update`) may still retry via PendingSpec.AllowBadVersion.
type BadVersionEntry struct {
	Version  string    `json:"version"`
	Reason   string    `json:"reason,omitempty"`
	MarkedAt time.Time `json:"marked_at"`
}

// FileEntry pins a single file in an atomic matched update set.
type FileEntry struct {
	RelPath      string `json:"rel_path"`
	PrevRelPath  string `json:"prev_rel_path,omitempty"`
	PrevSHA256   string `json:"prev_sha256"`
	TargetSHA256 string `json:"target_sha256"`
}

// PendingSpec describes a pre-swap update transaction to arm in the journal.
type PendingSpec struct {
	JournalPath        string
	Kind               Kind
	InstallDir         string
	TargetVersion      string
	PrevVersion        string
	TargetReleaseFloor string
	TargetBundle       string
	PrevBundle         string
	Files              []FileEntry
	MaxAttempts        int
	VerifyWindow       time.Duration
	AllowBadVersion    bool
}

// JournalV1 matches the exact v1 update-state.json schema decoded with
// DisallowUnknownFields() by older v1 watchdogs.
type JournalV1 struct {
	V             int               `json:"v"`
	State         string            `json:"state"`
	TargetVersion string            `json:"target_version,omitempty"`
	PrevVersion   string            `json:"prev_version,omitempty"`
	TargetExe     string            `json:"target_exe,omitempty"`
	PrevExe       string            `json:"prev_exe,omitempty"`
	Attempts      int               `json:"attempts"`
	MaxAttempts   int               `json:"max_attempts"`
	StartedAt     time.Time         `json:"started_at,omitempty"`
	UpdatedAt     time.Time         `json:"updated_at,omitempty"`
	CommittedAt   time.Time         `json:"committed_at,omitempty"`
	RolledBackAt  time.Time         `json:"rolled_back_at,omitempty"`
	LastReason    string            `json:"last_reason,omitempty"`
	BadVersions   []BadVersionEntry `json:"bad_versions,omitempty"`
}

// JournalV2 is the primary durable representation stored in update-state-v2.json.
type JournalV2 struct {
	V                  int               `json:"v"`
	State              State             `json:"state"`
	Kind               Kind              `json:"kind,omitempty"`
	InstallDir         string            `json:"install_dir,omitempty"`
	TargetVersion      string            `json:"target_version,omitempty"`
	PrevVersion        string            `json:"prev_version,omitempty"`
	TargetReleaseFloor string            `json:"target_release_floor,omitempty"`
	TargetBundle       string            `json:"target_bundle,omitempty"`
	PrevBundle         string            `json:"prev_bundle,omitempty"`
	Files              []FileEntry       `json:"files,omitempty"`
	Attempts           int               `json:"attempts"`
	MaxAttempts        int               `json:"max_attempts"`
	VerifyWindowSec    int               `json:"verify_window_sec,omitempty"`
	ActiveVerifySec    float64           `json:"active_verify_sec,omitempty"`
	StartedAt          time.Time         `json:"started_at,omitempty"`
	UpdatedAt          time.Time         `json:"updated_at,omitempty"`
	CommittedAt        time.Time         `json:"committed_at,omitempty"`
	RolledBackAt       time.Time         `json:"rolled_back_at,omitempty"`
	LastReason         string            `json:"last_reason,omitempty"`
	BadVersions        []BadVersionEntry `json:"bad_versions,omitempty"`
}

// Store executes journal operations with an injectable clock for deterministic tests.
type Store struct {
	Now func() time.Time
}

var defaultStore = &Store{}

// afterRenameHook is a test-only seam invoked inside ExecuteRollback right after
// file renames complete and immediately before post-rename PrevSHA256 re-verification.
var afterRenameHook func(installDir string, j *JournalV2)

func (s *Store) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// V2Path returns the sibling v2 journal path adjacent to v1Path.
// For example, "<dir>/update-state.json" -> "<dir>/update-state-v2.json".
func V2Path(v1Path string) string {
	if v1Path == "" {
		return ""
	}
	if strings.HasSuffix(v1Path, "-v2.json") {
		return v1Path
	}
	if strings.HasSuffix(v1Path, ".json") {
		return strings.TrimSuffix(v1Path, ".json") + "-v2.json"
	}
	return v1Path + "-v2.json"
}

// LockPath returns the exclusive journal lockfile path adjacent to v1Path.
// For example, "<dir>/update-state.json" -> "<dir>/update-state.lock".
func LockPath(v1Path string) string {
	if v1Path == "" {
		return ""
	}
	base := v1Path
	switch {
	case strings.HasSuffix(base, "-v2.json"):
		base = strings.TrimSuffix(base, "-v2.json")
	case strings.HasSuffix(base, ".json"):
		base = strings.TrimSuffix(base, ".json")
	}
	return base + ".lock"
}

// IsValidSHA256 reports whether s is an exact 64-character lowercase hexadecimal digest.
func IsValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func equalSHA256(a, b string) bool {
	if !IsValidSHA256(a) || !IsValidSHA256(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// HashFileNoFollow hashes a regular file via a single pf.OpenNoFollow file descriptor,
// refusing symlinks, reparse points, and non-regular files.
func HashFileNoFollow(path string) (string, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return "", ErrPathEscape
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
		return "", ErrSymlinkRefused
	}
	if !fi.Mode().IsRegular() {
		return "", ErrNotRegularFile
	}
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		if isNoFollowSymlinkErr(err) {
			return "", ErrSymlinkRefused
		}
		return "", err
	}
	defer f.Close()

	fdInfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fdInfo.Mode().IsRegular() {
		return "", ErrNotRegularFile
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HasBadVersion reports whether ver is recorded in the journal's bad_versions list.
func (j *JournalV2) HasBadVersion(ver string) bool {
	if j == nil || ver == "" {
		return false
	}
	for _, e := range j.BadVersions {
		if e.Version == ver {
			return true
		}
	}
	return false
}

// CanCleanupPrev reports whether retained .prev.* / PrevBundle backups may be removed.
func (j *JournalV2) CanCleanupPrev() bool {
	if j == nil {
		return false
	}
	return j.State != StatePendingVerify && j.State != StateRollingBack
}

// VerifyWindow returns the effective verification window duration.
func (j *JournalV2) VerifyWindow() time.Duration {
	if j == nil || j.VerifyWindowSec <= 0 {
		return DefaultVerifyWindow
	}
	return time.Duration(j.VerifyWindowSec) * time.Second
}

// ToV1 projects j onto the strict v1 update-state.json schema accepted by older v1 watchdogs.
// Note: v1 watchdogs only accept states idle|pending_verify|committed|rolled_back, so
// StateRollingBack maps to "pending_verify" in v1 (keeping backup cleanup blocked until
// Phase 2 finalizes "rolled_back" in both v2 and v1).
func (j *JournalV2) ToV1() *JournalV1 {
	if j == nil {
		return &JournalV1{
			V:           JournalV1Version,
			State:       string(StateIdle),
			MaxAttempts: DefaultMaxAttempts,
		}
	}
	v1State := string(j.State)
	if j.State == StateRollingBack {
		v1State = string(StatePendingVerify)
	}
	var targetExe, prevExe string
	if j.InstallDir != "" {
		switch j.Kind {
		case KindDesktopBundle:
			if j.TargetBundle != "" {
				targetExe = filepath.Join(j.InstallDir, j.TargetBundle)
			}
			if (j.State == StatePendingVerify || j.State == StateRollingBack) && j.PrevBundle != "" {
				prevExe = filepath.Join(j.InstallDir, j.PrevBundle)
			}
		default:
			if len(j.Files) > 0 {
				if j.Files[0].RelPath != "" {
					targetExe = filepath.Join(j.InstallDir, j.Files[0].RelPath)
				}
				if (j.State == StatePendingVerify || j.State == StateRollingBack) && j.Files[0].PrevRelPath != "" {
					prevExe = filepath.Join(j.InstallDir, j.Files[0].PrevRelPath)
				}
			}
		}
	}
	maxAtt := j.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = DefaultMaxAttempts
	}
	v1 := &JournalV1{
		V:             JournalV1Version,
		State:         v1State,
		TargetVersion: j.TargetVersion,
		PrevVersion:   j.PrevVersion,
		TargetExe:     targetExe,
		PrevExe:       prevExe,
		Attempts:      j.Attempts,
		MaxAttempts:   maxAtt,
		StartedAt:     j.StartedAt,
		UpdatedAt:     j.UpdatedAt,
		CommittedAt:   j.CommittedAt,
		RolledBackAt:  j.RolledBackAt,
		LastReason:    j.LastReason,
		BadVersions:   cloneBadVersions(j.BadVersions),
	}
	return v1
}

func (j *JournalV2) addBadVersion(ver, reason string, at time.Time) {
	if ver == "" {
		return
	}
	filtered := make([]BadVersionEntry, 0, len(j.BadVersions)+1)
	for _, e := range j.BadVersions {
		if e.Version != ver {
			filtered = append(filtered, e)
		}
	}
	filtered = append(filtered, BadVersionEntry{
		Version:  ver,
		Reason:   reason,
		MarkedAt: at.UTC(),
	})
	if len(filtered) > MaxBadVersions {
		filtered = filtered[len(filtered)-MaxBadVersions:]
	}
	j.BadVersions = filtered
}

func cloneBadVersions(in []BadVersionEntry) []BadVersionEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]BadVersionEntry, len(in))
	copy(out, in)
	return out
}

func cloneFiles(in []FileEntry) []FileEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]FileEntry, len(in))
	copy(out, in)
	return out
}

func cloneJournalV2(j *JournalV2) *JournalV2 {
	if j == nil {
		return nil
	}
	cp := *j
	cp.Files = cloneFiles(j.Files)
	cp.BadVersions = cloneBadVersions(j.BadVersions)
	return &cp
}

func defaultIdleJournal() *JournalV2 {
	return &JournalV2{
		V:               JournalV2Version,
		State:           StateIdle,
		MaxAttempts:     DefaultMaxAttempts,
		VerifyWindowSec: int(DefaultVerifyWindow / time.Second),
	}
}

// Package-level operations using the default system clock.

func Load(v1Path string) (*JournalV2, error) {
	return defaultStore.Load(v1Path)
}

func IsBadVersion(v1Path, ver string) (bool, error) {
	return defaultStore.IsBadVersion(v1Path, ver)
}

func CanCleanupPrev(v1Path string) (bool, error) {
	return defaultStore.CanCleanupPrev(v1Path)
}

func BeginPendingSet(spec PendingSpec) (*JournalV2, error) {
	return defaultStore.BeginPendingSet(spec)
}

func AbortPending(v1Path, targetVer string) error {
	return defaultStore.AbortPending(v1Path, targetVer)
}

// ClearScope restricts ClearPendingIfExists to journals whose InstallDir matches
// the completed operation's directory and whose tracked files were all replaced
// or removed by that operation.
type ClearScope struct {
	// InstallDir is the target directory (or bundle path for KindDesktopBundle)
	// of the completed operation. Must be non-empty and match j.InstallDir.
	InstallDir string
	// CoveredFiles lists the relative paths (e.g. "a4sx.exe") replaced or removed
	// by this operation. Every entry in j.Files must appear here unless
	// AllFilesCovered is true.
	CoveredFiles []string
	// AllFilesCovered may be set true only when the entire InstallDir or bundle
	// was replaced or removed as a unit (e.g. macOS .app or Linux directory swap).
	AllFilesCovered bool
	// GoneIsCovered counts a file that no longer exists as covered. For an uninstall,
	// which may take two runs when a program was still in use.
	GoneIsCovered bool
}

// ClearPendingIfExists resets an existing pending_verify or rolling_back journal
// back to idle only when it belongs to scope.InstallDir and every file recorded
// in the journal was covered by scope. Never creates any directory, journal file,
// or lockfile when no journal currently exists. Preserves BadVersions, leaves
// unrelated or partially covered journals untouched, and returns any read/parse
// error without deleting or altering the journal.
func ClearPendingIfExists(v1Path string, scope ClearScope) error {
	return defaultStore.ClearPendingIfExists(v1Path, scope)
}

func ConfirmHealthy(v1Path string, activeSoak, requiredSoak time.Duration) (bool, []string, error) {
	return defaultStore.ConfirmHealthy(v1Path, activeSoak, requiredSoak)
}

func AccumulateActiveVerify(v1Path string, delta time.Duration) (*JournalV2, bool, error) {
	return defaultStore.AccumulateActiveVerify(v1Path, delta)
}

func RecordBootAttempt(v1Path string, exitError bool) (*JournalV2, bool, error) {
	return defaultStore.RecordBootAttempt(v1Path, exitError)
}

func ExecuteRollback(v1Path, reason string) (*JournalV2, error) {
	return defaultStore.ExecuteRollback(v1Path, reason)
}

// Load reads update-state-v2.json (falling back to migrating v1 update-state.json
// when v2 does not exist yet). Returns an idle JournalV2 when neither file exists.
func (s *Store) Load(v1Path string) (*JournalV2, error) {
	if err := validateJournalPathArg(v1Path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(v1Path)
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaultIdleJournal(), nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(dir) {
		return nil, ErrSymlinkRefused
	}
	if !fi.IsDir() {
		return nil, ErrUnsafeDir
	}
	lk, err := cli.Lock(LockPath(v1Path))
	if err != nil {
		return nil, err
	}
	defer lk.Unlock()
	return loadUnlocked(v1Path)
}

// IsBadVersion reports whether ver is present in the journal's bad_versions list.
func (s *Store) IsBadVersion(v1Path, ver string) (bool, error) {
	if ver == "" {
		return false, nil
	}
	j, err := s.Load(v1Path)
	if err != nil {
		if namedBad(v1Path, ver) {
			return true, nil
		}
		return false, err
	}
	return j.HasBadVersion(ver), nil
}

// CanCleanupPrev reports whether retained .prev.* / PrevBundle backups may be deleted.
// Fails closed (false) on pending_verify, rolling_back, or any unreadable/corrupt journal, also
// one that was set aside before the programs were whole again.
func (s *Store) CanCleanupPrev(v1Path string) (bool, error) {
	j, err := s.Load(v1Path)
	if err != nil {
		return false, err
	}
	open, err := openAsides(v1Path)
	return err == nil && len(open) == 0 && j.CanCleanupPrev(), err
}

// BeginPendingSet validates and arms a pending post-update verification transaction
// in both update-state-v2.json and lockstep v1 update-state.json before any swap.
func (s *Store) BeginPendingSet(spec PendingSpec) (*JournalV2, error) {
	if err := validateJournalPathArg(spec.JournalPath); err != nil {
		return nil, err
	}
	if err := validateVersionToken(spec.TargetVersion); err != nil {
		return nil, err
	}
	if err := validateVersionToken(spec.PrevVersion); err != nil {
		return nil, err
	}
	if spec.TargetReleaseFloor != "" {
		if _, err := release.ParseSemver(spec.TargetReleaseFloor); err != nil {
			return nil, fmt.Errorf("%w: target_release_floor: %v", ErrInvalidJournal, err)
		}
	}
	canonDir, err := validateInstallDir(spec.InstallDir)
	if err != nil {
		return nil, err
	}
	if err := validateSpecEntries(spec.Kind, canonDir, spec.TargetBundle, spec.PrevBundle, spec.Files); err != nil {
		return nil, err
	}

	maxAttempts := spec.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	verifyWindow := spec.VerifyWindow
	if verifyWindow <= 0 {
		verifyWindow = DefaultVerifyWindow
	}
	verifyWindowSec := int(verifyWindow / time.Second)
	if verifyWindowSec <= 0 {
		verifyWindowSec = 1
	}

	var out *JournalV2
	err = withJournalLock(spec.JournalPath, func() error {
		j, err := loadUnlocked(spec.JournalPath)
		if err != nil {
			return err
		}
		if j.State == StatePendingVerify || j.State == StateRollingBack {
			return ErrPendingUpdate
		}
		if !spec.AllowBadVersion && j.HasBadVersion(spec.TargetVersion) {
			return fmt.Errorf("%w: %s", ErrBadVersion, spec.TargetVersion)
		}

		now := s.now()
		next := &JournalV2{
			V:                  JournalV2Version,
			State:              StatePendingVerify,
			Kind:               spec.Kind,
			InstallDir:         canonDir,
			TargetVersion:      spec.TargetVersion,
			PrevVersion:        spec.PrevVersion,
			TargetReleaseFloor: spec.TargetReleaseFloor,
			TargetBundle:       spec.TargetBundle,
			PrevBundle:         spec.PrevBundle,
			Files:              cloneFiles(spec.Files),
			Attempts:           0,
			MaxAttempts:        maxAttempts,
			VerifyWindowSec:    verifyWindowSec,
			ActiveVerifySec:    0,
			StartedAt:          now,
			UpdatedAt:          now,
			BadVersions:        cloneBadVersions(j.BadVersions),
		}
		if err := saveUnlocked(spec.JournalPath, next); err != nil {
			return err
		}
		out = cloneJournalV2(next)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AbortPending reverts pending_verify back to idle without denylisting targetVer.
// Intended exclusively for in-process swap I/O errors before restart.
func (s *Store) AbortPending(v1Path, targetVer string) error {
	return withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil {
			return err
		}
		if j.State != StatePendingVerify {
			return ErrInvalidState
		}
		if targetVer != "" && j.TargetVersion != targetVer {
			return ErrInvalidState
		}
		now := s.now()
		j.State = StateIdle
		j.Kind = ""
		j.InstallDir = ""
		j.TargetVersion = ""
		j.PrevVersion = ""
		j.TargetReleaseFloor = ""
		j.TargetBundle = ""
		j.PrevBundle = ""
		j.Files = nil
		j.Attempts = 0
		j.ActiveVerifySec = 0
		j.StartedAt = time.Time{}
		j.CommittedAt = time.Time{}
		j.RolledBackAt = time.Time{}
		j.UpdatedAt = now
		j.LastReason = "swap_aborted"
		return saveUnlocked(v1Path, j)
	})
}

// ClearPendingIfExists resets an existing pending_verify or rolling_back journal
// back to idle only when it belongs to scope.InstallDir and every file recorded
// in the journal was covered by scope. Never creates any directory, journal file,
// or lockfile when no journal currently exists. Preserves BadVersions, leaves
// unrelated or partially covered journals untouched, and returns any read/parse
// error without deleting or altering the journal.
func (s *Store) ClearPendingIfExists(v1Path string, scope ClearScope) error {
	if err := validateJournalPathArg(v1Path); err != nil {
		return err
	}
	dir := filepath.Dir(v1Path)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || isReparsePath(dir) {
		return ErrSymlinkRefused
	}
	if !dirInfo.IsDir() {
		return ErrUnsafeDir
	}

	v2Path := V2Path(v1Path)
	exists := false
	for _, candidate := range []string{v2Path, v1Path} {
		fi, lerr := os.Lstat(candidate)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(candidate) {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
		exists = true
	}
	if !exists {
		return nil
	}

	return withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil {
			return err
		}
		if j.State != StatePendingVerify && j.State != StateRollingBack {
			return nil
		}
		if !clearScopeMatches(j, scope) {
			return nil
		}
		if j.State == StatePendingVerify && pendingTargetsStillOnDisk(j) {
			return nil
		}
		now := s.now()
		j.close("cleared_pending", now)
		return saveUnlocked(v1Path, j)
	})
}

// close makes j an idle journal that keeps only its list of bad versions.
func (j *JournalV2) close(reason string, now time.Time) {
	*j = JournalV2{V: JournalV2Version, State: StateIdle, MaxAttempts: j.MaxAttempts, VerifyWindowSec: j.VerifyWindowSec,
		UpdatedAt: now, LastReason: reason, BadVersions: j.BadVersions}
}

// Another program (a virus scanner, say) may hold a file for a moment: how long and how often to try it again.
var (
	retryFor   = 2 * time.Second
	retryPause = 50 * time.Millisecond
)

// SetRetryForTest overrides the transient-read retry window and pause for tests,
// returning a restore function. Production defaults (2s / 50ms) are unchanged.
func SetRetryForTest(forDur, pause time.Duration) func() {
	oldFor, oldPause := retryFor, retryPause
	retryFor, retryPause = forDur, pause
	return func() {
		retryFor, retryPause = oldFor, oldPause
	}
}

// pendingTargetsStillOnDisk reports whether the files recorded in a pending_verify
// journal are still the ones the journal is waiting to verify. When true, the
// unverified binaries have not been replaced or removed (e.g. an in-place
// `a4sx install --autostart` or re-installing the same version), so the waiting
// journal must remain active. Only a file that is gone, replaced by something else
// or has other content counts as replaced: one that can't be read is tried again for
// retryFor, and then counts as still there.
func pendingTargetsStillOnDisk(j *JournalV2) bool {
	if j == nil || strings.TrimSpace(j.InstallDir) == "" || len(j.Files) == 0 {
		return false
	}
	unread := j.Files
	for deadline := time.Now().Add(retryFor); ; time.Sleep(retryPause) {
		var again []FileEntry
		for _, fe := range unread {
			want := strings.ToLower(strings.TrimSpace(fe.TargetSHA256))
			if want == "" || strings.TrimSpace(fe.RelPath) == "" {
				return false
			}
			got, err := HashFileNoFollow(filepath.Join(j.InstallDir, filepath.FromSlash(fe.RelPath)))
			switch {
			case errors.Is(err, os.ErrNotExist), errors.Is(err, ErrSymlinkRefused), errors.Is(err, ErrNotRegularFile):
				return false
			case err != nil:
				again = append(again, fe)
			case subtle.ConstantTimeCompare([]byte(strings.ToLower(got)), []byte(want)) != 1:
				return false
			}
		}
		if len(again) == 0 || !time.Now().Before(deadline) {
			return true
		}
		unread = again
	}
}

func clearScopeMatches(j *JournalV2, scope ClearScope) bool {
	if j == nil {
		return false
	}
	scopeDir := strings.TrimSpace(scope.InstallDir)
	jDir := strings.TrimSpace(j.InstallDir)
	if scopeDir == "" || jDir == "" || !sameInstallDir(jDir, scopeDir) {
		return false
	}
	if scope.AllFilesCovered {
		return true
	}
	if len(j.Files) == 0 {
		// Without tracked file entries (e.g. a bundle journal with no explicit file
		// list), only an explicit whole-folder/bundle replacement may clear it.
		return false
	}
	covered := make(map[string]struct{}, len(scope.CoveredFiles))
	for _, raw := range scope.CoveredFiles {
		if k := normalizeRelFileKey(raw); k != "" {
			covered[k] = struct{}{}
		}
	}
	if len(covered) == 0 && !scope.GoneIsCovered {
		return false
	}
	for _, fe := range j.Files {
		k := normalizeRelFileKey(fe.RelPath)
		if k == "" {
			return false
		}
		if _, ok := covered[k]; ok {
			continue
		}
		if !scope.GoneIsCovered || j.Kind == KindDesktopBundle { // a bundle's files don't lie directly in InstallDir
			return false
		}
		if _, err := os.Lstat(filepath.Join(j.InstallDir, filepath.FromSlash(fe.RelPath))); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func normalizeRelFileKey(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	p = strings.TrimPrefix(p, "./")
	if p == "." || p == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

func sameInstallDir(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if absA, err := filepath.Abs(ca); err == nil {
		ca = absA
	}
	if absB, err := filepath.Abs(cb); err == nil {
		cb = absB
	}
	if runtime.GOOS == "windows" {
		if strings.EqualFold(ca, cb) {
			return true
		}
	} else if ca == cb {
		return true
	}
	fiA, errA := os.Stat(ca)
	fiB, errB := os.Stat(cb)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true
	}
	return false
}

// ConfirmHealthy commits pending_verify once activeSoak >= requiredSoak, persisting
// state="committed" to v2 and v1 FIRST and only then returning the backup paths safe
// for the caller to remove.
func (s *Store) ConfirmHealthy(v1Path string, activeSoak, requiredSoak time.Duration) (bool, []string, error) {
	if requiredSoak <= 0 {
		requiredSoak = DefaultSoakWindow
	}
	var committed bool
	var cleanupPaths []string
	err := withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil {
			return err
		}
		if j.State != StatePendingVerify {
			return nil
		}
		if activeSoak < requiredSoak {
			return nil
		}

		paths := collectBackupPaths(j)
		now := s.now()
		scope := ClearScope{InstallDir: filepath.Join(j.InstallDir, j.TargetBundle), AllFilesCovered: j.Kind == KindDesktopBundle}
		for _, f := range j.Files {
			scope.CoveredFiles = append(scope.CoveredFiles, f.RelPath)
		}
		j.State = StateCommitted
		j.CommittedAt = now
		j.UpdatedAt = now
		j.LastReason = ""
		if err := saveUnlocked(v1Path, j); err != nil {
			return err
		}
		committed = true
		cleanupPaths = paths
		releaseCopies(v1Path, scope)
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	return committed, cleanupPaths, nil
}

// AccumulateActiveVerify records sleep-safe bounded monotonic runtime while
// pending_verify. Each tick delta is clamped to (0, MaxActiveTickDelta] so
// laptop suspend/sleep jumps cannot falsely expire VerifyWindow.
func (s *Store) AccumulateActiveVerify(v1Path string, delta time.Duration) (*JournalV2, bool, error) {
	var out *JournalV2
	var timedOut bool
	err := withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil {
			return err
		}
		if j.State != StatePendingVerify {
			out = cloneJournalV2(j)
			return nil
		}
		windowSec := j.VerifyWindowSec
		if windowSec <= 0 {
			windowSec = int(DefaultVerifyWindow / time.Second)
		}
		if delta > 0 {
			if delta > MaxActiveTickDelta {
				delta = MaxActiveTickDelta
			}
			j.ActiveVerifySec = math.Round((j.ActiveVerifySec+delta.Seconds())*1000) / 1000
			j.UpdatedAt = s.now()
			if err := saveUnlocked(v1Path, j); err != nil {
				return err
			}
		}
		timedOut = j.ActiveVerifySec >= float64(windowSec)
		out = cloneJournalV2(j)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, timedOut, nil
}

// RecordBootAttempt inspects the journal on boot/exit while pending_verify or rolling_back.
//   - If state == rolling_back, returns shouldRollback=true immediately so interrupted
//     two-phase rollbacks resume cleanly.
//   - If every live target still hashes to PrevSHA256 and no prev backups exist
//     (crash-before-swap), resets cleanly to idle without denylisting TargetVersion.
//   - Only increments attempts when exitError is true (never on normal user close,
//     sign-out, or reboot).
//   - Returns shouldRollback = (attempts > max_attempts).
func (s *Store) RecordBootAttempt(v1Path string, exitError bool) (*JournalV2, bool, error) {
	var out *JournalV2
	var shouldRollback bool
	err := withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil {
			return err
		}
		if j.State == StateRollingBack {
			out = cloneJournalV2(j)
			shouldRollback = true
			return nil
		}
		if j.State != StatePendingVerify {
			out = cloneJournalV2(j)
			return nil
		}

		// Crash-before-swap recovery: if all live targets still match PrevSHA256
		// and none of the prev backups exist, the swap never took place.
		if isCrashBeforeSwap(j) {
			now := s.now()
			j.State = StateIdle
			j.Kind = ""
			j.InstallDir = ""
			j.TargetVersion = ""
			j.PrevVersion = ""
			j.TargetReleaseFloor = ""
			j.TargetBundle = ""
			j.PrevBundle = ""
			j.Files = nil
			j.Attempts = 0
			j.ActiveVerifySec = 0
			j.StartedAt = time.Time{}
			j.UpdatedAt = now
			j.LastReason = "crash_before_swap_recovered"
			if err := saveUnlocked(v1Path, j); err != nil {
				return err
			}
			out = cloneJournalV2(j)
			return nil
		}

		if !exitError {
			out = cloneJournalV2(j)
			return nil
		}

		j.Attempts++
		j.UpdatedAt = s.now()
		if err := saveUnlocked(v1Path, j); err != nil {
			return err
		}
		limit := j.MaxAttempts
		if limit <= 0 {
			limit = DefaultMaxAttempts
		}
		shouldRollback = j.Attempts > limit
		out = cloneJournalV2(j)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, shouldRollback, nil
}

// ExecuteRollback performs a two-phase, power-cut-resumable, SHA-256 verified
// full-set rollback to the exact pre-swap binaries recorded in the journal.
func (s *Store) ExecuteRollback(v1Path, reason string) (*JournalV2, error) {
	var out *JournalV2
	err := withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil {
			return err
		}
		if j.State != StatePendingVerify && j.State != StateRollingBack {
			return ErrInvalidState
		}
		if reason == "" {
			if j.State == StateRollingBack && j.LastReason != "" {
				reason = j.LastReason
			} else {
				reason = "rollback"
			}
		}

		canonDir, err := validateInstallDir(j.InstallDir)
		if err != nil {
			return err
		}
		if err := validateRollbackMetadata(j, canonDir); err != nil {
			return err
		}

		// Refuse rollback if PrevVersion is strictly below the target version's ReleaseFloor.
		if j.TargetReleaseFloor != "" {
			cmp, err := release.CompareSemver(j.PrevVersion, j.TargetReleaseFloor)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrPrevBelowFloor, err)
			}
			if cmp < 0 {
				return fmt.Errorf("%w: prev %s < floor %s", ErrPrevBelowFloor, j.PrevVersion, j.TargetReleaseFloor)
			}
		}

		switch j.Kind {
		case KindCLI, KindDesktopFiles:
			if err := s.executeFilesRollbackLocked(v1Path, canonDir, j, reason); err != nil {
				return err
			}
		case KindDesktopBundle:
			if err := s.executeBundleRollbackLocked(v1Path, canonDir, j, reason); err != nil {
				return err
			}
		default:
			return ErrInvalidJournal
		}

		out = cloneJournalV2(j)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) executeFilesRollbackLocked(v1Path, canonDir string, j *JournalV2, reason string) error {
	// Determine which entries are already restored (resume-safe) and verify every
	// un-restored entry's prev backup SHA-256 BEFORE renaming anything.
	alreadyRestored := make([]bool, len(j.Files))
	for i, f := range j.Files {
		targetPath, err := resolveSafeChild(canonDir, f.RelPath, false)
		if err != nil {
			return err
		}
		if got, herr := HashFileNoFollow(targetPath); herr == nil && equalSHA256(got, f.PrevSHA256) {
			alreadyRestored[i] = true
			continue
		}
		prevPath, err := resolveSafeChild(canonDir, f.PrevRelPath, false)
		if err != nil {
			return err
		}
		prevHash, err := HashFileNoFollow(prevPath)
		if err != nil {
			if errors.Is(err, ErrSymlinkRefused) || errors.Is(err, ErrNotRegularFile) || errors.Is(err, ErrPathEscape) {
				return err
			}
			return fmt.Errorf("%w: %s: %v", ErrRollbackFailed, f.PrevRelPath, err)
		}
		if !equalSHA256(prevHash, f.PrevSHA256) {
			return fmt.Errorf("%w: %s", ErrPrevHashMismatch, f.PrevRelPath)
		}
	}

	// Phase 1: persist rolling_back intent BEFORE renaming any file.
	if j.State != StateRollingBack || j.LastReason != reason {
		j.State = StateRollingBack
		j.LastReason = reason
		j.UpdatedAt = s.now()
		if err := saveUnlocked(v1Path, j); err != nil {
			return err
		}
	}

	// Perform per-file renames for every entry not yet restored.
	suffix := randHex(4)
	for i, f := range j.Files {
		if alreadyRestored[i] {
			continue
		}
		targetPath := filepath.Join(canonDir, f.RelPath)
		prevPath := filepath.Join(canonDir, f.PrevRelPath)
		failedPath := targetPath + failedInfix + suffix
		if err := swapOneFile(targetPath, prevPath, failedPath); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrRollbackFailed, f.RelPath, err)
		}
	}

	if afterRenameHook != nil {
		afterRenameHook(canonDir, cloneJournalV2(j))
	}

	// Post-rename verification: re-hash EVERY restored live target via OpenNoFollow
	// before finalizing rolled_back.
	for _, f := range j.Files {
		targetPath, err := resolveSafeChild(canonDir, f.RelPath, false)
		if err != nil {
			return err
		}
		got, err := HashFileNoFollow(targetPath)
		if err != nil {
			if errors.Is(err, ErrSymlinkRefused) || errors.Is(err, ErrNotRegularFile) {
				return err
			}
			return fmt.Errorf("%w: post-rename %s: %v", ErrRollbackFailed, f.RelPath, err)
		}
		if !equalSHA256(got, f.PrevSHA256) {
			return fmt.Errorf("%w: post-rename %s", ErrPrevHashMismatch, f.RelPath)
		}
	}

	// Phase 2: finalize rolled_back + append TargetVersion to bad_versions.
	now := s.now()
	j.State = StateRolledBack
	j.RolledBackAt = now
	j.UpdatedAt = now
	j.LastReason = reason
	j.addBadVersion(j.TargetVersion, reason, now)
	if err := saveUnlocked(v1Path, j); err != nil {
		return err
	}

	// Best-effort sync of companion desktop-install.json back to restored version/hashes
	// and cleanup of .failed.* temp files after Phase 2 succeeds.
	syncDesktopInstallAfterRollback(canonDir, j)
	cleanupFailedFiles(canonDir, j.Files)
	return nil
}

func (s *Store) executeBundleRollbackLocked(v1Path, canonDir string, j *JournalV2, reason string) error {
	targetBundlePath := filepath.Join(canonDir, j.TargetBundle)
	prevBundlePath := filepath.Join(canonDir, j.PrevBundle)

	if err := checkNoSymlinkIfExists(targetBundlePath); err != nil {
		return err
	}
	if err := checkNoSymlinkIfExists(prevBundlePath); err != nil {
		return err
	}

	alreadyRestored := bundleMatchesPrevHashes(targetBundlePath, j.Files)
	if !alreadyRestored {
		pfi, err := os.Lstat(prevBundlePath)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrRollbackFailed, j.PrevBundle, err)
		}
		if pfi.Mode()&os.ModeSymlink != 0 || isReparsePath(prevBundlePath) {
			return ErrSymlinkRefused
		}
		if !pfi.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrRollbackFailed, j.PrevBundle)
		}
		// Pre-rename SHA-256 verify every file inside PrevBundle BEFORE swapping.
		for _, f := range j.Files {
			prevFile, err := resolveSafeChild(prevBundlePath, f.RelPath, true)
			if err != nil {
				return err
			}
			prevHash, err := HashFileNoFollow(prevFile)
			if err != nil {
				if errors.Is(err, ErrSymlinkRefused) || errors.Is(err, ErrNotRegularFile) || errors.Is(err, ErrPathEscape) {
					return err
				}
				return fmt.Errorf("%w: %s: %v", ErrRollbackFailed, f.RelPath, err)
			}
			if !equalSHA256(prevHash, f.PrevSHA256) {
				return fmt.Errorf("%w: %s", ErrPrevHashMismatch, f.RelPath)
			}
		}
	}

	// Phase 1: persist rolling_back intent BEFORE swapping bundle dirs.
	if j.State != StateRollingBack || j.LastReason != reason {
		j.State = StateRollingBack
		j.LastReason = reason
		j.UpdatedAt = s.now()
		if err := saveUnlocked(v1Path, j); err != nil {
			return err
		}
	}

	failedBundlePath := targetBundlePath + failedInfix + randHex(4)
	if !alreadyRestored {
		if err := swapBundleDirs(targetBundlePath, prevBundlePath, failedBundlePath); err != nil {
			return fmt.Errorf("%w: bundle swap: %v", ErrRollbackFailed, err)
		}
	}

	if afterRenameHook != nil {
		afterRenameHook(canonDir, cloneJournalV2(j))
	}

	// Post-rename verification of every file inside the restored TargetBundle.
	for _, f := range j.Files {
		liveFile, err := resolveSafeChild(targetBundlePath, f.RelPath, true)
		if err != nil {
			return err
		}
		got, err := HashFileNoFollow(liveFile)
		if err != nil {
			if errors.Is(err, ErrSymlinkRefused) || errors.Is(err, ErrNotRegularFile) {
				return err
			}
			return fmt.Errorf("%w: post-rename %s: %v", ErrRollbackFailed, f.RelPath, err)
		}
		if !equalSHA256(got, f.PrevSHA256) {
			return fmt.Errorf("%w: post-rename %s", ErrPrevHashMismatch, f.RelPath)
		}
	}

	// Phase 2: finalize rolled_back + append TargetVersion to bad_versions.
	now := s.now()
	j.State = StateRolledBack
	j.RolledBackAt = now
	j.UpdatedAt = now
	j.LastReason = reason
	j.addBadVersion(j.TargetVersion, reason, now)
	if err := saveUnlocked(v1Path, j); err != nil {
		return err
	}

	syncDesktopInstallAfterRollback(canonDir, j)
	cleanupFailedBundleDirs(canonDir, j.TargetBundle, prevBundlePath)
	return nil
}

func bundleMatchesPrevHashes(bundlePath string, files []FileEntry) bool {
	fi, err := os.Lstat(bundlePath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparsePath(bundlePath) || !fi.IsDir() {
		return false
	}
	if len(files) == 0 {
		return false
	}
	for _, f := range files {
		p, err := resolveSafeChild(bundlePath, f.RelPath, true)
		if err != nil {
			return false
		}
		got, err := HashFileNoFollow(p)
		if err != nil || !equalSHA256(got, f.PrevSHA256) {
			return false
		}
	}
	return true
}

func swapOneFile(targetPath, prevPath, failedPath string) error {
	if fi, err := os.Lstat(failedPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(failedPath) {
			return ErrSymlinkRefused
		}
		if err := os.Remove(failedPath); err != nil {
			return err
		}
	}
	movedTarget := false
	if fi, err := os.Lstat(targetPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(targetPath) {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
		if err := os.Rename(targetPath, failedPath); err != nil {
			return err
		}
		movedTarget = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(prevPath, targetPath); err != nil {
		if movedTarget {
			_ = os.Rename(failedPath, targetPath)
		}
		return err
	}
	return nil
}

func cleanupFailedFiles(canonDir string, files []FileEntry) {
	entries, err := os.ReadDir(canonDir)
	if err != nil {
		return
	}
	prefixes := make([]string, 0, len(files))
	for _, f := range files {
		if f.RelPath != "" {
			prefixes = append(prefixes, f.RelPath+failedInfix)
		}
	}
	for _, ent := range entries {
		name := ent.Name()
		matched := false
		for _, pfx := range prefixes {
			if strings.HasPrefix(name, pfx) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		full := filepath.Join(canonDir, name)
		fi, err := os.Lstat(full)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparsePath(full) || !fi.Mode().IsRegular() {
			continue
		}
		_ = os.Remove(full)
	}
}

func cleanupFailedBundleDirs(canonDir, targetBundle, prevBundlePath string) {
	entries, err := os.ReadDir(canonDir)
	if err == nil {
		pfx := targetBundle + failedInfix
		for _, ent := range entries {
			if !strings.HasPrefix(ent.Name(), pfx) {
				continue
			}
			full := filepath.Join(canonDir, ent.Name())
			fi, err := os.Lstat(full)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparsePath(full) || !fi.IsDir() {
				continue
			}
			_ = os.RemoveAll(full)
		}
	}
	// If RENAME_SWAP left the failed bundle at prevBundlePath, clean it up safely.
	if prevBundlePath != "" {
		if fi, err := os.Lstat(prevBundlePath); err == nil && fi.Mode()&os.ModeSymlink == 0 && !isReparsePath(prevBundlePath) && fi.IsDir() {
			_ = os.RemoveAll(prevBundlePath)
		}
	}
}

func isCrashBeforeSwap(j *JournalV2) bool {
	if j == nil || j.InstallDir == "" || len(j.Files) == 0 {
		return false
	}
	canonDir, err := validateInstallDir(j.InstallDir)
	if err != nil {
		return false
	}
	switch j.Kind {
	case KindCLI, KindDesktopFiles:
		for _, f := range j.Files {
			prevPath, err := resolveSafeChild(canonDir, f.PrevRelPath, false)
			if err != nil {
				return false
			}
			if _, err := os.Lstat(prevPath); !errors.Is(err, os.ErrNotExist) {
				return false
			}
			targetPath, err := resolveSafeChild(canonDir, f.RelPath, false)
			if err != nil {
				return false
			}
			got, err := HashFileNoFollow(targetPath)
			if err != nil || !equalSHA256(got, f.PrevSHA256) {
				return false
			}
		}
		return true
	case KindDesktopBundle:
		if j.TargetBundle == "" || j.PrevBundle == "" {
			return false
		}
		prevBundlePath := filepath.Join(canonDir, j.PrevBundle)
		if _, err := os.Lstat(prevBundlePath); !errors.Is(err, os.ErrNotExist) {
			return false
		}
		targetBundlePath := filepath.Join(canonDir, j.TargetBundle)
		return bundleMatchesPrevHashes(targetBundlePath, j.Files)
	default:
		return false
	}
}

func collectBackupPaths(j *JournalV2) []string {
	if j == nil || j.InstallDir == "" {
		return nil
	}
	switch j.Kind {
	case KindDesktopBundle:
		if j.PrevBundle == "" {
			return nil
		}
		return []string{filepath.Join(j.InstallDir, j.PrevBundle)}
	default:
		out := make([]string, 0, len(j.Files))
		for _, f := range j.Files {
			if f.PrevRelPath != "" {
				out = append(out, filepath.Join(j.InstallDir, f.PrevRelPath))
			}
		}
		return out
	}
}

// Locking, loading, and lockstep saving helpers.

func withJournalLock(v1Path string, fn func() error) error {
	if err := validateJournalPathArg(v1Path); err != nil {
		return err
	}
	dir := filepath.Dir(v1Path)
	if err := ensureAndValidateJournalDir(dir); err != nil {
		return err
	}
	lk, err := cli.Lock(LockPath(v1Path))
	if err != nil {
		return err
	}
	defer lk.Unlock()
	return fn()
}

func loadUnlocked(v1Path string) (*JournalV2, error) {
	v2Path := V2Path(v1Path)
	v2Raw, v2Exists, err := readJournalFileStrict(v2Path)
	if err != nil {
		return nil, err
	}
	if v2Exists {
		return parseJournalV2(v2Raw)
	}

	// v2 does not exist yet: migrate from existing v1 update-state.json if present.
	v1Raw, v1Exists, err := readJournalFileStrict(v1Path)
	if err != nil {
		return nil, err
	}
	if !v1Exists {
		return defaultIdleJournal(), nil
	}
	return parseJournalV1(v1Raw)
}

func parseJournalV2(raw string) (*JournalV2, error) {
	var j JournalV2
	err := decodeStrictSingleJSON(raw, &j)
	if err == nil {
		err = validateJournalV2(&j)
	}
	if err != nil {
		var known JournalV2
		if IsNewerJournal(raw, JournalV2Version, &known, func() error { return validateJournalV2(&known) }) {
			return nil, errNewer
		}
		return nil, err
	}
	if j.MaxAttempts == 0 {
		j.MaxAttempts = DefaultMaxAttempts
	}
	if j.VerifyWindowSec == 0 {
		j.VerifyWindowSec = int(DefaultVerifyWindow / time.Second)
	}
	return &j, nil
}

func parseJournalV1(raw string) (*JournalV2, error) {
	var v1 JournalV1
	err := decodeStrictSingleJSON(raw, &v1)
	if err == nil {
		err = validateJournalV1(&v1)
	}
	if err != nil {
		var known JournalV1
		if IsNewerJournal(raw, JournalV1Version, &known, func() error { return validateJournalV1(&known) }) {
			return nil, errNewer
		}
		return nil, err
	}
	maxAtt := v1.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = DefaultMaxAttempts
	}
	return &JournalV2{
		V:               JournalV2Version,
		State:           State(v1.State),
		TargetVersion:   v1.TargetVersion,
		PrevVersion:     v1.PrevVersion,
		Attempts:        v1.Attempts,
		MaxAttempts:     maxAtt,
		VerifyWindowSec: int(DefaultVerifyWindow / time.Second),
		StartedAt:       v1.StartedAt,
		UpdatedAt:       v1.UpdatedAt,
		CommittedAt:     v1.CommittedAt,
		RolledBackAt:    v1.RolledBackAt,
		LastReason:      v1.LastReason,
		BadVersions:     cloneBadVersions(v1.BadVersions),
	}, nil
}

var errNewer = fmt.Errorf("%w: %w", ErrInvalidJournal, ErrNewerJournal)

// IsNewerJournal reports whether raw, which this version can't use, is a whole journal of a newer a4sx: a higher
// "v", or the version known here with fields nobody knows here. known gets what this version understands of it.
func IsNewerJournal(raw string, version int, known any, valid func() error) bool {
	var head struct {
		V int `json:"v"`
	}
	if json.Unmarshal([]byte(raw), &head) != nil {
		return false
	}
	return head.V > version || head.V == version && json.Unmarshal([]byte(raw), known) == nil && valid() == nil
}

func saveUnlocked(v1Path string, j *JournalV2) error {
	if j == nil {
		return ErrInvalidJournal
	}
	if err := validateJournalV2(j); err != nil {
		return err
	}
	v2Path := V2Path(v1Path)
	if err := checkRegularOrMissing(v2Path); err != nil {
		return err
	}
	if err := checkRegularOrMissing(v1Path); err != nil {
		return err
	}

	v2Bytes, err := marshalBounded(j)
	if err != nil {
		return err
	}
	v1 := j.ToV1()
	if err := validateJournalV1(v1); err != nil {
		return err
	}
	v1Bytes, err := marshalBounded(v1)
	if err != nil {
		return err
	}

	if err := cli.WritePrivate(v2Path, v2Bytes); err != nil {
		return err
	}
	if err := cli.WritePrivate(v1Path, v1Bytes); err != nil {
		return err
	}
	return nil
}

func readJournalFileStrict(path string) (string, bool, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
			return "", false, ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return "", false, ErrNotRegularFile
		}
	} else if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	} else {
		return "", false, err
	}

	raw, err := cli.ReadRegularNoFollow(path, MaxJournalBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		if errors.Is(err, cli.ErrNotRegular) {
			return "", false, ErrSymlinkRefused
		}
		if errors.Is(err, cli.ErrTooLong) {
			return "", false, fmt.Errorf("%w: %v", ErrInvalidJournal, err)
		}
		return "", false, err
	}
	return raw, true, nil
}

func decodeStrictSingleJSON(raw string, dst any) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJournal, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrInvalidJournal
	}
	return nil
}

func marshalBounded(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > MaxJournalBytes {
		return nil, ErrInvalidJournal
	}
	return data, nil
}

func validateJournalV1(j *JournalV1) error {
	if j == nil || j.V != JournalV1Version {
		return ErrInvalidJournal
	}
	switch State(j.State) {
	case StateIdle, StatePendingVerify, StateCommitted, StateRolledBack:
	default:
		return ErrInvalidState
	}
	if j.Attempts < 0 || j.MaxAttempts < 0 || len(j.BadVersions) > MaxBadVersions {
		return ErrInvalidJournal
	}
	return nil
}

func validateJournalV2(j *JournalV2) error {
	if j == nil || j.V != JournalV2Version {
		return ErrInvalidJournal
	}
	switch j.State {
	case StateIdle, StatePendingVerify, StateRollingBack, StateCommitted, StateRolledBack:
	default:
		return ErrInvalidState
	}
	if j.Kind != "" {
		switch j.Kind {
		case KindCLI, KindDesktopFiles, KindDesktopBundle:
		default:
			return ErrInvalidJournal
		}
	}
	if j.Attempts < 0 || j.MaxAttempts < 0 || j.VerifyWindowSec < 0 || j.ActiveVerifySec < 0 {
		return ErrInvalidJournal
	}
	if math.IsNaN(j.ActiveVerifySec) || math.IsInf(j.ActiveVerifySec, 0) {
		return ErrInvalidJournal
	}
	if len(j.BadVersions) > MaxBadVersions || len(j.Files) > MaxFileEntries {
		return ErrInvalidJournal
	}
	return nil
}

// Path, directory, and entry validation helpers.

func validateJournalPathArg(v1Path string) error {
	if strings.TrimSpace(v1Path) == "" || strings.ContainsRune(v1Path, 0) {
		return ErrInvalidJournal
	}
	if V2Path(v1Path) == v1Path {
		return ErrInvalidJournal
	}
	return nil
}

func validateVersionToken(v string) error {
	if v == "" || strings.TrimSpace(v) != v || strings.ContainsRune(v, 0) {
		return ErrInvalidJournal
	}
	return nil
}

func checkRegularOrMissing(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
		return ErrSymlinkRefused
	}
	if !fi.Mode().IsRegular() {
		return ErrNotRegularFile
	}
	return nil
}

func checkNoSymlinkIfExists(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
		return ErrSymlinkRefused
	}
	return nil
}

func validateInstallDir(installDir string) (string, error) {
	if installDir == "" || strings.ContainsRune(installDir, 0) || !filepath.IsAbs(installDir) {
		return "", ErrPathEscape
	}
	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return "", ErrPathEscape
	}
	fi, err := os.Lstat(absDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafeDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(absDir) {
		return "", ErrSymlinkRefused
	}
	if !fi.IsDir() {
		return "", ErrUnsafeDir
	}
	if err := checkDirNotGroupWorldWritable(fi); err != nil {
		return "", err
	}
	if err := pf.SecureDir(absDir, absDir); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafeDir, err)
	}
	canonDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafeDir, err)
	}
	return canonDir, nil
}

func ensureAndValidateJournalDir(dir string) error {
	if dir == "" || strings.ContainsRune(dir, 0) {
		return ErrUnsafeDir
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return ErrUnsafeDir
	}
	if fi, err := os.Lstat(absDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(absDir) {
			return ErrSymlinkRefused
		}
		if !fi.IsDir() {
			return ErrUnsafeDir
		}
		if err := checkDirNotGroupWorldWritable(fi); err != nil {
			return err
		}
		if err := pf.SecureDir(absDir, absDir); err != nil {
			return fmt.Errorf("%w: %v", ErrUnsafeDir, err)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Find nearest existing ancestor without traversing symlinks/reparse points.
	cur := absDir
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) {
				return ErrSymlinkRefused
			}
			if !fi.IsDir() {
				return ErrUnsafeDir
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := pf.SecureDir(absDir, cur); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeDir, err)
	}
	return nil
}

func validateRelPath(rel string, allowNested bool) error {
	if rel == "" || strings.ContainsRune(rel, 0) {
		return ErrPathEscape
	}
	if filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return ErrPathEscape
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") ||
		strings.HasSuffix(rel, "/") || strings.HasSuffix(rel, "\\") {
		return ErrPathEscape
	}
	if strings.ContainsRune(rel, '\\') {
		return ErrPathEscape
	}
	// Reject Windows drive prefix like "C:foo" even on Unix.
	if len(rel) >= 2 && rel[1] == ':' {
		return ErrPathEscape
	}
	parts := strings.Split(rel, "/")
	if !allowNested && len(parts) != 1 {
		return ErrPathEscape
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return ErrPathEscape
		}
	}
	return nil
}

func resolveSafeChild(baseDir, rel string, allowNested bool) (string, error) {
	if err := validateRelPath(rel, allowNested); err != nil {
		return "", err
	}
	parts := strings.Split(rel, "/")
	cur := baseDir
	for i, seg := range parts {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Remaining path components don't exist yet; validate containment cleanly.
				full := filepath.Join(append([]string{baseDir}, parts...)...)
				if err := ensureContained(baseDir, full); err != nil {
					return "", err
				}
				return full, nil
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) {
			return "", ErrSymlinkRefused
		}
		isLast := i == len(parts)-1
		if isLast {
			if !fi.Mode().IsRegular() {
				return "", ErrNotRegularFile
			}
		} else {
			if !fi.IsDir() {
				return "", ErrPathEscape
			}
		}
	}
	if err := ensureContained(baseDir, cur); err != nil {
		return "", err
	}
	return cur, nil
}

func ensureContained(baseDir, target string) error {
	rel, err := filepath.Rel(baseDir, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ErrPathEscape
	}
	return nil
}

func validateSpecEntries(kind Kind, canonDir, targetBundle, prevBundle string, files []FileEntry) error {
	if len(files) == 0 || len(files) > MaxFileEntries {
		return ErrInvalidJournal
	}
	switch kind {
	case KindCLI, KindDesktopFiles:
		if targetBundle != "" || prevBundle != "" {
			return ErrInvalidJournal
		}
		seenRel := make(map[string]struct{}, len(files))
		seenPrev := make(map[string]struct{}, len(files))
		for _, f := range files {
			if err := validateRelPath(f.RelPath, false); err != nil {
				return err
			}
			if err := validateRelPath(f.PrevRelPath, false); err != nil {
				return err
			}
			if f.RelPath == f.PrevRelPath {
				return ErrPathEscape
			}
			if !IsValidSHA256(f.PrevSHA256) || !IsValidSHA256(f.TargetSHA256) {
				return ErrInvalidJournal
			}
			if _, dup := seenRel[f.RelPath]; dup {
				return ErrInvalidJournal
			}
			if _, dup := seenPrev[f.PrevRelPath]; dup {
				return ErrInvalidJournal
			}
			seenRel[f.RelPath] = struct{}{}
			seenPrev[f.PrevRelPath] = struct{}{}

			if _, err := resolveSafeChild(canonDir, f.RelPath, false); err != nil {
				return err
			}
			if _, err := resolveSafeChild(canonDir, f.PrevRelPath, false); err != nil {
				return err
			}
		}
		for rel := range seenRel {
			if _, clash := seenPrev[rel]; clash {
				return ErrPathEscape
			}
		}
		return nil

	case KindDesktopBundle:
		if err := validateRelPath(targetBundle, false); err != nil {
			return err
		}
		if err := validateRelPath(prevBundle, false); err != nil {
			return err
		}
		if targetBundle == prevBundle {
			return ErrPathEscape
		}
		targetBundlePath := filepath.Join(canonDir, targetBundle)
		prevBundlePath := filepath.Join(canonDir, prevBundle)
		if err := checkNoSymlinkIfExists(targetBundlePath); err != nil {
			return err
		}
		if err := checkNoSymlinkIfExists(prevBundlePath); err != nil {
			return err
		}
		seenRel := make(map[string]struct{}, len(files))
		for _, f := range files {
			if err := validateRelPath(f.RelPath, true); err != nil {
				return err
			}
			if f.PrevRelPath != "" {
				return ErrInvalidJournal
			}
			if !IsValidSHA256(f.PrevSHA256) || !IsValidSHA256(f.TargetSHA256) {
				return ErrInvalidJournal
			}
			if _, dup := seenRel[f.RelPath]; dup {
				return ErrInvalidJournal
			}
			seenRel[f.RelPath] = struct{}{}
			if _, err := resolveSafeChild(targetBundlePath, f.RelPath, true); err != nil {
				return err
			}
		}
		return nil

	default:
		return ErrInvalidJournal
	}
}

func validateRollbackMetadata(j *JournalV2, canonDir string) error {
	if err := validateVersionToken(j.TargetVersion); err != nil {
		return err
	}
	if err := validateVersionToken(j.PrevVersion); err != nil {
		return err
	}
	return validateSpecEntries(j.Kind, canonDir, j.TargetBundle, j.PrevBundle, j.Files)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

const desktopInstallFileName = "desktop-install.json"

func isCoreDesktopBinaryBaseName(name string) bool {
	switch name {
	case "a4sx", "a4sx.exe",
		"a4sx-mesh", "a4sx-mesh.exe",
		"a4sx-ipc-proxy", "a4sx-ipc-proxy.exe",
		"a4sx-watchdog", "a4sx-watchdog.exe":
		return true
	default:
		return false
	}
}

// syncDesktopInstallAfterRollback updates an existing regular companion desktop-install.json
// back to the restored PrevVersion and PrevSHA256 digests for the 4 core binaries after
// Phase 2 rollback succeeds. Preserves all other fields (extra_files, recover_file,
// recover_sha256, unknown fields) verbatim and never adds a4sx-recover to file_hashes.
func syncDesktopInstallAfterRollback(canonDir string, j *JournalV2) {
	if canonDir == "" || j == nil {
		return
	}
	candidates := make([]string, 0, 2)
	if j.Kind == KindDesktopBundle && j.TargetBundle != "" {
		candidates = append(candidates, filepath.Join(canonDir, j.TargetBundle, desktopInstallFileName))
	}
	candidates = append(candidates, filepath.Join(canonDir, desktopInstallFileName))

	var desktopPath string
	for _, cand := range candidates {
		fi, err := os.Lstat(cand)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cand) || !fi.Mode().IsRegular() {
			return
		}
		desktopPath = cand
		break
	}
	if desktopPath == "" {
		return
	}
	raw, err := cli.ReadRegularNoFollow(desktopPath, MaxJournalBytes)
	if err != nil {
		return
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return
	}
	vNum, ok := doc["v"].(float64)
	if !ok || vNum != 1 {
		return
	}

	changed := false
	prevVer := strings.TrimSpace(j.PrevVersion)
	if prevVer != "" && prevVer != "0.0.0-prev" {
		switch j.Kind {
		case KindDesktopFiles, KindDesktopBundle:
			if cur, _ := doc["app_version"].(string); cur != prevVer {
				doc["app_version"] = prevVer
				changed = true
			}
		case KindCLI:
			if cur, _ := doc["cli_version"].(string); cur != prevVer {
				doc["cli_version"] = prevVer
				changed = true
			}
		}
	}

	if existingHashes, ok := doc["file_hashes"].(map[string]any); ok && existingHashes != nil {
		for _, f := range j.Files {
			base := filepath.Base(filepath.FromSlash(f.RelPath))
			if !isCoreDesktopBinaryBaseName(base) || !IsValidSHA256(f.PrevSHA256) {
				continue
			}
			want := strings.ToLower(f.PrevSHA256)
			if cur, _ := existingHashes[base].(string); cur != want {
				existingHashes[base] = want
				changed = true
			}
		}
	}

	if !changed {
		return
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return
	}
	out = append(out, '\n')
	_ = cli.WritePrivate(desktopPath, out)
}
