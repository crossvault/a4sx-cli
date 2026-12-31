// Package orchestrator implements the Windows host orchestrator core (O1+O2):
// a durable post-update health journal with verified .prev rollback (journal.go)
// and a self-healing cell/harness supervisor with exponential backoff and
// sliding-window circuit breaker (supervisor.go).
package orchestrator

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// JournalState is the lifecycle state of the post-update verification journal.
type JournalState string

const (
	StateIdle          JournalState = "idle"
	StatePendingVerify JournalState = "pending_verify"
	StateCommitted     JournalState = "committed"
	StateRolledBack    JournalState = "rolled_back"
)

const (
	// JournalVersion is the schema version of update-state.json.
	JournalVersion = 1

	// DefaultMaxAttempts is the maximum number of startup attempts allowed
	// while pending_verify before triggering automatic rollback.
	DefaultMaxAttempts = 3

	// DefaultVerifyWindow is the post-update health verification window.
	DefaultVerifyWindow = 90 * time.Second

	// DefaultSoakWindow is the continuous local health soak required to commit.
	DefaultSoakWindow = 10 * time.Second

	// MaxJournalBytes bounds update-state.json size (64 KiB).
	MaxJournalBytes = 64 * 1024

	// MaxBadVersions caps the known-bad version denylist length.
	MaxBadVersions = 16

	failedExeSuffix = ".failed"
)

// Sentinel errors returned by orchestrator operations.
var (
	ErrInvalidJournal = errors.New("orchestrator: invalid_journal")
	ErrPathEscape     = errors.New("orchestrator: path_escape")
	ErrSymlinkRefused = errors.New("orchestrator: symlink_refused")
	ErrNotRegularFile = errors.New("orchestrator: not_regular")
	ErrBadVersion     = errors.New("orchestrator: bad_version")
	ErrPendingUpdate  = errors.New("orchestrator: pending_update")
	ErrRollbackFailed = errors.New("orchestrator: rollback_failed")
	ErrInvalidState   = errors.New("orchestrator: invalid_state")
)

// BadVersionEntry records a rolled-back version so automatic updates never loop on it.
type BadVersionEntry struct {
	Version  string    `json:"version"`
	Reason   string    `json:"reason,omitempty"`
	MarkedAt time.Time `json:"marked_at"`
}

// Journal is the durable on-disk representation of update-state.json.
type Journal struct {
	V             int               `json:"v"`
	State         JournalState      `json:"state"`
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

// CanCleanupPrev reports whether stale .prev* executables may be deleted.
// While pending_verify is active, .prev* cleanup is strictly forbidden.
func (j *Journal) CanCleanupPrev() bool {
	if j == nil {
		return false
	}
	return j.State != StatePendingVerify
}

// HasBadVersion reports whether ver is present in the known-bad denylist.
func (j *Journal) HasBadVersion(ver string) bool {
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

func (j *Journal) addBadVersion(ver, reason string, at time.Time) {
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

func cloneJournal(j *Journal) *Journal {
	if j == nil {
		return nil
	}
	cp := *j
	if len(j.BadVersions) > 0 {
		cp.BadVersions = make([]BadVersionEntry, len(j.BadVersions))
		copy(cp.BadVersions, j.BadVersions)
	}
	return &cp
}

// BootResult describes the outcome of RecordBootAttempt or TriggerRollback.
type BootResult struct {
	Journal    *Journal
	RolledBack bool
	FailedPath string
}

// JournalStore manages update-state.json with an injectable clock and rollback hooks.
type JournalStore struct {
	// Now supplies the current UTC time; defaults to time.Now.
	Now func() time.Time

	// InstallDir pins the expected installation directory for target_exe and prev_exe.
	// When empty, filepath.Dir(target_exe) is used.
	InstallDir string

	// MaxAttempts overrides DefaultMaxAttempts when > 0.
	MaxAttempts int

	// VerifyPrev optionally validates prevExe before restoring it over targetExe.
	VerifyPrev func(prevExe, prevVersion string) error

	// OnRollback optionally replaces the default file-swap rollback action.
	// Path containment and regular-file checks still run before OnRollback is called.
	OnRollback func(j *Journal) error
}

func defaultJournalStore() *JournalStore {
	return &JournalStore{}
}

func (s *JournalStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *JournalStore) maxAttempts() int {
	if s != nil && s.MaxAttempts > 0 {
		return s.MaxAttempts
	}
	return DefaultMaxAttempts
}

// LoadJournal reads update-state.json without following symlinks and enforces MaxJournalBytes.
// When the file does not exist, an idle Journal is returned with nil error.
func LoadJournal(path string) (*Journal, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, ErrInvalidJournal
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
			return nil, ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return nil, ErrNotRegularFile
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	raw, err := cli.ReadRegularNoFollow(path, MaxJournalBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return idleJournal(), nil
		}
		if errors.Is(err, cli.ErrNotRegular) {
			return nil, ErrSymlinkRefused
		}
		if errors.Is(err, cli.ErrTooLong) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidJournal, err)
		}
		return nil, err
	}

	j, err := parseJournal(raw)
	if err != nil {
		var known Journal
		if updatejournal.IsNewerJournal(raw, JournalVersion, &known, func() error { return validateJournal(&known) }) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJournal, updatejournal.ErrNewerJournal)
		}
		return nil, err
	}
	return j, nil
}

// ReadJournal is LoadJournal for a program that only shows the state: a journal that can't be used is left as it is, and
// counts as idle, with the code to say so.
func ReadJournal(path string) (*Journal, string, error) {
	switch warn, err := updatejournal.Check(path); {
	case warn == updatejournal.WarnNewer:
		return idleJournal(), warn, nil
	case warn != "" || errors.Is(err, updatejournal.ErrUnreadable):
		return idleJournal(), updatejournal.WarnUnreadable, nil
	}
	j, err := LoadJournal(path)
	if err != nil && !errors.Is(err, ErrSymlinkRefused) && !errors.Is(err, ErrNotRegularFile) {
		// Check gave up at the other file, or this one has changed since.
		return idleJournal(), updatejournal.WarningFor(err), nil
	}
	return j, "", err
}

func parseJournal(raw string) (*Journal, error) {
	var j Journal
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJournal, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidJournal
	}
	if err := validateJournal(&j); err != nil {
		return nil, err
	}
	if j.MaxAttempts == 0 {
		j.MaxAttempts = DefaultMaxAttempts
	}
	return &j, nil
}

func idleJournal() *Journal {
	return &Journal{V: JournalVersion, State: StateIdle, MaxAttempts: DefaultMaxAttempts}
}

func validateJournal(j *Journal) error {
	if j.V != JournalVersion {
		return ErrInvalidJournal
	}
	switch j.State {
	case StateIdle, StatePendingVerify, StateCommitted, StateRolledBack:
	default:
		return ErrInvalidState
	}
	if j.Attempts < 0 || j.MaxAttempts < 0 {
		return ErrInvalidJournal
	}
	if len(j.BadVersions) > MaxBadVersions {
		return ErrInvalidJournal
	}
	return nil
}

// SaveJournal atomically persists update-state.json using cli.WritePrivate.
func SaveJournal(path string, j *Journal) error {
	if path == "" || strings.ContainsRune(path, 0) || j == nil {
		return ErrInvalidJournal
	}
	if err := validateJournal(j); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensurePrivateParent(dir); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(path) {
			return ErrSymlinkRefused
		}
		if !fi.Mode().IsRegular() {
			return ErrNotRegularFile
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxJournalBytes {
		return ErrInvalidJournal
	}
	return cli.WritePrivate(path, data)
}

func ensurePrivateParent(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(abs) {
			return ErrSymlinkRefused
		}
		if !fi.IsDir() {
			return ErrNotRegularFile
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var missing []string
	for cur := abs; ; {
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) {
				return ErrSymlinkRefused
			}
			if !fi.IsDir() {
				return ErrNotRegularFile
			}
			break
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := pf.MkdirPrivate(missing[i]); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

// BeginPending records a pending post-update verification before restart or reboot.
func BeginPending(path, targetVer, prevVer, targetExe, prevExe string) (*Journal, error) {
	return defaultJournalStore().BeginPending(path, targetVer, prevVer, targetExe, prevExe)
}

// BeginPending records a pending post-update verification before restart or reboot.
func (s *JournalStore) BeginPending(path, targetVer, prevVer, targetExe, prevExe string) (*Journal, error) {
	if strings.TrimSpace(targetVer) == "" || strings.TrimSpace(prevVer) == "" || targetExe == "" || prevExe == "" {
		return nil, ErrInvalidJournal
	}
	j, err := LoadJournal(path)
	if err != nil {
		return nil, err
	}
	if j.HasBadVersion(targetVer) {
		return nil, fmt.Errorf("%w: %s", ErrBadVersion, targetVer)
	}
	if j.State == StatePendingVerify {
		return nil, ErrPendingUpdate
	}

	installDir := s.InstallDir
	if installDir == "" {
		installDir = filepath.Dir(targetExe)
	}
	absTarget, absPrev, err := validateInstallPaths(installDir, targetExe, prevExe, false)
	if err != nil {
		return nil, err
	}

	now := s.now()
	j.V = JournalVersion
	j.State = StatePendingVerify
	j.TargetVersion = targetVer
	j.PrevVersion = prevVer
	j.TargetExe = absTarget
	j.PrevExe = absPrev
	j.Attempts = 0
	j.MaxAttempts = s.maxAttempts()
	j.StartedAt = now
	j.UpdatedAt = now
	j.CommittedAt = time.Time{}
	j.RolledBackAt = time.Time{}
	j.LastReason = ""

	if err := SaveJournal(path, j); err != nil {
		return nil, err
	}
	return cloneJournal(j), nil
}

// RecordBootAttempt increments the startup attempt counter when pending_verify.
// When attempts exceed max_attempts, it verifies and restores prev_exe over target_exe,
// transitions to rolled_back, and appends target_version to bad_versions.
func RecordBootAttempt(path string) (BootResult, error) {
	return defaultJournalStore().RecordBootAttempt(path)
}

// RecordBootAttempt increments the startup attempt counter when pending_verify.
// When attempts exceed max_attempts, it triggers verified rollback.
func (s *JournalStore) RecordBootAttempt(path string) (BootResult, error) {
	j, err := LoadJournal(path)
	if err != nil {
		return BootResult{}, err
	}
	if j.State != StatePendingVerify {
		return BootResult{Journal: cloneJournal(j)}, nil
	}

	now := s.now()
	j.Attempts++
	j.UpdatedAt = now
	if err := SaveJournal(path, j); err != nil {
		return BootResult{}, err
	}

	limit := j.MaxAttempts
	if limit <= 0 {
		limit = s.maxAttempts()
	}
	if j.Attempts <= limit {
		return BootResult{Journal: cloneJournal(j)}, nil
	}
	return s.executeRollback(path, j, "max_attempts_exceeded")
}

// TriggerRollback performs an immediate verified rollback when pending_verify
// (for example, when the post-update verification window expires).
func (s *JournalStore) TriggerRollback(path, reason string) (BootResult, error) {
	j, err := LoadJournal(path)
	if err != nil {
		return BootResult{}, err
	}
	if j.State != StatePendingVerify {
		return BootResult{Journal: cloneJournal(j)}, ErrInvalidState
	}
	if reason == "" {
		reason = "verify_timeout"
	}
	return s.executeRollback(path, j, reason)
}

func (s *JournalStore) executeRollback(path string, j *Journal, reason string) (BootResult, error) {
	installDir := s.InstallDir
	if installDir == "" {
		installDir = filepath.Dir(j.TargetExe)
	}
	if closed, _ := (&updatejournal.Store{Now: s.Now}).CloseIfNoWayBack(path); closed {
		j, err := LoadJournal(path)
		return BootResult{Journal: j}, err
	}
	absTarget, absPrev, err := validateInstallPaths(installDir, j.TargetExe, j.PrevExe, true)
	if err != nil {
		return BootResult{Journal: cloneJournal(j)}, err
	}
	if s.VerifyPrev != nil {
		if verr := s.VerifyPrev(absPrev, j.PrevVersion); verr != nil {
			return BootResult{Journal: cloneJournal(j)}, fmt.Errorf("%w: %w", ErrRollbackFailed, verr)
		}
	}

	failedPath := absTarget + failedExeSuffix
	if s.OnRollback != nil {
		if rerr := s.OnRollback(cloneJournal(j)); rerr != nil {
			return BootResult{Journal: cloneJournal(j)}, fmt.Errorf("%w: %w", ErrRollbackFailed, rerr)
		}
	} else {
		if rerr := RestorePrevExe(installDir, absTarget, absPrev); rerr != nil {
			return BootResult{Journal: cloneJournal(j)}, rerr
		}
	}

	now := s.now()
	j.State = StateRolledBack
	j.RolledBackAt = now
	j.UpdatedAt = now
	j.LastReason = reason
	j.PrevExe = ""
	j.addBadVersion(j.TargetVersion, reason, now)
	if err := SaveJournal(path, j); err != nil {
		return BootResult{Journal: cloneJournal(j), RolledBack: true, FailedPath: failedPath}, err
	}
	return BootResult{
		Journal:    cloneJournal(j),
		RolledBack: true,
		FailedPath: failedPath,
	}, nil
}

// ConfirmHealthy transitions a pending_verify journal to committed once local health
// has held continuously for at least requiredSoak, unlocking .prev* cleanup.
func ConfirmHealthy(path string, soakElapsed, requiredSoak time.Duration) (bool, error) {
	return defaultJournalStore().ConfirmHealthy(path, soakElapsed, requiredSoak)
}

// ConfirmHealthy transitions a pending_verify journal to committed once local health
// has held continuously for at least requiredSoak, unlocking .prev* cleanup.
func (s *JournalStore) ConfirmHealthy(path string, soakElapsed, requiredSoak time.Duration) (bool, error) {
	j, err := LoadJournal(path)
	if err != nil {
		return false, err
	}
	if j.State == StateCommitted {
		return true, nil
	}
	if j.State != StatePendingVerify {
		return false, nil
	}
	if requiredSoak <= 0 {
		requiredSoak = DefaultSoakWindow
	}
	if soakElapsed < requiredSoak {
		return false, nil
	}

	now := s.now()
	j.State = StateCommitted
	j.CommittedAt = now
	j.UpdatedAt = now
	j.PrevExe = ""
	j.LastReason = ""
	if err := SaveJournal(path, j); err != nil {
		return false, err
	}
	return true, nil
}

// IsBadVersion reports whether ver is in the journal's known-bad denylist.
func IsBadVersion(path, ver string) bool {
	if ver == "" {
		return false
	}
	if RollbackJournalEnabled() {
		if j, exists, err := loadExistingV2Journal(nil, path); exists {
			if err != nil {
				return false
			}
			return j.HasBadVersion(ver)
		}
	}
	j, err := LoadJournal(path)
	if err != nil {
		return false
	}
	return j.HasBadVersion(ver)
}

// CanCleanupPrev reports whether stale .prev* executables may be cleaned up.
// Fails closed (false) if the journal is pending_verify, rolling_back, or unreadable.
func CanCleanupPrev(path string) (bool, error) {
	if RollbackJournalEnabled() {
		if _, exists, err := loadExistingV2Journal(nil, path); exists {
			if err != nil {
				return false, err
			}
			return updatejournal.CanCleanupPrev(path)
		}
	}
	j, err := LoadJournal(path)
	if err != nil {
		return false, err
	}
	return j.CanCleanupPrev(), nil
}

// RestorePrevExe strictly validates installDir containment, non-symlink/reparse status,
// and regular-file type for prevExe and targetExe, moves targetExe aside to .failed,
// and restores prevExe to targetExe byte-for-byte.
func RestorePrevExe(installDir, targetExe, prevExe string) error {
	absTarget, absPrev, err := validateInstallPaths(installDir, targetExe, prevExe, true)
	if err != nil {
		return err
	}

	// Open prevExe without following links right before rename to narrow TOCTOU.
	f, err := pf.OpenNoFollow(absPrev, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRollbackFailed, err)
	}
	fi, serr := f.Stat()
	_ = f.Close()
	if serr != nil {
		return fmt.Errorf("%w: %v", ErrRollbackFailed, serr)
	}
	if !fi.Mode().IsRegular() {
		return ErrNotRegularFile
	}

	failedPath := absTarget + failedExeSuffix
	if err := swapRollbackFiles(absTarget, absPrev, failedPath); err != nil {
		return fmt.Errorf("%w: %v", ErrRollbackFailed, err)
	}
	return nil
}

func validateInstallPaths(installDir, targetExe, prevExe string, checkFailed bool) (string, string, error) {
	if installDir == "" || targetExe == "" || prevExe == "" {
		return "", "", ErrPathEscape
	}
	if strings.ContainsRune(installDir, 0) || strings.ContainsRune(targetExe, 0) || strings.ContainsRune(prevExe, 0) {
		return "", "", ErrPathEscape
	}
	if !filepath.IsAbs(installDir) || !filepath.IsAbs(targetExe) || !filepath.IsAbs(prevExe) {
		return "", "", ErrPathEscape
	}

	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return "", "", ErrPathEscape
	}
	dirFI, err := os.Lstat(absDir)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	if dirFI.Mode()&os.ModeSymlink != 0 || isReparsePath(absDir) {
		return "", "", ErrSymlinkRefused
	}
	if !dirFI.IsDir() {
		return "", "", ErrPathEscape
	}
	canonDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	canonDirFI, err := os.Stat(canonDir)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrPathEscape, err)
	}

	absTarget, err := checkDirectChild(canonDir, canonDirFI, targetExe, false)
	if err != nil {
		return "", "", err
	}
	absPrev, err := checkDirectChild(canonDir, canonDirFI, prevExe, true)
	if err != nil {
		return "", "", err
	}

	tInfo, tErr := os.Lstat(absTarget)
	pInfo, pErr := os.Lstat(absPrev)
	if pErr != nil {
		return "", "", fmt.Errorf("%w: %v", ErrRollbackFailed, pErr)
	}
	if tErr == nil && os.SameFile(tInfo, pInfo) {
		return "", "", ErrPathEscape
	}

	if checkFailed {
		failedPath := absTarget + failedExeSuffix
		if _, err := checkDirectChild(canonDir, canonDirFI, failedPath, false); err != nil {
			return "", "", err
		}
	}

	return absTarget, absPrev, nil
}

func checkDirectChild(canonDir string, canonDirFI os.FileInfo, p string, mustExist bool) (string, error) {
	absP, err := filepath.Abs(p)
	if err != nil {
		return "", ErrPathEscape
	}
	parent := filepath.Dir(absP)
	parentFI, err := os.Lstat(parent)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	if parentFI.Mode()&os.ModeSymlink != 0 || isReparsePath(parent) {
		return "", ErrSymlinkRefused
	}
	if !parentFI.IsDir() {
		return "", ErrPathEscape
	}
	canonParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPathEscape, err)
	}
	rel, err := filepath.Rel(canonDir, canonParent)
	if err != nil || rel != "." {
		return "", ErrPathEscape
	}
	canonParentFI, err := os.Stat(canonParent)
	if err != nil || !os.SameFile(canonDirFI, canonParentFI) {
		return "", ErrPathEscape
	}

	base := filepath.Base(absP)
	if base == "" || base == "." || base == ".." {
		return "", ErrPathEscape
	}

	fi, err := os.Lstat(absP)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !mustExist {
			return absP, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %v", ErrRollbackFailed, err)
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(absP) {
		return "", ErrSymlinkRefused
	}
	if !fi.Mode().IsRegular() {
		return "", ErrNotRegularFile
	}
	return absP, nil
}
