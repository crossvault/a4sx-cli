package sessionbackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// AutoSavePrefsFilename stores the opt-in daily auto-save preference and last-run state.
	AutoSavePrefsFilename = "session-autosave.json"

	// DefaultAutoSaveInterval is once per day.
	DefaultAutoSaveInterval = 24 * time.Hour

	// AutoSaveOfflineNotice is recorded when the local backup succeeded while offline.
	AutoSaveOfflineNotice = "Waiting for connection — saved locally"

	defaultPollInterval      = 15 * time.Minute
	prefsMaxBytes            = 32 * 1024
	maxAutoSaveIntervalHours = 365 * 24
)

// AutoSavePrefs is persisted atomically under <prefsDir>/session-autosave.json.
// Enabled is always false (OFF) by default until the person explicitly turns it on.
type AutoSavePrefs struct {
	Enabled           bool              `json:"enabled"`
	LastRunAt         string            `json:"last_run_at,omitempty"`
	LastAttemptAt     string            `json:"last_attempt_at,omitempty"`
	LastSuccessAt     string            `json:"last_success_at,omitempty"`
	LastSavedCnt      int               `json:"last_saved_count,omitempty"`
	LastError         string            `json:"last_error,omitempty"`
	SyncNotice        string            `json:"sync_notice,omitempty"`
	IntervalHours     int               `json:"interval_hours,omitempty"`
	LastContentHashes map[string]string `json:"last_content_hashes,omitempty"`
}

// AutoSaveStatus is a UI-friendly view of the daily auto-save scheduler state.
type AutoSaveStatus struct {
	Enabled            bool   `json:"enabled"`
	Label              string `json:"label"`
	Hint               string `json:"hint"`
	PrivacyNotice      string `json:"privacy_notice"`
	LastRunAt          string `json:"last_run_at,omitempty"`
	LastAttemptAt      string `json:"last_attempt_at,omitempty"`
	LastSuccessAt      string `json:"last_success_at,omitempty"`
	NextRunAt          string `json:"next_run_at,omitempty"`
	LastSavedCnt       int    `json:"last_saved_count,omitempty"`
	LastError          string `json:"last_error,omitempty"`
	SyncNotice         string `json:"sync_notice,omitempty"`
	LastAutoSaveStatus string `json:"last_auto_save_status,omitempty"`
}

// AutoSaveRunSummary reports the outcome of one auto-save pass across owned cells.
type AutoSaveRunSummary struct {
	Saved      int      `json:"saved"`
	Skipped    int      `json:"skipped"`
	Unchanged  int      `json:"unchanged,omitempty"`
	Errors     []string `json:"errors,omitempty"`
	SyncNotice string   `json:"sync_notice,omitempty"`
	StartedAt  string   `json:"started_at"`
}

// CellEnumerator returns the current list of owned cell snapshot requests to back up.
type CellEnumerator func(ctx context.Context) ([]CellSnapshotRequest, error)

// LibrarySyncFunc optionally syncs a locally saved snapshot to the private library.
// Offline connection errors keep the local backup and record AutoSaveOfflineNotice.
type LibrarySyncFunc func(ctx context.Context, res SnapshotResult) error

// DailyAutoSave runs once-a-day private backups of owned cells when explicitly turned on.
// It is OFF by default and never disturbs running cells.
type DailyAutoSave struct {
	prefsDir      string
	backupRoot    string
	catalog       *Catalog
	enumerate     CellEnumerator
	librarySync   LibrarySyncFunc
	spaceChecker  DiskSpaceChecker
	wrapWriter    func(io.Writer) io.Writer
	skipUnchanged bool
	interval      time.Duration
	pollInterval  time.Duration
	nowFn         func() time.Time
	logger        func(format string, args ...any)

	mu            sync.Mutex
	prefsMu       sync.Mutex
	running       bool
	cancel        context.CancelFunc
	doneCh        chan struct{}
	inPass        bool
	hasMemState   bool
	memLastRunAt  string
	memLastSaved  int
	memLastError  string
	memSyncNotice string
}

// DailyAutoSaveOption configures a DailyAutoSave scheduler.
type DailyAutoSaveOption func(*DailyAutoSave)

// WithInterval overrides the cadence between automatic saves (default: 24h).
func WithInterval(d time.Duration) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		if d > 0 {
			s.interval = d
		}
	}
}

// WithPollInterval overrides how often the background loop checks whether a daily save is due.
func WithPollInterval(d time.Duration) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		if d > 0 {
			s.pollInterval = d
		}
	}
}

// WithNowFn overrides the clock (useful for deterministic unit tests).
func WithNowFn(fn func() time.Time) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		if fn != nil {
			s.nowFn = fn
		}
	}
}

// WithLogger sets a logger callback. All log lines are automatically secret-stripped.
func WithLogger(fn func(format string, args ...any)) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		s.logger = fn
	}
}

// WithCatalog registers each auto-saved snapshot in cat so it appears on the Saved page.
func WithCatalog(cat *Catalog) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		s.catalog = cat
	}
}

// WithDiskSpaceChecker overrides the free-space checker used before automatic backups.
func WithDiskSpaceChecker(checker DiskSpaceChecker) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		s.spaceChecker = checker
	}
}

// WithLibrarySync attaches an optional private-library sync callback invoked after each
// local snapshot succeeds. Offline errors keep the local backup and record AutoSaveOfflineNotice.
func WithLibrarySync(fn LibrarySyncFunc) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		s.librarySync = fn
	}
}

// WithWrapWriter configures a staged-file writer wrapper (primarily for deterministic ENOSPC tests).
func WithWrapWriter(fn func(io.Writer) io.Writer) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		s.wrapWriter = fn
	}
}

// WithSkipUnchanged configures the scheduler to skip writing a duplicate daily snapshot
// when a cell's conversation content has not changed since the last successful auto-save.
func WithSkipUnchanged(skip bool) DailyAutoSaveOption {
	return func(s *DailyAutoSave) {
		s.skipUnchanged = skip
	}
}

// NewDailyAutoSave constructs a daily auto-save scheduler. It stays OFF unless persisted
// preferences have enabled=true or SetEnabled(true) is called.
func NewDailyAutoSave(prefsDir, backupRoot string, enumerate CellEnumerator, opts ...DailyAutoSaveOption) *DailyAutoSave {
	s := &DailyAutoSave{
		prefsDir:     strings.TrimSpace(prefsDir),
		backupRoot:   strings.TrimSpace(backupRoot),
		enumerate:    enumerate,
		interval:     DefaultAutoSaveInterval,
		pollInterval: defaultPollInterval,
		nowFn:        func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// LoadAutoSavePrefs reads session-autosave.json from prefsDir.
// Missing, unreadable, or invalid files safely return the default (Enabled: false).
func LoadAutoSavePrefs(prefsDir string) AutoSavePrefs {
	dir := strings.TrimSpace(prefsDir)
	if dir == "" {
		return AutoSavePrefs{Enabled: false}
	}
	p := filepath.Join(dir, AutoSavePrefsFilename)
	f, err := openSafeRegularRead(p)
	if err != nil {
		return AutoSavePrefs{Enabled: false}
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Size() > prefsMaxBytes {
		return AutoSavePrefs{Enabled: false}
	}
	b, err := io.ReadAll(io.LimitReader(f, prefsMaxBytes+1))
	if err != nil || len(b) > prefsMaxBytes {
		return AutoSavePrefs{Enabled: false}
	}
	var prefs AutoSavePrefs
	if err := json.Unmarshal(b, &prefs); err != nil {
		return AutoSavePrefs{Enabled: false}
	}
	if prefs.LastAttemptAt == "" && prefs.LastRunAt != "" {
		prefs.LastAttemptAt = prefs.LastRunAt
	}
	if prefs.LastSuccessAt == "" && prefs.LastRunAt != "" && strings.TrimSpace(prefs.LastError) == "" {
		prefs.LastSuccessAt = prefs.LastRunAt
	}
	return prefs
}

// SaveAutoSavePrefs atomically persists session-autosave.json with 0600 permissions.
func SaveAutoSavePrefs(prefsDir string, prefs AutoSavePrefs) error {
	dir := strings.TrimSpace(prefsDir)
	if dir == "" {
		return errors.New("preferences directory is empty")
	}
	if err := checkNoSymlinkPath(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	prefs.LastError = StripSecrets(prefs.LastError)
	prefs.SyncNotice = StripSecrets(prefs.SyncNotice)
	b, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')

	af, err := NewAtomicFile(filepath.Join(dir, AutoSavePrefsFilename))
	if err != nil {
		return err
	}
	defer af.Abort()
	if _, err := af.Write(b); err != nil {
		return err
	}
	return af.Commit()
}

// PlainAutoSaveError maps any internal or OS error from a daily auto-save pass
// into a calm, plain-language sentence suitable for display in the desktop app.
// Raw OS errors, file paths, and secrets are never returned.
func PlainAutoSaveError(err error) string {
	if err == nil {
		return ""
	}
	var fe *FailureError
	hasFE := errors.As(err, &fe)
	switch {
	case IsNoSpaceError(err) || (hasFE && fe.Kind == FailureNoRoom):
		return "Today's automatic backup did not run: not enough free space on this drive."
	case errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM):
		return "Today's automatic backup did not run: permission was denied for the backup folder."
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return "Today's automatic backup did not run: the backup was interrupted before it finished."
	case IsConnectionError(err) || (hasFE && fe.Kind == FailureConnectionLost):
		return "Today's automatic backup did not run: the connection dropped before it could finish."
	case errors.Is(err, ErrEmptyBackupRoot) || errors.Is(err, os.ErrNotExist) || (hasFE && fe.Kind == FailureFolderMissing):
		return "Today's automatic backup did not run: the backup folder is not available."
	default:
		return "Today's automatic backup did not run: could not finish saving your chats."
	}
}

// FormatAutoSaveStatus builds a plain-language status sentence from persisted
// auto-save preferences so the app can clearly tell the user after a restart or
// sleep whether today's automatic backup succeeded or why it did not run.
func FormatAutoSaveStatus(prefs AutoSavePrefs, now time.Time) string {
	if lastErr := strings.TrimSpace(StripSecrets(prefs.LastError)); lastErr != "" {
		return lastErr
	}
	if ts := strings.TrimSpace(prefs.LastSuccessAt); ts != "" {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			lt := t.Local()
			ln := now.Local()
			ty, tm, td := lt.Date()
			ny, nm, nd := ln.Date()
			if ty == ny && tm == nm && td == nd {
				return fmt.Sprintf("Today's automatic backup succeeded at %s.", lt.Format("15:04"))
			}
			return fmt.Sprintf("Last automatic backup succeeded: %s.", FormatSavedWhen(t, now))
		}
		return "Last automatic backup succeeded."
	}
	if prefs.Enabled {
		return "Automatic backup has not run yet."
	}
	return ""
}

// Enabled reports whether daily auto-save is currently turned on. Defaults to false.
func (s *DailyAutoSave) Enabled() bool {
	if s == nil {
		return false
	}
	return LoadAutoSavePrefs(s.prefsDir).Enabled
}

// Status returns the current daily auto-save state for UI display.
func (s *DailyAutoSave) Status() AutoSaveStatus {
	prefs := AutoSavePrefs{Enabled: false}
	var interval time.Duration = DefaultAutoSaveInterval
	var now time.Time
	if s != nil {
		prefs = LoadAutoSavePrefs(s.prefsDir)
		interval = s.effectiveInterval(prefs)
		if s.nowFn != nil {
			now = s.nowFn().UTC()
		}
	}
	if !IsValidTimestamp(now) {
		now = time.Now().UTC()
	}
	lastRunISO := ""
	if t, ok := parseRFC3339Safe(prefs.LastRunAt); ok {
		lastRunISO = t.Format(time.RFC3339)
	}
	lastSuccessISO := ""
	if t, ok := parseRFC3339Safe(prefs.LastSuccessAt); ok {
		lastSuccessISO = t.Format(time.RFC3339)
	}
	lastAttemptRaw := prefs.LastAttemptAt
	if strings.TrimSpace(lastAttemptRaw) == "" {
		lastAttemptRaw = prefs.LastRunAt
	}
	lastAttemptTime, hasLastAttempt := parseRFC3339Safe(lastAttemptRaw)
	lastAttemptISO := ""
	if hasLastAttempt {
		lastAttemptISO = lastAttemptTime.Format(time.RFC3339)
	}
	st := AutoSaveStatus{
		Enabled:            prefs.Enabled,
		Label:              AutoSaveLabel,
		Hint:               AutoSaveHint,
		PrivacyNotice:      PrivacyNotice,
		LastRunAt:          lastRunISO,
		LastAttemptAt:      lastAttemptISO,
		LastSuccessAt:      lastSuccessISO,
		LastSavedCnt:       prefs.LastSavedCnt,
		LastError:          StripSecrets(prefs.LastError),
		SyncNotice:         StripSecrets(prefs.SyncNotice),
		LastAutoSaveStatus: FormatAutoSaveStatus(prefs, now),
	}
	if s != nil {
		s.mu.Lock()
		if s.hasMemState {
			if t, ok := parseRFC3339Safe(s.memLastRunAt); ok {
				iso := t.Format(time.RFC3339)
				st.LastRunAt = iso
				st.LastAttemptAt = iso
				lastAttemptTime = t
				hasLastAttempt = true
			} else {
				st.LastRunAt = ""
				st.LastAttemptAt = ""
				hasLastAttempt = false
			}
			st.LastSavedCnt = s.memLastSaved
			st.LastError = StripSecrets(s.memLastError)
			st.SyncNotice = StripSecrets(s.memSyncNotice)
			if st.LastError != "" {
				st.LastAutoSaveStatus = st.LastError
			}
		}
		s.mu.Unlock()
	}
	if prefs.Enabled && hasLastAttempt {
		if lastAttemptTime.After(now) {
			// System clock jumped backward after a future-dated run: next pass is due now.
			st.NextRunAt = now.Format(time.RFC3339)
		} else if next := lastAttemptTime.Add(interval); IsValidTimestamp(next) {
			st.NextRunAt = next.Format(time.RFC3339)
		}
	}
	return st
}

// SetEnabled turns daily auto-save on or off and persists the setting cleanly.
func (s *DailyAutoSave) SetEnabled(enabled bool) (AutoSaveStatus, error) {
	if s == nil {
		return AutoSaveStatus{
			Enabled:       false,
			Label:         AutoSaveLabel,
			Hint:          AutoSaveHint,
			PrivacyNotice: PrivacyNotice,
		}, errors.New("scheduler is not initialized")
	}
	s.prefsMu.Lock()
	prefs := LoadAutoSavePrefs(s.prefsDir)
	prefs.Enabled = enabled
	if prefs.IntervalHours <= 0 {
		prefs.IntervalHours = int(s.interval / time.Hour)
		if prefs.IntervalHours <= 0 {
			prefs.IntervalHours = 24
		}
	}
	err := SaveAutoSavePrefs(s.prefsDir, prefs)
	s.prefsMu.Unlock()
	if err != nil {
		return s.Status(), err
	}
	return s.Status(), nil
}

// Start begins the background daily check loop. If auto-save is OFF, the loop idles
// cheaply until enabled or stopped.
func (s *DailyAutoSave) Start(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	s.running = true
	s.cancel = cancel
	s.doneCh = doneCh
	poll := s.pollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}
	s.mu.Unlock()

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(poll)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				_, _ = s.Tick(loopCtx)
			}
		}
	}()
}

// Stop terminates the background loop and waits for it to exit.
func (s *DailyAutoSave) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	cancel := s.cancel
	doneCh := s.doneCh
	s.running = false
	s.cancel = nil
	s.doneCh = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if doneCh != nil {
		<-doneCh
	}
}

// Tick checks whether daily auto-save is enabled and due, and runs one pass if so.
// It returns (summary, true, nil) when a pass ran, or (zero, false, nil) when skipped.
func (s *DailyAutoSave) Tick(ctx context.Context) (AutoSaveRunSummary, bool) {
	if s == nil {
		return AutoSaveRunSummary{}, false
	}
	prefs := LoadAutoSavePrefs(s.prefsDir)
	if !prefs.Enabled {
		return AutoSaveRunSummary{}, false
	}
	now := s.nowFn().UTC()
	if !IsValidTimestamp(now) {
		now = time.Now().UTC()
	}
	interval := s.effectiveInterval(prefs)
	lastAttempt := prefs.LastAttemptAt
	if strings.TrimSpace(lastAttempt) == "" {
		lastAttempt = prefs.LastRunAt
	}
	if last, ok := parseRFC3339Safe(lastAttempt); ok {
		delta := now.Sub(last)
		// Only skip when elapsed time is non-negative and within the interval.
		// If delta < 0 (system clock jumped backward after a future-dated run),
		// run immediately so DailyAutoSave never gets permanently stuck.
		if delta >= 0 && delta < interval {
			return AutoSaveRunSummary{}, false
		}
	}
	return s.RunOnce(ctx), true
}

// RunOnce executes one auto-save pass across all owned cells returned by the enumerator.
// Non-owned cells are refused/skipped and never saved.
func (s *DailyAutoSave) RunOnce(ctx context.Context) AutoSaveRunSummary {
	var now time.Time
	if s != nil && s.nowFn != nil {
		now = s.nowFn().UTC()
	}
	if !IsValidTimestamp(now) {
		now = time.Now().UTC()
	}
	summary := AutoSaveRunSummary{
		StartedAt: now.Format(time.RFC3339),
	}
	if s == nil || s.enumerate == nil {
		return summary
	}

	s.mu.Lock()
	if s.inPass {
		s.mu.Unlock()
		return summary
	}
	s.inPass = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inPass = false
		s.mu.Unlock()
	}()

	existingPrefs := LoadAutoSavePrefs(s.prefsDir)
	updatedHashes := make(map[string]string, len(existingPrefs.LastContentHashes))
	for k, v := range existingPrefs.LastContentHashes {
		updatedHashes[k] = v
	}

	reqs, err := s.enumerate(ctx)
	if err != nil {
		msg := PlainAutoSaveError(err)
		summary.Errors = append(summary.Errors, msg)
		safeLog(s.logger, "sessionbackup: daily auto-save enumerate failed: %s", StripSecrets(err.Error()))
		s.recordPass(now, 0, msg, "", updatedHashes)
		return summary
	}

	seenErr := make(map[string]bool)
	recordErr := func(err error) {
		msg := PlainAutoSaveError(err)
		if msg == "" || seenErr[msg] {
			return
		}
		seenErr[msg] = true
		summary.Errors = append(summary.Errors, msg)
	}

	var syncNotice string
	for _, req := range reqs {
		if ctx.Err() != nil {
			recordErr(ctx.Err())
			break
		}
		if strings.TrimSpace(req.BackupRoot) == "" {
			req.BackupRoot = s.backupRoot
		}
		if req.Catalog == nil {
			req.Catalog = s.catalog
		}
		if req.NowFn == nil {
			req.NowFn = s.nowFn
		}
		if req.Logger == nil {
			req.Logger = s.logger
		}
		if req.WrapWriter == nil {
			req.WrapWriter = s.wrapWriter
		}
		if !req.OwnedByMe {
			summary.Skipped++
			continue
		}

		cellKey := autoSaveCellKey(req)
		var contentHash string
		if s.skipUnchanged && cellKey != "" {
			contentHash = fingerprintSnapshotRequest(req)
			if contentHash != "" && updatedHashes[cellKey] == contentHash {
				summary.Skipped++
				summary.Unchanged++
				continue
			}
		}

		if strings.TrimSpace(req.BackupRoot) != "" {
			requiredBytes := EstimateSnapshotBytes(req.ConversationFiles, req.SourceDirs, req.InlineHistory)
			if err := CheckFreeSpace(req.BackupRoot, requiredBytes, s.spaceChecker); err != nil {
				recordErr(err)
				safeLog(s.logger, "sessionbackup: daily auto-save failed for %q: %s", req.Metadata.Name, StripSecrets(err.Error()))
				continue
			}
		}
		res, err := SaveCellSnapshot(req)
		if err != nil {
			if errors.Is(err, ErrNotOwned) {
				summary.Skipped++
				continue
			}
			recordErr(err)
			safeLog(s.logger, "sessionbackup: daily auto-save failed for %q: %s", req.Metadata.Name, StripSecrets(err.Error()))
			continue
		}
		summary.Saved++
		if s.skipUnchanged && cellKey != "" && contentHash != "" {
			updatedHashes[cellKey] = contentHash
		}

		if s.librarySync != nil {
			if syncErr := s.librarySync(ctx, res); syncErr != nil {
				if IsConnectionError(syncErr) {
					syncNotice = AutoSaveOfflineNotice
				} else {
					recordErr(syncErr)
					safeLog(s.logger, "sessionbackup: daily auto-save failed for %q: %s", req.Metadata.Name, StripSecrets(syncErr.Error()))
				}
			}
		}
	}

	summary.SyncNotice = syncNotice
	lastErr := ""
	if len(summary.Errors) > 0 {
		lastErr = strings.Join(summary.Errors, " ")
	}
	s.recordPass(now, summary.Saved, lastErr, syncNotice, updatedHashes)
	return summary
}

func autoSaveCellKey(req CellSnapshotRequest) string {
	for _, cand := range []string{req.Metadata.CellName, req.Metadata.Name, req.Metadata.SessionID} {
		if trimmed := strings.TrimSpace(cand); trimmed != "" {
			return strings.ToLower(trimmed)
		}
	}
	return ""
}

func fingerprintSnapshotRequest(req CellSnapshotRequest) string {
	h := sha256.New()
	writeField := func(label, val string) {
		_, _ = h.Write([]byte(label))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(val))
		_, _ = h.Write([]byte{0})
	}
	writeField("name", strings.TrimSpace(req.Metadata.Name))
	writeField("cell", strings.TrimSpace(req.Metadata.CellName))
	writeField("program", strings.TrimSpace(req.Metadata.Program))
	if len(req.Metadata.Rules) > 0 {
		rules := append([]string(nil), req.Metadata.Rules...)
		sort.Strings(rules)
		for _, r := range rules {
			writeField("rule", strings.TrimSpace(StripSecrets(r)))
		}
	}
	if len(req.InlineHistory) > 0 {
		_, _ = h.Write([]byte("inline\x00"))
		_, _ = h.Write(StripSecretsBytes(req.InlineHistory))
		_, _ = h.Write([]byte{0})
	}
	convFiles := append([]string(nil), req.ConversationFiles...)
	sort.Strings(convFiles)
	for _, src := range convFiles {
		src = strings.TrimSpace(src)
		if src == "" || IsSecretFileName(src) {
			continue
		}
		data, _, err := readSnapshotFile(src)
		if err != nil {
			continue
		}
		writeField("file", filepath.Base(src))
		_, _ = h.Write(StripSecretsBytes(data))
		_, _ = h.Write([]byte{0})
	}
	srcDirs := append([]string(nil), req.SourceDirs...)
	sort.Strings(srcDirs)
	for _, dir := range srcDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		_ = copySafeDir(dir, nil, func(rel string, data []byte, _ bool) error {
			writeField("dirfile", rel)
			_, _ = h.Write(StripSecretsBytes(data))
			_, _ = h.Write([]byte{0})
			return nil
		})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *DailyAutoSave) recordPass(at time.Time, saved int, lastErr, syncNotice string, hashes map[string]string) {
	if strings.TrimSpace(s.prefsDir) == "" {
		return
	}
	s.prefsMu.Lock()
	defer s.prefsMu.Unlock()
	prefs := LoadAutoSavePrefs(s.prefsDir)
	atRFC3339 := at.UTC().Format(time.RFC3339)
	prefs.LastRunAt = atRFC3339
	prefs.LastAttemptAt = atRFC3339
	prefs.LastSavedCnt = saved
	cleanErr := strings.TrimSpace(StripSecrets(lastErr))
	cleanSync := strings.TrimSpace(StripSecrets(syncNotice))
	if cleanErr == "" {
		prefs.LastSuccessAt = atRFC3339
		prefs.LastError = ""
	} else {
		prefs.LastError = cleanErr
	}
	prefs.SyncNotice = cleanSync
	if s.skipUnchanged && len(hashes) > 0 {
		prefs.LastContentHashes = hashes
	}
	if err := SaveAutoSavePrefs(s.prefsDir, prefs); err != nil {
		s.mu.Lock()
		s.hasMemState = true
		s.memLastRunAt = atRFC3339
		s.memLastSaved = saved
		s.memLastError = cleanErr
		s.memSyncNotice = cleanSync
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.hasMemState = false
	s.memLastRunAt = ""
	s.memLastSaved = 0
	s.memLastError = ""
	s.memSyncNotice = ""
	s.mu.Unlock()
}

func (s *DailyAutoSave) effectiveInterval(prefs AutoSavePrefs) time.Duration {
	if s != nil && s.interval > 0 {
		return s.interval
	}
	if prefs.IntervalHours > 0 {
		hrs := prefs.IntervalHours
		if hrs > maxAutoSaveIntervalHours {
			hrs = maxAutoSaveIntervalHours
		}
		return time.Duration(hrs) * time.Hour
	}
	return DefaultAutoSaveInterval
}
