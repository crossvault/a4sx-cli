package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	defaultUpdatePlanTTL                = 60 * time.Second
	defaultUpdateStopTimeout            = 10 * time.Second
	defaultUpdatePollInterval           = 200 * time.Millisecond
	defaultUpdateVerifyTimeout          = 60 * time.Second
	defaultUpdateCmdTimeout             = 120 * time.Second
	defaultUpdaterWaitDelay             = 5 * time.Second
	defaultMeasureVersionTimeout        = 60 * time.Second
	defaultMeasureVersionPollInterval   = 1 * time.Second
	defaultMeasureVersionAttemptTimeout = 3500 * time.Millisecond
	maxImmediateVersionRetries          = 3
	defaultAvailableVersionTimeout      = 4 * time.Second
	defaultAvailableVersionBgTimeout    = 30 * time.Second
	defaultAvailableVersionSuccessTTL   = 4 * time.Hour
	defaultAvailableVersionFailureTTL   = 10 * time.Minute
	maxUpdaterOutputBytes               = 1 << 20
	maxAvailableVersionBodyBytes        = 64 * 1024
	maxStoredUpdatePlans                = 32
	updateStageStoppingCells            = "stopping_cells"
	updateStageRunningUpdater           = "running_updater"
	updateStageVerifyingVer             = "verifying_version"
	updateStageRecoveringCells          = "recovering_cells"
)

var errAvailableVersionUnknown = errors.New("available_version_unknown")

type programsUpdateCopy struct {
	Disabled                         string `json:"disabled"`
	ElevatedRefused                  string `json:"elevated_refused"`
	UpdateInProgress                 string `json:"update_in_progress"`
	NotSupported                     string `json:"not_supported"`
	NotInstalled                     string `json:"not_installed"`
	RestartToFinishUpdate            string `json:"restart_to_finish_update"`
	UpToDate                         string `json:"up_to_date"`
	AvailableVersionUnknown          string `json:"available_version_unknown"`
	PendingRecoveryMessage           string `json:"pending_recovery_message"`
	PendingRecoveryAction            string `json:"pending_recovery_action"`
	PendingRecoveryDismiss           string `json:"pending_recovery_dismiss"`
	PendingRecoveryLeaveStopped      string `json:"pending_recovery_leave_stopped"`
	CellsUnnamed                     string `json:"cells_unnamed"`
	NotOwnedByA4sx                   string `json:"not_owned_by_a4sx"`
	Title                            string `json:"title"`
	WhatHappens                      string `json:"what_happens"`
	WhatHappensNoCells               string `json:"what_happens_no_cells"`
	NoteCodexBgServer                string `json:"note_codex_bg_server"`
	NoteOpenCodeSharedService        string `json:"note_opencode_shared_service"`
	NoteDownloadSourceAndDuration    string `json:"note_download_source_and_duration"`
	NoteRunningWorkLost              string `json:"note_running_work_lost"`
	NoteNoWayBack                    string `json:"note_no_way_back"`
	NoteWingetLicence                string `json:"note_winget_licence"`
	IfUpdateFails                    string `json:"if_update_fails"`
	IfUpdateFailsNoCells             string `json:"if_update_fails_no_cells"`
	ConfirmLabel                     string `json:"confirm_label"`
	CancelLabel                      string `json:"cancel_label"`
	CmdClaudeNative                  string `json:"cmd_claude_native"`
	CmdClaudeWinget                  string `json:"cmd_claude_winget"`
	CmdCodex                         string `json:"cmd_codex"`
	CmdGrok                          string `json:"cmd_grok"`
	CmdOpenCode                      string `json:"cmd_opencode"`
	SummaryNotConfirmed              string `json:"summary_not_confirmed"`
	SummaryPlanInvalid               string `json:"summary_plan_invalid"`
	SummaryCellsChanged              string `json:"summary_cells_changed"`
	SummaryPIDMismatch               string `json:"summary_pid_mismatch"`
	SummaryOwnerMismatch             string `json:"summary_owner_mismatch"`
	SummaryJournalFailed             string `json:"summary_journal_failed"`
	SummaryPendingRecoveryOpen       string `json:"summary_pending_recovery_open"`
	SummaryPendingLeftStopped        string `json:"summary_pending_left_stopped"`
	SummaryVersionCheckTimedOut      string `json:"summary_version_check_timed_out"`
	SummaryCellsStillRunning         string `json:"summary_cells_still_running"`
	SummaryAbortedAfterStopRestored  string `json:"summary_aborted_after_stop_restored"`
	SummaryAbortedAfterStopPartial   string `json:"summary_aborted_after_stop_partial"`
	SummaryAbortedAfterStopNoneBack  string `json:"summary_aborted_after_stop_none_back"`
	SummaryUpdated                   string `json:"summary_updated"`
	SummaryUpdatedNoCells            string `json:"summary_updated_no_cells"`
	SummaryUpdatedRecoveryIncomplete string `json:"summary_updated_recovery_incomplete"`
	SummaryUpdatedPartialCells       string `json:"summary_updated_partial_cells"`
	SummaryUpdatedNoCellsBack        string `json:"summary_updated_no_cells_back"`
	SummaryFailedRestored            string `json:"summary_failed_restored"`
	SummaryFailedRestoredNoLine      string `json:"summary_failed_restored_no_line"`
	SummaryFailedPartialCells        string `json:"summary_failed_partial_cells"`
	SummaryFailedPartialCellsNoLine  string `json:"summary_failed_partial_cells_no_line"`
	SummaryFailedNoCellsBack         string `json:"summary_failed_no_cells_back"`
	SummaryFailedNoCellsBackNoLine   string `json:"summary_failed_no_cells_back_no_line"`
	SummaryFailedNoCells             string `json:"summary_failed_no_cells"`
	SummaryFailedNoCellsNoLine       string `json:"summary_failed_no_cells_no_line"`
	SummaryUnchangedRestored         string `json:"summary_unchanged_restored"`
	SummaryUnchangedRestoredNoLine   string `json:"summary_unchanged_restored_no_line"`
	SummaryUnchangedPartialCells     string `json:"summary_unchanged_partial_cells"`
	SummaryUnchangedPartialNoLine    string `json:"summary_unchanged_partial_cells_no_line"`
	SummaryUnchangedNoCellsBack      string `json:"summary_unchanged_no_cells_back"`
	SummaryUnchangedNoCellsBackNoLn  string `json:"summary_unchanged_no_cells_back_no_line"`
	SummaryUnchangedNoCells          string `json:"summary_unchanged_no_cells"`
	SummaryUnchangedNoCellsNoLine    string `json:"summary_unchanged_no_cells_no_line"`
	SummaryBrokenAfterUpdate         string `json:"summary_broken_after_update"`
	SummaryBrokenAfterUpdateLine     string `json:"summary_broken_after_update_line"`
	SummaryBrokenAfterUpdateMissing  string `json:"summary_broken_after_update_missing_cells"`
	SummaryBrokenAfterUpdateMissLine string `json:"summary_broken_after_update_missing_cells_line"`
	SummaryRecoveryNone              string `json:"summary_recovery_none"`
	SummaryRecoveryDone              string `json:"summary_recovery_done"`
	SummaryRecoveryIncomplete        string `json:"summary_recovery_incomplete"`
	SummaryRecoveryPartial           string `json:"summary_recovery_partial"`
}

var (
	updateCopyOnce sync.Once
	updateCopyData programsUpdateCopy
)

func getProgramsUpdateCopy() programsUpdateCopy {
	updateCopyOnce.Do(func() {
		raw, err := assetsFS.ReadFile("assets/programs_update_copy.json")
		if err != nil {
			return
		}
		_ = json.Unmarshal(raw, &updateCopyData)
	})
	return updateCopyData
}

type programUpdateCmdSpec struct {
	ProgramID                  string
	InstallMethod              string
	Bin                        string
	Args                       []string
	Display                    string
	MayRestartBackgroundServer bool
	SharedServiceRunning       bool
}

// ProgramUpdatePlan is the single-use server-side confirmation payload prepared
// before any cell is stopped or any maker update command runs.
type ProgramUpdatePlan struct {
	OK                         bool                      `json:"ok"`
	Code                       string                    `json:"code,omitempty"`
	Summary                    string                    `json:"summary,omitempty"`
	UpdatePlanID               string                    `json:"update_plan_id,omitempty"`
	ExpiresAt                  string                    `json:"expires_at,omitempty"`
	ProgramID                  string                    `json:"program_id,omitempty"`
	ProgramName                string                    `json:"program_name,omitempty"`
	InstallMethod              string                    `json:"install_method,omitempty"`
	OldVersion                 string                    `json:"old_version,omitempty"`
	NewVersion                 string                    `json:"new_version,omitempty"`
	CommandDisplay             string                    `json:"command_display,omitempty"`
	CellNames                  []string                  `json:"cell_names,omitempty"`
	OwnedCells                 []ProgramUpdateCellRecord `json:"owned_cells,omitempty"`
	AllCellsNamed              bool                      `json:"all_cells_named"`
	Title                      string                    `json:"title,omitempty"`
	WhatHappens                string                    `json:"what_happens,omitempty"`
	ExtraNotes                 []string                  `json:"extra_notes,omitempty"`
	DownloadSource             string                    `json:"download_source,omitempty"`
	EstimatedDuration          string                    `json:"estimated_duration,omitempty"`
	NoRollbackNote             string                    `json:"no_rollback_note,omitempty"`
	LicenseNote                string                    `json:"license_note,omitempty"`
	IfUpdateFails              string                    `json:"if_update_fails,omitempty"`
	ConfirmLabel               string                    `json:"confirm_label,omitempty"`
	CancelLabel                string                    `json:"cancel_label,omitempty"`
	MayRestartBackgroundServer bool                      `json:"may_restart_background_server,omitempty"`
	SharedServiceRunning       bool                      `json:"shared_service_running,omitempty"`
}

// ProgramUpdateResult is returned by ExecuteProgramUpdate.
type ProgramUpdateResult struct {
	OK              bool     `json:"ok"`
	Code            string   `json:"code,omitempty"`
	Summary         string   `json:"summary,omitempty"`
	ProgramID       string   `json:"program_id,omitempty"`
	ProgramName     string   `json:"program_name,omitempty"`
	OldVersion      string   `json:"old_version,omitempty"`
	TargetVersion   string   `json:"target_version,omitempty"`
	AfterVersion    string   `json:"after_version,omitempty"`
	ReinstallHint   string   `json:"reinstall_hint,omitempty"`
	MakerLastLine   string   `json:"maker_last_line,omitempty"`
	CellsRestored   bool     `json:"cells_restored"`
	NewProcessAlive bool     `json:"new_process_alive,omitempty"`
	RestoredCells   []string `json:"restored_cells,omitempty"`
	MissingCells    []string `json:"missing_cells,omitempty"`
	NewCellNames    []string `json:"new_cell_names,omitempty"`
	StoppedPIDs     []int    `json:"stopped_pids,omitempty"`
}

// ProgramUpdateRecoveryResult is returned by RecoverPendingProgramUpdates.
type ProgramUpdateRecoveryResult struct {
	OK             bool     `json:"ok"`
	Code           string   `json:"code,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Pending        bool     `json:"pending"`
	ProgramID      string   `json:"program_id,omitempty"`
	ProgramName    string   `json:"program_name,omitempty"`
	RecoveredCells []string `json:"recovered_cells,omitempty"`
	RemainingCells []string `json:"remaining_cells,omitempty"`
	JournalCleared bool     `json:"journal_cleared"`
}

// PendingProgramUpdateStatus is returned by GetPendingProgramUpdate at app
// startup so the UI can show leftover unrecovered cells and ask the user to
// bring them back.
type PendingProgramUpdateStatus struct {
	Pending           bool     `json:"pending"`
	ProgramID         string   `json:"program_id,omitempty"`
	ProgramName       string   `json:"program_name,omitempty"`
	Stage             string   `json:"stage,omitempty"`
	MissingCells      []string `json:"missing_cells,omitempty"`
	Message           string   `json:"message,omitempty"`
	ActionLabel       string   `json:"action_label,omitempty"`
	DismissLabel      string   `json:"dismiss_label,omitempty"`
	LeaveStoppedLabel string   `json:"leave_stopped_label,omitempty"`
}

// ProgramsUpdateEnv injects all OS, version, updater, journal, and recovery hooks
// so every rule is deterministically tested using stand-ins (NEVER real updates).
type ProgramsUpdateEnv struct {
	GOOS                       string
	JournalPath                string
	CurrentUserID              func() string
	IsElevated                 func() bool
	CheckWritable              func(path string) bool
	ListProcesses              func(ctx context.Context) ([]ProcSample, error)
	ReadCells                  func() ([]ProgramLiveCell, bool)
	AvailableVersionFn         func(ctx context.Context, entry ProgramLiveEntry) string
	LookupAvailableVersion     func(ctx context.Context, entry ProgramLiveEntry) (string, error)
	AvailableVersionSuccessTTL time.Duration
	AvailableVersionFailureTTL time.Duration
	OwnedProgramCells          func(ctx context.Context, entry ProgramLiveEntry) ([]OwnedClaudeCell, error)
	GracefulCloseCell          func(ctx context.Context, target restartTargetProc) error
	RunUpdater                 func(ctx context.Context, bin string, args ...string) ([]byte, error)
	MeasureVersion             func(ctx context.Context, entry ProgramLiveEntry) string
	MeasureVersionErr          func(ctx context.Context, entry ProgramLiveEntry) (string, error)
	MeasureVersionTimeout      time.Duration
	MeasureVersionPollInterval time.Duration
	RecoverCell                func(ctx context.Context, cell ProgramUpdateCellRecord) error
	Now                        func() time.Time
	Sleep                      func(ctx context.Context, d time.Duration)
	PlanTTL                    time.Duration
	StopTimeout                time.Duration
	PollInterval               time.Duration
	VerifyRecoveryTimeout      time.Duration
	VerifyPollInterval         time.Duration
	UpdateTimeout              time.Duration
	UpdaterWaitDelay           time.Duration
	SelfPID                    int
}

type storedUpdatePlan struct {
	ID                string
	ProgramID         string
	ProgramName       string
	GOOS              string
	OwnerID           string
	BinaryPath        string
	OldVersion        string
	TargetVersion     string
	CmdSpec           programUpdateCmdSpec
	CellNames         []string
	ConfirmedCellSet  map[string]bool
	ConfirmedCellRefs []expectedCellRef
	ConfirmedPIDSet   map[int]bool
	SignalTargets     []restartTargetProc
	WaitTargets       []restartTargetProc
	OwnedCells        []ProgramUpdateCellRecord
	EntrySnapshot     ProgramLiveEntry
	ExpiresAt         time.Time
}

type cachedAvailableVersion struct {
	version   string
	ok        bool
	expiresAt time.Time
}

type programsUpdateController struct {
	mu            sync.Mutex
	active        bool
	activePlanID  string
	plans         map[string]storedUpdatePlan
	availMu       sync.Mutex
	availCache    map[string]cachedAvailableVersion
	availInFlight map[string]bool
}

func newProgramsUpdateController() *programsUpdateController {
	return &programsUpdateController{
		plans:         make(map[string]storedUpdatePlan),
		availCache:    make(map[string]cachedAvailableVersion),
		availInFlight: make(map[string]bool),
	}
}

func availableVersionCacheKey(entry ProgramLiveEntry) string {
	return normalizeLiveHarnessID(entry.ID) + "|" + strings.ToLower(strings.TrimSpace(entry.InstallMethod))
}

func (c *programsUpdateController) getCachedAvailableVersion(key string, now time.Time) (version string, ok bool, fresh bool) {
	c.availMu.Lock()
	defer c.availMu.Unlock()
	if c.availCache == nil {
		return "", false, false
	}
	rec, exists := c.availCache[key]
	if !exists || !now.Before(rec.expiresAt) {
		return "", false, false
	}
	return rec.version, rec.ok, true
}

func (c *programsUpdateController) setCachedAvailableVersion(key, version string, success bool, now time.Time, successTTL, failureTTL time.Duration) {
	c.availMu.Lock()
	defer c.availMu.Unlock()
	if c.availCache == nil {
		c.availCache = make(map[string]cachedAvailableVersion)
	}
	ttl := failureTTL
	cleanVer := strings.TrimSpace(version)
	isOK := success && cleanVer != ""
	if isOK {
		ttl = successTTL
	} else {
		cleanVer = ""
	}
	c.availCache[key] = cachedAvailableVersion{
		version:   cleanVer,
		ok:        isOK,
		expiresAt: now.Add(ttl),
	}
}

func (c *programsUpdateController) finishAvailableVersionFetch(key, version string, success bool, now time.Time, successTTL, failureTTL time.Duration) {
	c.availMu.Lock()
	defer c.availMu.Unlock()
	if c.availCache == nil {
		c.availCache = make(map[string]cachedAvailableVersion)
	}
	ttl := failureTTL
	cleanVer := strings.TrimSpace(version)
	isOK := success && cleanVer != ""
	if isOK {
		ttl = successTTL
	} else {
		cleanVer = ""
	}
	c.availCache[key] = cachedAvailableVersion{
		version:   cleanVer,
		ok:        isOK,
		expiresAt: now.Add(ttl),
	}
	delete(c.availInFlight, key)
}

func (c *programsUpdateController) clearAvailableVersionInFlight(key string) {
	c.availMu.Lock()
	delete(c.availInFlight, key)
	c.availMu.Unlock()
}

// annotateAvailability fills AvailableVersion immediately from the in-memory
// cache and kicks off a single deduplicated, parallel background refresh for
// any stale or uncached installed CLIs. It NEVER blocks the page on network I/O.
func (c *programsUpdateController) annotateAvailability(env ProgramsUpdateEnv, snap *ProgramsLiveSnapshot) {
	if snap == nil {
		return
	}
	type fetchItem struct {
		key   string
		entry ProgramLiveEntry
	}
	now := env.Now()
	var toFetch []fetchItem

	c.availMu.Lock()
	if c.availCache == nil {
		c.availCache = make(map[string]cachedAvailableVersion)
	}
	if c.availInFlight == nil {
		c.availInFlight = make(map[string]bool)
	}
	for i := range snap.Programs {
		p := &snap.Programs[i]
		if !p.Installed || p.FoundOnlyRunning || isDesktopProgramID(p.ID) {
			continue
		}
		// Tighten install-source classification and real writability so npm .cmd,
		// scoop, pnpm, non-maker folders, and unwritable paths never appear updatable.
		p.InstallMethod = classifyProgramUpdateInstallSource(p.ID, p.InstallMethod, p.BinaryPath, env.GOOS)
		p.WritableByUser = isUpdateEntryWritable(env, *p)

		key := availableVersionCacheKey(*p)
		if rec, exists := c.availCache[key]; exists && now.Before(rec.expiresAt) {
			if rec.ok && rec.version != "" {
				p.AvailableVersion = rec.version
			}
			continue
		}
		if env.LookupAvailableVersion != nil && !c.availInFlight[key] {
			c.availInFlight[key] = true
			toFetch = append(toFetch, fetchItem{key: key, entry: *p})
		}
	}
	c.availMu.Unlock()

	if len(toFetch) == 0 || env.LookupAvailableVersion == nil {
		return
	}

	lookup := env.LookupAvailableVersion
	nowFn := env.Now
	successTTL := env.AvailableVersionSuccessTTL
	failureTTL := env.AvailableVersionFailureTTL

	go func(items []fetchItem) {
		bgCtx, bgCancel := context.WithTimeout(context.Background(), defaultAvailableVersionBgTimeout)
		defer bgCancel()
		var wg sync.WaitGroup
		for _, item := range items {
			wg.Add(1)
			go func(it fetchItem) {
				defer wg.Done()
				finished := false
				defer func() {
					if !finished {
						c.clearAvailableVersionInFlight(it.key)
					}
				}()
				v, err := lookup(bgCtx, it.entry)
				v = strings.TrimSpace(v)
				c.finishAvailableVersionFetch(it.key, v, err == nil && v != "", nowFn(), successTTL, failureTTL)
				finished = true
			}(item)
		}
		wg.Wait()
	}(toFetch)
}

func (c *programsUpdateController) isActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

func (c *programsUpdateController) store(p storedUpdatePlan, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.plans == nil {
		c.plans = make(map[string]storedUpdatePlan)
	}
	for id, old := range c.plans {
		if now.After(old.ExpiresAt) {
			delete(c.plans, id)
		}
	}
	for len(c.plans) >= maxStoredUpdatePlans {
		var oldestID string
		var oldestAt time.Time
		for id, old := range c.plans {
			if oldestID == "" || old.ExpiresAt.Before(oldestAt) {
				oldestID = id
				oldestAt = old.ExpiresAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(c.plans, oldestID)
	}
	c.plans[p.ID] = p
}

// acquireAndTake atomically enforces both the concurrency guard (two updates at once)
// and single-use plan consumption (duplicate click / plan reuse).
func (c *programsUpdateController) acquireAndTake(planID string, now time.Time) (plan storedUpdatePlan, code string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active {
		if c.activePlanID == planID && planID != "" {
			return storedUpdatePlan{}, "invalid_or_used_plan"
		}
		return storedUpdatePlan{}, "update_in_progress"
	}
	if c.plans == nil {
		return storedUpdatePlan{}, "invalid_or_used_plan"
	}
	p, ok := c.plans[planID]
	if !ok {
		return storedUpdatePlan{}, "invalid_or_used_plan"
	}
	delete(c.plans, planID)
	if now.After(p.ExpiresAt) {
		return storedUpdatePlan{}, "invalid_or_used_plan"
	}
	c.active = true
	c.activePlanID = planID
	return p, ""
}

func (c *programsUpdateController) releaseActive() {
	c.mu.Lock()
	c.active = false
	c.activePlanID = ""
	c.mu.Unlock()
}

func isDesktopProgramID(id string) bool {
	switch id {
	case "antigravity", "cursor", "chatgpt":
		return true
	default:
		return false
	}
}

// classifyProgramUpdateInstallSource tightens install-source detection for
// in-app updates: npm (.cmd/node_modules), scoop, pnpm, and homebrew are never
// treated as maker-native self-updaters, and native/standalone installs must
// live inside an explicit allowlist of known maker folders.
func classifyProgramUpdateInstallSource(programID, declaredMethod, binPath, goos string) string {
	id := normalizeLiveHarnessID(programID)
	method := strings.ToLower(strings.TrimSpace(declaredMethod))
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(binPath), "\\", "/"))
	isWin := strings.EqualFold(strings.TrimSpace(goos), "windows")

	switch {
	case strings.Contains(norm, "/winget/packages/") ||
		strings.Contains(norm, "/microsoft/winget/packages/") ||
		strings.Contains(norm, "/microsoft/winget/links/"):
		return "winget"
	case strings.Contains(norm, "/scoop/"):
		return "scoop"
	case strings.Contains(norm, "/pnpm/") || strings.Contains(norm, "/.local/share/pnpm/"):
		return "pnpm"
	case strings.Contains(norm, "/cellar/") ||
		strings.Contains(norm, "/caskroom/") ||
		strings.Contains(norm, "/homebrew/") ||
		strings.Contains(norm, "/opt/homebrew/") ||
		strings.Contains(norm, "/linuxbrew/"):
		return "homebrew"
	case strings.Contains(norm, "node_modules") ||
		strings.Contains(norm, "/npm/") ||
		strings.Contains(norm, ".npm-global") ||
		strings.Contains(norm, "/nvm/") ||
		strings.Contains(norm, "/fnm/") ||
		strings.Contains(norm, "/volta/") ||
		strings.Contains(norm, "/nodenv/"):
		return "npm"
	}

	if method == "homebrew" || method == "npm" || method == "pnpm" || method == "scoop" || method == "deb" || method == "rpm" || method == "msix" {
		return method
	}
	if method == "winget" {
		return "winget"
	}

	// Windows script shims (.cmd/.bat/.ps1) are package-manager shims, never
	// native self-updating binaries.
	if isWin && (strings.HasSuffix(norm, ".cmd") || strings.HasSuffix(norm, ".bat") || strings.HasSuffix(norm, ".ps1")) {
		return "npm"
	}

	if method == "native" || method == "standalone" {
		if !isAllowlistedMakerFolder(id, norm, isWin) {
			return "unknown"
		}
		return method
	}
	return method
}

func isAllowlistedMakerFolder(programID, normSlashLower string, isWin bool) bool {
	if normSlashLower == "" {
		return false
	}
	// Never allow shared system/root directories or temp folders.
	for _, forbiddenPrefix := range []string{
		"/usr/bin/",
		"/usr/local/bin/",
		"/bin/",
		"/sbin/",
		"/usr/sbin/",
		"/tmp/",
		"/var/tmp/",
		"c:/windows/",
		"c:/program files/",
		"c:/program files (x86)/",
	} {
		if strings.HasPrefix(normSlashLower, forbiddenPrefix) {
			return false
		}
	}

	allowedFragments := []string{"/.local/bin/"}
	switch programID {
	case "claude-code":
		allowedFragments = append(allowedFragments,
			"/.local/share/claude/",
			"/.claude/local/",
			"/.claude/bin/",
		)
		if isWin {
			allowedFragments = append(allowedFragments,
				"/appdata/local/programs/claude/",
				"/appdata/local/claude/",
			)
		}
	case "codex":
		allowedFragments = append(allowedFragments, "/.codex/")
		if isWin {
			allowedFragments = append(allowedFragments, "/appdata/local/programs/codex/")
		}
	case "grok":
		allowedFragments = append(allowedFragments, "/.grok/")
		if isWin {
			allowedFragments = append(allowedFragments, "/appdata/local/programs/grok/")
		}
	case "opencode":
		allowedFragments = append(allowedFragments, "/.opencode/")
		if isWin {
			allowedFragments = append(allowedFragments, "/appdata/local/programs/opencode/")
		}
	default:
		return false
	}

	for _, frag := range allowedFragments {
		if strings.Contains(normSlashLower, frag) {
			return true
		}
	}
	return false
}

func isUpdateEntryWritable(env ProgramsUpdateEnv, entry ProgramLiveEntry) bool {
	if !entry.WritableByUser {
		return false
	}
	bin := strings.TrimSpace(entry.BinaryPath)
	if env.CheckWritable != nil {
		return env.CheckWritable(bin)
	}
	// When the binary path actually exists on the host filesystem, verify real
	// OS write permissions (access(W_OK) on Unix, ACL AccessCheck on Windows)
	// instead of trusting the legacy owner-bit heuristic.
	if bin != "" {
		if _, err := os.Stat(bin); err == nil {
			return defaultRealPathWritable(bin)
		}
	}
	return true
}

func updateDownloadSourceName(programID, installMethod string) string {
	switch normalizeLiveHarnessID(programID) {
	case "claude-code":
		if strings.EqualFold(strings.TrimSpace(installMethod), "winget") {
			return "WinGet (Anthropic)"
		}
		return "Anthropic"
	case "codex":
		return "OpenAI"
	case "grok":
		return "xAI"
	case "opencode":
		return "OpenCode"
	default:
		return "the program's maker"
	}
}

func officialReinstallURL(programID string) string {
	if entry, ok := lookupManifestEntry(programID); ok && strings.TrimSpace(entry.OfficialURL) != "" {
		return strings.TrimSpace(entry.OfficialURL)
	}
	switch normalizeLiveHarnessID(programID) {
	case "claude-code":
		return "https://code.claude.com"
	case "codex":
		return "https://chatgpt.com/codex"
	case "opencode":
		return "https://opencode.ai/product"
	case "grok":
		return "https://docs.x.ai"
	default:
		return ""
	}
}

func checkOpenUpdateJournal(journalPath string) (*ProgramUpdateJournalEntry, []string, error) {
	if strings.TrimSpace(journalPath) == "" {
		return nil, nil, nil
	}
	journal, err := readProgramUpdateJournal(journalPath)
	if err != nil {
		return nil, nil, err
	}
	if journal == nil {
		return nil, nil, nil
	}
	var missing []string
	for _, cell := range journal.CellsToRecover {
		if !cell.Recovered && strings.TrimSpace(cell.CellName) != "" {
			missing = append(missing, strings.TrimSpace(cell.CellName))
		}
	}
	if len(missing) == 0 {
		return nil, nil, nil
	}
	return journal, missing, nil
}

// resolveProgramUpdateCommand enforces the strict non-admin maker-documented
// allowlist. Desktop apps, admin/non-writable paths, homebrew, npm, scoop,
// pnpm, non-maker folders, and shells are never eligible.
func resolveProgramUpdateCommand(entry ProgramLiveEntry, goos string) (programUpdateCmdSpec, bool, string) {
	cp := getProgramsUpdateCopy()
	id := normalizeLiveHarnessID(entry.ID)
	if id == "" {
		return programUpdateCmdSpec{}, false, "not_supported"
	}

	if isDesktopProgramID(id) {
		if strings.TrimSpace(entry.StagedUpdateVersion) != "" {
			return programUpdateCmdSpec{}, false, "restart_to_finish_update"
		}
		return programUpdateCmdSpec{}, false, "not_supported"
	}

	if !entry.Installed {
		return programUpdateCmdSpec{}, false, "not_installed"
	}
	if entry.FoundOnlyRunning {
		return programUpdateCmdSpec{}, false, "not_supported"
	}
	if !entry.WritableByUser {
		return programUpdateCmdSpec{}, false, "not_supported"
	}

	bin := strings.TrimSpace(entry.BinaryPath)
	method := classifyProgramUpdateInstallSource(id, entry.InstallMethod, bin, goos)

	var spec programUpdateCmdSpec
	switch id {
	case "claude-code":
		switch method {
		case "native":
			if bin == "" {
				return programUpdateCmdSpec{}, false, "not_supported"
			}
			spec = programUpdateCmdSpec{
				ProgramID:     id,
				InstallMethod: method,
				Bin:           bin,
				Args:          []string{"update"},
				Display:       cp.CmdClaudeNative,
			}
		case "winget":
			if strings.ToLower(strings.TrimSpace(goos)) != "windows" {
				return programUpdateCmdSpec{}, false, "not_supported"
			}
			spec = programUpdateCmdSpec{
				ProgramID:     id,
				InstallMethod: method,
				Bin:           "winget",
				Args: []string{
					"upgrade",
					"--id", "Anthropic.ClaudeCode",
					"--exact",
					"--accept-source-agreements",
					"--accept-package-agreements",
					"--silent",
				},
				Display: cp.CmdClaudeWinget,
			}
		default:
			return programUpdateCmdSpec{}, false, "not_supported"
		}

	case "codex":
		if method != "standalone" && method != "native" {
			return programUpdateCmdSpec{}, false, "not_supported"
		}
		if bin == "" {
			return programUpdateCmdSpec{}, false, "not_supported"
		}
		spec = programUpdateCmdSpec{
			ProgramID:                  id,
			InstallMethod:              method,
			Bin:                        bin,
			Args:                       []string{"update"},
			Display:                    cp.CmdCodex,
			MayRestartBackgroundServer: true,
		}

	case "grok":
		if method != "standalone" && method != "native" {
			return programUpdateCmdSpec{}, false, "not_supported"
		}
		if bin == "" {
			return programUpdateCmdSpec{}, false, "not_supported"
		}
		spec = programUpdateCmdSpec{
			ProgramID:     id,
			InstallMethod: method,
			Bin:           bin,
			Args:          []string{"update"},
			Display:       cp.CmdGrok,
		}

	case "opencode":
		if method != "native" && method != "standalone" {
			return programUpdateCmdSpec{}, false, "not_supported"
		}
		if bin == "" {
			return programUpdateCmdSpec{}, false, "not_supported"
		}
		spec = programUpdateCmdSpec{
			ProgramID:            id,
			InstallMethod:        method,
			Bin:                  bin,
			Args:                 []string{"upgrade"},
			Display:              cp.CmdOpenCode,
			SharedServiceRunning: entry.SharedServiceRunning,
		}

	default:
		return programUpdateCmdSpec{}, false, "not_supported"
	}

	if err := validateAllowlistedUpdateCmd(spec); err != nil {
		return programUpdateCmdSpec{}, false, "not_supported"
	}
	return spec, true, ""
}

// validateAllowlistedUpdateCmd is a defense-in-depth gate guaranteeing direct
// argv invocation of the exact maker binary — NEVER a shell or web-pipe script.
func validateAllowlistedUpdateCmd(spec programUpdateCmdSpec) error {
	bin := strings.TrimSpace(spec.Bin)
	if bin == "" || strings.ContainsAny(bin, "\x00\r\n|;&`<>") {
		return errors.New("unsafe_bin")
	}
	base := pathBaseLower(bin)
	switch base {
	case "sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh",
		"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
		"curl", "curl.exe", "wget", "wget.exe", "mshta", "mshta.exe",
		"wscript", "wscript.exe", "cscript", "cscript.exe":
		return errors.New("shell_forbidden")
	}
	if len(spec.Args) == 0 {
		return errors.New("empty_args")
	}
	for _, a := range spec.Args {
		if a == "" || strings.ContainsAny(a, "\x00\r\n|;&`<>") || strings.Contains(a, "$(") {
			return errors.New("unsafe_arg")
		}
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "-c" || low == "/c" || low == "-command" || low == "-encodedcommand" || low == "-enc" {
			return errors.New("shell_flag_forbidden")
		}
	}
	switch spec.ProgramID {
	case "claude-code":
		if spec.InstallMethod == "winget" {
			if base != "winget" && base != "winget.exe" {
				return errors.New("bad_winget_bin")
			}
			want := []string{
				"upgrade",
				"--id", "Anthropic.ClaudeCode",
				"--exact",
				"--accept-source-agreements",
				"--accept-package-agreements",
				"--silent",
			}
			if len(spec.Args) != len(want) {
				return errors.New("bad_winget_args")
			}
			for i := range want {
				if spec.Args[i] != want[i] {
					return errors.New("bad_winget_args")
				}
			}
			return nil
		}
		if len(spec.Args) != 1 || spec.Args[0] != "update" {
			return errors.New("bad_claude_args")
		}
		return nil
	case "codex", "grok":
		if len(spec.Args) != 1 || spec.Args[0] != "update" {
			return errors.New("bad_update_args")
		}
		return nil
	case "opencode":
		if len(spec.Args) != 1 || spec.Args[0] != "upgrade" {
			return errors.New("bad_upgrade_args")
		}
		return nil
	default:
		return errors.New("unknown_program")
	}
}

// limitedUpdaterBuffer is a concurrency-safe bounded tail buffer for updater
// stdout+stderr so verbose updaters cannot OOM the app while preserving the
// final lines for sanitizeMakerLastLine.
type limitedUpdaterBuffer struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
}

func newLimitedUpdaterBuffer(limit int) *limitedUpdaterBuffer {
	if limit <= 0 {
		limit = maxUpdaterOutputBytes
	}
	return &limitedUpdaterBuffer{limit: limit}
}

func (b *limitedUpdaterBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n >= b.limit {
		b.buf.Reset()
		b.buf.Write(p[n-b.limit:])
		return n, nil
	}
	if b.buf.Len()+n > b.limit {
		drop := b.buf.Len() + n - b.limit
		b.buf.Next(drop)
	}
	b.buf.Write(p)
	return n, nil
}

func (b *limitedUpdaterBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func updaterWorkDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(home)
}

func defaultRunProgramUpdater(ctx context.Context, bin string, args ...string) ([]byte, error) {
	install.BlockRealInTests("program_update_exec")
	return runProgramUpdaterWithWaitDelay(ctx, defaultUpdaterWaitDelay, scrubA4SXEnv(os.Environ()), updaterWorkDir(), bin, args...)
}

type availableVersionSource struct {
	URL    string
	Format string // "npm_json" | "github_release_json" | "plain_text"
}

var claudeNativeAvailableVersionSource = availableVersionSource{
	URL:    "https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/latest",
	Format: "plain_text",
}

var availableVersionSources = map[string]availableVersionSource{
	"claude-code": {URL: "https://registry.npmjs.org/@anthropic-ai/claude-code/latest", Format: "npm_json"},
	"codex":       {URL: "https://registry.npmjs.org/@openai/codex/latest", Format: "npm_json"},
	"grok":        {URL: "https://registry.npmjs.org/@xai-official/grok/latest", Format: "npm_json"},
	"opencode":    {URL: "https://api.github.com/repos/anomalyco/opencode/releases/latest", Format: "github_release_json"},
}

// availableVersionSourceForEntry chooses the read-only release metadata source
// matching how the CLI is installed. Native Claude Code (`claude update`) uses
// Anthropic's official native release channel (default `latest`, plain text)
// rather than the npm registry; we never inspect ~/.claude/settings.json.
func availableVersionSourceForEntry(entry ProgramLiveEntry, goos string) (availableVersionSource, bool) {
	id := normalizeLiveHarnessID(entry.ID)
	if id == "claude-code" {
		method := strings.ToLower(strings.TrimSpace(entry.InstallMethod))
		if strings.TrimSpace(entry.BinaryPath) != "" {
			method = classifyProgramUpdateInstallSource(id, entry.InstallMethod, entry.BinaryPath, goos)
		}
		if method == "native" {
			return claudeNativeAvailableVersionSource, true
		}
	}
	src, ok := availableVersionSources[id]
	return src, ok
}

var reWingetVersionLine = regexp.MustCompile(`(?im)^\s*Version\s*:\s*([^\r\n]+)$`)

func parseWingetShowVersion(raw []byte) string {
	m := reWingetVersionLine.FindSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	return parseSemverLike(string(m[1]))
}

func lookupAvailableVersionFromURL(ctx context.Context, client *http.Client, rawURL, format string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return "", errors.New("invalid_version_source_url")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, defaultAvailableVersionTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	if format == "plain_text" {
		req.Header.Set("Accept", "text/plain, */*")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set("User-Agent", "a4sx-update-check")

	if client == nil {
		origHost := strings.ToLower(parsed.Hostname())
		client = &http.Client{
			Timeout: defaultAvailableVersionTimeout,
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("too_many_redirects")
				}
				if !strings.EqualFold(r.URL.Scheme, "https") || !strings.EqualFold(r.URL.Hostname(), origHost) {
					return errors.New("cross_host_redirect_blocked")
				}
				return nil
			},
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("http_status_%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAvailableVersionBodyBytes))
	if err != nil {
		return "", err
	}

	switch format {
	case "npm_json":
		var doc struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return "", err
		}
		return parseSemverLike(doc.Version), nil
	case "github_release_json":
		var doc struct {
			TagName string `json:"tag_name"`
			Name    string `json:"name"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return "", err
		}
		if v := parseSemverLike(doc.TagName); v != "" {
			return v, nil
		}
		return parseSemverLike(doc.Name), nil
	default:
		return parseSemverLike(string(body)), nil
	}
}

// defaultLookupAvailableVersion queries the official read-only metadata source
// for an allowlisted CLI program under a strict timeout, returning ("", err) on
// offline/network/parse errors so callers report unknown instead of up to date.
func defaultLookupAvailableVersion(ctx context.Context, entry ProgramLiveEntry, goos string) (string, error) {
	id := normalizeLiveHarnessID(entry.ID)
	if id == "" || isDesktopProgramID(id) || !entry.Installed || entry.FoundOnlyRunning {
		return "", nil
	}
	// Never reach out to the public internet or real winget during unit tests.
	if testing.Testing() {
		return "", nil
	}

	method := strings.ToLower(strings.TrimSpace(entry.InstallMethod))
	if id == "claude-code" && method == "winget" && strings.EqualFold(strings.TrimSpace(goos), "windows") {
		out, err := status.RunReadOnly(
			ctx,
			defaultAvailableVersionTimeout,
			maxAvailableVersionBodyBytes,
			"winget",
			"show",
			"--id", "Anthropic.ClaudeCode",
			"--exact",
			"--source", "winget",
			"--accept-source-agreements",
		)
		if err == nil {
			if v := parseWingetShowVersion(out); v != "" {
				return v, nil
			}
		}
	}

	src, ok := availableVersionSourceForEntry(entry, goos)
	if !ok {
		return "", nil
	}
	return lookupAvailableVersionFromURL(ctx, nil, src.URL, src.Format)
}

func runScannerMeasureVersion(ctx context.Context, scanner *ProgramsLiveScanner, entry ProgramLiveEntry) (string, error) {
	if scanner == nil || entry.FoundOnlyRunning || strings.TrimSpace(entry.BinaryPath) == "" {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	attemptCtx, cancel := context.WithTimeout(ctx, defaultMeasureVersionAttemptTimeout)
	defer cancel()
	out, err := scanner.run(attemptCtx, entry.BinaryPath, "--version")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(attemptCtx.Err(), context.DeadlineExceeded) {
			return "", context.DeadlineExceeded
		}
		return "", err
	}
	return parseSemverLike(string(out)), nil
}

// measureVersionAfterUpdate polls/retries MeasureVersion up to MeasureVersionTimeout
// (default 60s) so a freshly written binary slowed by first-launch virus scanning
// is not misreported as broken, and distinguishes a timeout from a binary that
// immediately fails to start.
func measureVersionAfterUpdate(ctx context.Context, env ProgramsUpdateEnv, entry ProgramLiveEntry) (string, bool) {
	timeout := env.MeasureVersionTimeout
	if timeout <= 0 {
		timeout = defaultMeasureVersionTimeout
	}
	pollInterval := env.MeasureVersionPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultMeasureVersionPollInterval
	}
	if ctx == nil {
		ctx = context.Background()
	}
	measureCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	deadline := env.Now().Add(timeout)
	consecutiveNonTimeoutFailures := 0
	sawTimeout := false

	for {
		var raw string
		var err error
		if env.MeasureVersionErr != nil {
			raw, err = env.MeasureVersionErr(measureCtx, entry)
		} else if env.MeasureVersion != nil {
			raw = env.MeasureVersion(measureCtx, entry)
			if measureCtx.Err() != nil {
				err = measureCtx.Err()
			}
		}
		if v := strings.TrimSpace(raw); v != "" {
			return v, false
		}

		attemptTimedOut := errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(measureCtx.Err(), context.DeadlineExceeded) ||
			errors.Is(ctx.Err(), context.DeadlineExceeded)
		if attemptTimedOut {
			sawTimeout = true
			consecutiveNonTimeoutFailures = 0
		} else {
			consecutiveNonTimeoutFailures++
			if consecutiveNonTimeoutFailures >= maxImmediateVersionRetries {
				return "", false
			}
		}

		if !env.Now().Before(deadline) || measureCtx.Err() != nil || ctx.Err() != nil {
			return "", sawTimeout || errors.Is(measureCtx.Err(), context.DeadlineExceeded)
		}
		env.Sleep(measureCtx, pollInterval)
		if !env.Now().Before(deadline) || measureCtx.Err() != nil || ctx.Err() != nil {
			return "", sawTimeout || errors.Is(measureCtx.Err(), context.DeadlineExceeded)
		}
	}
}

// defaultRecoverUpdatedCell fails closed whenever no real Open again / sidebar
// cell relauncher was wired. It NEVER spawns a detached terminal-less `--resume`
// process.
func defaultRecoverUpdatedCell(_ context.Context, _ ProgramUpdateCellRecord) error {
	return errOpenAgainUnavailable
}

func fillUpdateEnvDefaults(env ProgramsUpdateEnv, scanner *ProgramsLiveScanner, defaultJournalPath string) ProgramsUpdateEnv {
	if strings.TrimSpace(env.GOOS) == "" {
		if scanner != nil && strings.TrimSpace(scanner.env.GOOS) != "" {
			env.GOOS = scanner.env.GOOS
		} else {
			env.GOOS = runtime.GOOS
		}
	}
	if strings.TrimSpace(env.JournalPath) == "" {
		env.JournalPath = defaultJournalPath
	}
	if env.CurrentUserID == nil {
		if scanner != nil && scanner.env.CurrentUserID != nil {
			env.CurrentUserID = scanner.env.CurrentUserID
		} else {
			env.CurrentUserID = defaultCurrentUserID
		}
	}
	if env.IsElevated == nil {
		if scanner != nil && scanner.env.IsElevated != nil {
			env.IsElevated = scanner.env.IsElevated
		} else {
			env.IsElevated = status.IsElevated
		}
	}
	if env.ListProcesses == nil {
		if scanner != nil && scanner.env.ListProcesses != nil {
			env.ListProcesses = scanner.env.ListProcesses
		} else {
			env.ListProcesses = defaultListProcesses
		}
	}
	if env.AvailableVersionSuccessTTL <= 0 {
		env.AvailableVersionSuccessTTL = defaultAvailableVersionSuccessTTL
	}
	if env.AvailableVersionFailureTTL <= 0 {
		env.AvailableVersionFailureTTL = defaultAvailableVersionFailureTTL
	}
	if env.LookupAvailableVersion == nil {
		if env.AvailableVersionFn != nil {
			fn := env.AvailableVersionFn
			env.LookupAvailableVersion = func(ctx context.Context, entry ProgramLiveEntry) (string, error) {
				v := strings.TrimSpace(fn(ctx, entry))
				if v == "" {
					return "", errAvailableVersionUnknown
				}
				return v, nil
			}
		} else {
			goos := env.GOOS
			env.LookupAvailableVersion = func(ctx context.Context, entry ProgramLiveEntry) (string, error) {
				return defaultLookupAvailableVersion(ctx, entry, goos)
			}
		}
	}
	if env.AvailableVersionFn == nil {
		lookup := env.LookupAvailableVersion
		env.AvailableVersionFn = func(ctx context.Context, entry ProgramLiveEntry) string {
			v, err := lookup(ctx, entry)
			if err != nil {
				return ""
			}
			return strings.TrimSpace(v)
		}
	}
	if env.OwnedProgramCells == nil {
		env.OwnedProgramCells = func(ctx context.Context, entry ProgramLiveEntry) ([]OwnedClaudeCell, error) {
			return defaultOwnedA4sxCells(ctx, nil, entry, env.ListProcesses)
		}
	}
	if env.GracefulCloseCell == nil {
		env.GracefulCloseCell = defaultGracefulCloseUpdateCell
	}
	if env.UpdaterWaitDelay <= 0 {
		env.UpdaterWaitDelay = defaultUpdaterWaitDelay
	}
	if env.RunUpdater == nil {
		waitDelay := env.UpdaterWaitDelay
		env.RunUpdater = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			install.BlockRealInTests("program_update_exec")
			return runProgramUpdaterWithWaitDelay(ctx, waitDelay, scrubA4SXEnv(os.Environ()), updaterWorkDir(), bin, args...)
		}
	}
	if env.MeasureVersion == nil && env.MeasureVersionErr == nil {
		env.MeasureVersionErr = func(ctx context.Context, entry ProgramLiveEntry) (string, error) {
			return runScannerMeasureVersion(ctx, scanner, entry)
		}
		env.MeasureVersion = func(ctx context.Context, entry ProgramLiveEntry) string {
			v, _ := runScannerMeasureVersion(ctx, scanner, entry)
			return v
		}
	} else if env.MeasureVersion == nil && env.MeasureVersionErr != nil {
		probeErr := env.MeasureVersionErr
		env.MeasureVersion = func(ctx context.Context, entry ProgramLiveEntry) string {
			v, _ := probeErr(ctx, entry)
			return v
		}
	}
	if env.MeasureVersionTimeout <= 0 {
		env.MeasureVersionTimeout = defaultMeasureVersionTimeout
	}
	if env.MeasureVersionPollInterval <= 0 {
		if env.PollInterval > 0 {
			env.MeasureVersionPollInterval = env.PollInterval
		} else {
			env.MeasureVersionPollInterval = defaultMeasureVersionPollInterval
		}
	}
	if env.RecoverCell == nil {
		env.RecoverCell = defaultRecoverUpdatedCell
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Sleep == nil {
		env.Sleep = func(ctx context.Context, d time.Duration) {
			if d <= 0 {
				return
			}
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		}
	}
	if env.PlanTTL <= 0 {
		env.PlanTTL = defaultUpdatePlanTTL
	}
	if env.StopTimeout <= 0 {
		env.StopTimeout = defaultUpdateStopTimeout
	}
	if env.PollInterval <= 0 {
		env.PollInterval = defaultUpdatePollInterval
	}
	if env.VerifyRecoveryTimeout <= 0 {
		env.VerifyRecoveryTimeout = defaultUpdateVerifyTimeout
	}
	if env.VerifyPollInterval <= 0 {
		if env.PollInterval > 0 {
			env.VerifyPollInterval = env.PollInterval
		} else {
			env.VerifyPollInterval = defaultUpdatePollInterval
		}
	}
	if env.UpdateTimeout <= 0 {
		env.UpdateTimeout = defaultUpdateCmdTimeout
	}
	if env.SelfPID <= 0 {
		env.SelfPID = os.Getpid()
	}
	return env
}

var reANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// sanitizeMakerLastLine extracts the last non-empty line from updater output,
// strips ANSI/control characters, redacts secrets, and bounds length cleanly.
func sanitizeMakerLastLine(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	clean := reANSI.ReplaceAllString(string(raw), "")
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	clean = strings.ReplaceAll(clean, "\r", "\n")
	lines := strings.Split(clean, "\n")
	var last string
	for i := len(lines) - 1; i >= 0; i-- {
		cand := stripControlChars(lines[i])
		if cand != "" {
			last = cand
			break
		}
	}
	if last == "" {
		return ""
	}
	return strings.TrimSpace(status.SanitizeOutputWithLimit(last, 180))
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func cellRecordRef(cell ProgramUpdateCellRecord) expectedCellRef {
	return expectedCellRef{
		Name:       strings.TrimSpace(cell.CellName),
		InstanceID: strings.TrimSpace(cell.InstanceID),
		MeshID:     strings.TrimSpace(cell.MeshID),
	}
}

func collectActiveCellRefs(entry ProgramLiveEntry, owned []ProgramUpdateCellRecord) []expectedCellRef {
	seen := make(map[string]bool)
	var out []expectedCellRef
	push := func(ref expectedCellRef) {
		ref.Name = strings.TrimSpace(ref.Name)
		ref.InstanceID = strings.TrimSpace(ref.InstanceID)
		ref.MeshID = strings.TrimSpace(ref.MeshID)
		if ref.Name == "" {
			return
		}
		key := cellIdentityKey(ref.InstanceID, ref.MeshID, ref.Name)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ref)
	}
	for _, c := range entry.Cells {
		if c.Busy || isLiveCellStateBusy(c.State) {
			push(expectedCellRef{
				Name:       c.Name,
				InstanceID: c.InstanceID,
				MeshID:     c.MeshID,
			})
		}
	}
	for _, o := range owned {
		push(cellRecordRef(o))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].MeshID != out[j].MeshID {
			return out[i].MeshID < out[j].MeshID
		}
		return out[i].InstanceID < out[j].InstanceID
	})
	return out
}

func confirmedCellRefsContain(confirmed []expectedCellRef, ref expectedCellRef) bool {
	for _, c := range confirmed {
		if expectedCellRefMatches(c, ref) {
			return true
		}
	}
	return false
}

func collectActiveCellNames(entry ProgramLiveEntry, owned []ProgramUpdateCellRecord) []string {
	seen := make(map[string]bool)
	var out []string
	push := func(name string) {
		n := strings.TrimSpace(name)
		if n == "" {
			return
		}
		key := strings.ToLower(n)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, n)
	}
	for _, c := range entry.Cells {
		if c.Busy || isLiveCellStateBusy(c.State) {
			push(c.Name)
		}
	}
	for _, o := range owned {
		push(o.CellName)
	}
	sort.Strings(out)
	return out
}

func filterOwnedProgramProcessesForUpdate(
	entry ProgramLiveEntry,
	owned []OwnedClaudeCell,
	ownerID string,
) (signalTargets []restartTargetProc, waitTargets []restartTargetProc, records []ProgramUpdateCellRecord, unownedRootFound bool) {
	if len(entry.Processes) == 0 {
		return nil, nil, nil, false
	}
	ownedByPID := make(map[int]OwnedClaudeCell, len(owned))
	for _, o := range owned {
		if o.PID > 0 {
			ownedByPID[o.PID] = o
		}
	}

	byPID := make(map[int]ProgramLiveProcess, len(entry.Processes))
	children := make(map[int][]int, len(entry.Processes))
	for _, p := range entry.Processes {
		byPID[p.PID] = p
		if p.ParentPID > 0 && p.ParentPID != p.PID {
			children[p.ParentPID] = append(children[p.ParentPID], p.PID)
		}
	}

	visited := make(map[int]bool)
	queue := make([]int, 0, len(owned))

	for _, p := range entry.Processes {
		if !p.IsRoot {
			continue
		}
		oc, ok := ownedByPID[p.PID]
		if !ok || (oc.StartTimeUnixNano > 0 && p.StartTimeUnixNano != oc.StartTimeUnixNano) {
			unownedRootFound = true
			continue
		}
		binPath := strings.TrimSpace(entry.BinaryPath)
		if binPath == "" {
			binPath = strings.TrimSpace(p.ExePath)
		}
		t := restartTargetProc{
			PID:               p.PID,
			ParentPID:         p.ParentPID,
			OwnerID:           ownerID,
			StartTimeUnixNano: p.StartTimeUnixNano,
			ExePath:           p.ExePath,
			BundlePath:        p.BundlePath,
			IsRoot:            true,
			SessionID:         strings.TrimSpace(oc.SessionID),
			Cwd:               strings.TrimSpace(oc.Cwd),
			CellName:          strings.TrimSpace(oc.CellName),
			InstanceID:        strings.TrimSpace(oc.InstanceID),
			MeshID:            strings.TrimSpace(oc.MeshID),
			ChatID:            strings.TrimSpace(oc.ChatID),
		}
		signalTargets = append(signalTargets, t)
		records = append(records, ProgramUpdateCellRecord{
			CellName:          t.CellName,
			InstanceID:        t.InstanceID,
			MeshID:            t.MeshID,
			ChatID:            t.ChatID,
			Harness:           entry.ID,
			SessionID:         t.SessionID,
			Cwd:               t.Cwd,
			BinaryPath:        binPath,
			PID:               t.PID,
			StartTimeUnixNano: t.StartTimeUnixNano,
		})
		if !visited[p.PID] {
			visited[p.PID] = true
			queue = append(queue, p.PID)
		}
	}

	if unownedRootFound || len(signalTargets) == 0 {
		return nil, nil, nil, true
	}

	for head := 0; head < len(queue); head++ {
		pid := queue[head]
		for _, child := range children[pid] {
			if !visited[child] {
				if _, ok := byPID[child]; ok {
					visited[child] = true
					queue = append(queue, child)
				}
			}
		}
	}

	waitTargets = make([]restartTargetProc, 0, len(visited))
	for pid := range visited {
		p := byPID[pid]
		oc := ownedByPID[pid]
		waitTargets = append(waitTargets, restartTargetProc{
			PID:               p.PID,
			ParentPID:         p.ParentPID,
			OwnerID:           ownerID,
			StartTimeUnixNano: p.StartTimeUnixNano,
			ExePath:           p.ExePath,
			BundlePath:        p.BundlePath,
			IsRoot:            p.IsRoot,
			SessionID:         strings.TrimSpace(oc.SessionID),
			Cwd:               strings.TrimSpace(oc.Cwd),
			CellName:          strings.TrimSpace(oc.CellName),
			InstanceID:        strings.TrimSpace(oc.InstanceID),
			MeshID:            strings.TrimSpace(oc.MeshID),
			ChatID:            strings.TrimSpace(oc.ChatID),
		})
	}

	// Deterministic sorted order by CellName then PID.
	sort.Slice(signalTargets, func(i, j int) bool {
		if signalTargets[i].CellName != signalTargets[j].CellName {
			return signalTargets[i].CellName < signalTargets[j].CellName
		}
		return signalTargets[i].PID < signalTargets[j].PID
	})
	sort.Slice(records, func(i, j int) bool {
		if records[i].CellName != records[j].CellName {
			return records[i].CellName < records[j].CellName
		}
		return records[i].PID < records[j].PID
	})
	sortRestartTargets(waitTargets)
	return signalTargets, waitTargets, records, false
}

// prepare builds a single-use server-side update confirmation plan.
func (c *programsUpdateController) prepare(
	ctx context.Context,
	programID string,
	scanner *ProgramsLiveScanner,
	env ProgramsUpdateEnv,
	cells []ProgramLiveCell,
	cellsReadable bool,
	defaultJournalPath string,
) ProgramUpdatePlan {
	cp := getProgramsUpdateCopy()
	env = fillUpdateEnvDefaults(env, scanner, defaultJournalPath)

	if env.IsElevated != nil && env.IsElevated() {
		return ProgramUpdatePlan{
			OK:        false,
			Code:      "elevated_refused",
			Summary:   cp.ElevatedRefused,
			ProgramID: strings.TrimSpace(programID),
		}
	}

	if c.isActive() {
		return ProgramUpdatePlan{
			OK:        false,
			Code:      "update_in_progress",
			Summary:   cp.UpdateInProgress,
			ProgramID: strings.TrimSpace(programID),
		}
	}

	if openJournal, missingCells, jerr := checkOpenUpdateJournal(env.JournalPath); jerr != nil {
		return ProgramUpdatePlan{
			OK:        false,
			Code:      "pending_recovery_open",
			Summary:   cp.SummaryJournalFailed,
			ProgramID: strings.TrimSpace(programID),
		}
	} else if openJournal != nil {
		return ProgramUpdatePlan{
			OK:        false,
			Code:      "pending_recovery_open",
			Summary:   fmt.Sprintf(cp.SummaryPendingRecoveryOpen, openJournal.ProgramName, strings.Join(missingCells, ", ")),
			ProgramID: strings.TrimSpace(programID),
		}
	}

	normID := normalizeLiveHarnessID(programID)
	if normID == "" {
		return ProgramUpdatePlan{
			OK:        false,
			Code:      "not_supported",
			Summary:   cp.NotSupported,
			ProgramID: strings.TrimSpace(programID),
		}
	}

	snap := scanner.Scan(ctx, cells, cellsReadable)
	var entry *ProgramLiveEntry
	for i := range snap.Programs {
		if snap.Programs[i].ID == normID {
			entry = &snap.Programs[i]
			break
		}
	}
	if entry == nil {
		return ProgramUpdatePlan{
			OK:        false,
			Code:      "not_supported",
			Summary:   cp.NotSupported,
			ProgramID: normID,
		}
	}

	entryCopy := *entry
	entryCopy.WritableByUser = isUpdateEntryWritable(env, entryCopy)
	cmdSpec, ok, rejectCode := resolveProgramUpdateCommand(entryCopy, env.GOOS)
	if !ok {
		summary := cp.NotSupported
		switch rejectCode {
		case "restart_to_finish_update":
			summary = cp.RestartToFinishUpdate
		case "not_installed":
			summary = fmt.Sprintf(cp.NotInstalled, entry.Name)
		}
		return ProgramUpdatePlan{
			OK:          false,
			Code:        rejectCode,
			Summary:     summary,
			ProgramID:   entry.ID,
			ProgramName: entry.Name,
		}
	}

	if !checkProgramCellsNamed(snap.CellsReadable, entry) {
		return ProgramUpdatePlan{
			OK:            false,
			Code:          "cells_unnamed",
			Summary:       cp.CellsUnnamed,
			ProgramID:     entry.ID,
			ProgramName:   entry.Name,
			AllCellsNamed: false,
		}
	}

	avail := strings.TrimSpace(entry.AvailableVersion)
	if avail == "" {
		key := availableVersionCacheKey(entryCopy)
		if cachedVer, cachedOK, fresh := c.getCachedAvailableVersion(key, env.Now()); fresh && cachedOK && cachedVer != "" {
			avail = cachedVer
		} else if env.LookupAvailableVersion != nil {
			v, err := env.LookupAvailableVersion(ctx, entryCopy)
			v = strings.TrimSpace(v)
			c.setCachedAvailableVersion(key, v, err == nil && v != "", env.Now(), env.AvailableVersionSuccessTTL, env.AvailableVersionFailureTTL)
			if err == nil && v != "" {
				avail = v
			}
		}
	}
	if avail == "" {
		return ProgramUpdatePlan{
			OK:            false,
			Code:          "available_version_unknown",
			Summary:       fmt.Sprintf(cp.AvailableVersionUnknown, entry.Name),
			ProgramID:     entry.ID,
			ProgramName:   entry.Name,
			OldVersion:    entry.Version,
			AllCellsNamed: true,
		}
	}
	if entry.Version != "" && compareVersions(avail, entry.Version) <= 0 {
		return ProgramUpdatePlan{
			OK:            false,
			Code:          "up_to_date",
			Summary:       fmt.Sprintf(cp.UpToDate, entry.Name),
			ProgramID:     entry.ID,
			ProgramName:   entry.Name,
			OldVersion:    entry.Version,
			AllCellsNamed: true,
		}
	}

	ownerID := strings.TrimSpace(env.CurrentUserID())
	if ownerID == "" {
		return ProgramUpdatePlan{
			OK:          false,
			Code:        "owner_mismatch",
			Summary:     cp.SummaryOwnerMismatch,
			ProgramID:   entry.ID,
			ProgramName: entry.Name,
		}
	}

	var (
		signalTargets []restartTargetProc
		waitTargets   []restartTargetProc
		ownedRecords  []ProgramUpdateCellRecord
	)
	if entry.Running && len(entry.Processes) > 0 {
		owned, err := env.OwnedProgramCells(ctx, *entry)
		if err != nil {
			owned = nil
		}
		var unowned bool
		signalTargets, waitTargets, ownedRecords, unowned = filterOwnedProgramProcessesForUpdate(*entry, owned, ownerID)
		if unowned || len(signalTargets) == 0 {
			return ProgramUpdatePlan{
				OK:            false,
				Code:          "not_owned_by_a4sx",
				Summary:       cp.NotOwnedByA4sx,
				ProgramID:     entry.ID,
				ProgramName:   entry.Name,
				AllCellsNamed: true,
			}
		}
		for _, r := range ownedRecords {
			if strings.TrimSpace(r.CellName) == "" {
				return ProgramUpdatePlan{
					OK:            false,
					Code:          "cells_unnamed",
					Summary:       cp.CellsUnnamed,
					ProgramID:     entry.ID,
					ProgramName:   entry.Name,
					AllCellsNamed: false,
				}
			}
		}
		for _, t := range waitTargets {
			if t.PID <= 0 || t.PID == env.SelfPID || t.StartTimeUnixNano <= 0 || strings.TrimSpace(t.ExePath) == "" {
				return ProgramUpdatePlan{
					OK:            false,
					Code:          "pid_start_time_mismatch",
					Summary:       cp.SummaryPIDMismatch,
					ProgramID:     entry.ID,
					ProgramName:   entry.Name,
					AllCellsNamed: true,
				}
			}
		}
	}

	cellNames := collectActiveCellNames(*entry, ownedRecords)
	confirmedCellRefs := collectActiveCellRefs(*entry, ownedRecords)
	confirmedCellSet := make(map[string]bool, len(cellNames))
	for _, n := range cellNames {
		confirmedCellSet[strings.ToLower(n)] = true
	}
	confirmedPIDSet := make(map[int]bool, len(signalTargets))
	for _, t := range signalTargets {
		confirmedPIDSet[t.PID] = true
	}

	planID, err := newRestartPlanID("upl_")
	if err != nil {
		return ProgramUpdatePlan{
			OK:          false,
			Code:        "internal_error",
			ProgramID:   entry.ID,
			ProgramName: entry.Name,
		}
	}

	now := env.Now()
	expiresAt := now.Add(env.PlanTTL)

	whatHappens := fmt.Sprintf(cp.WhatHappensNoCells, cmdSpec.Display)
	ifUpdateFails := fmt.Sprintf(cp.IfUpdateFailsNoCells, entry.Version)
	if len(cellNames) > 0 || len(ownedRecords) > 0 {
		if strings.Contains(cp.WhatHappens, "%s") {
			whatHappens = fmt.Sprintf(cp.WhatHappens, cmdSpec.Display)
		} else {
			whatHappens = cp.WhatHappens
		}
		ifUpdateFails = fmt.Sprintf(cp.IfUpdateFails, entry.Version)
	}

	downloadSource := updateDownloadSourceName(entry.ID, cmdSpec.InstallMethod)
	downloadAndDuration := fmt.Sprintf(cp.NoteDownloadSourceAndDuration, downloadSource)
	noRollbackNote := cp.NoteNoWayBack
	var licenseNote string
	if strings.EqualFold(cmdSpec.InstallMethod, "winget") {
		licenseNote = cp.NoteWingetLicence
	}

	var extraNotes []string
	if strings.TrimSpace(downloadAndDuration) != "" {
		extraNotes = append(extraNotes, downloadAndDuration)
	}
	if len(cellNames) > 0 || len(ownedRecords) > 0 {
		if cp.NoteRunningWorkLost != "" {
			extraNotes = append(extraNotes, cp.NoteRunningWorkLost)
		}
	}
	if noRollbackNote != "" {
		extraNotes = append(extraNotes, noRollbackNote)
	}
	if licenseNote != "" {
		extraNotes = append(extraNotes, licenseNote)
	}
	if cmdSpec.MayRestartBackgroundServer {
		extraNotes = append(extraNotes, cp.NoteCodexBgServer)
	}
	if cmdSpec.SharedServiceRunning {
		extraNotes = append(extraNotes, cp.NoteOpenCodeSharedService)
	}

	c.store(storedUpdatePlan{
		ID:                planID,
		ProgramID:         entry.ID,
		ProgramName:       entry.Name,
		GOOS:              env.GOOS,
		OwnerID:           ownerID,
		BinaryPath:        entry.BinaryPath,
		OldVersion:        entry.Version,
		TargetVersion:     avail,
		CmdSpec:           cmdSpec,
		CellNames:         cellNames,
		ConfirmedCellSet:  confirmedCellSet,
		ConfirmedCellRefs: confirmedCellRefs,
		ConfirmedPIDSet:   confirmedPIDSet,
		SignalTargets:     signalTargets,
		WaitTargets:       waitTargets,
		OwnedCells:        ownedRecords,
		EntrySnapshot:     *entry,
		ExpiresAt:         expiresAt,
	}, now)

	return ProgramUpdatePlan{
		OK:                         true,
		Code:                       "ready",
		UpdatePlanID:               planID,
		ExpiresAt:                  expiresAt.UTC().Format(time.RFC3339),
		ProgramID:                  entry.ID,
		ProgramName:                entry.Name,
		InstallMethod:              cmdSpec.InstallMethod,
		OldVersion:                 entry.Version,
		NewVersion:                 avail,
		CommandDisplay:             cmdSpec.Display,
		CellNames:                  cellNames,
		OwnedCells:                 ownedRecords,
		AllCellsNamed:              true,
		Title:                      fmt.Sprintf(cp.Title, entry.Name, entry.Version, avail),
		WhatHappens:                whatHappens,
		ExtraNotes:                 extraNotes,
		DownloadSource:             downloadSource,
		EstimatedDuration:          downloadAndDuration,
		NoRollbackNote:             noRollbackNote,
		LicenseNote:                licenseNote,
		IfUpdateFails:              ifUpdateFails,
		ConfirmLabel:               fmt.Sprintf(cp.ConfirmLabel, entry.Name),
		CancelLabel:                cp.CancelLabel,
		MayRestartBackgroundServer: cmdSpec.MayRestartBackgroundServer,
		SharedServiceRunning:       cmdSpec.SharedServiceRunning,
	}
}

// execute runs the confirmed single-use update plan in exact crash-safe order.
func (c *programsUpdateController) execute(
	ctx context.Context,
	planID string,
	confirmed bool,
	scanner *ProgramsLiveScanner,
	env ProgramsUpdateEnv,
	cells []ProgramLiveCell,
	cellsReadable bool,
	defaultJournalPath string,
) ProgramUpdateResult {
	cp := getProgramsUpdateCopy()
	env = fillUpdateEnvDefaults(env, scanner, defaultJournalPath)

	if !confirmed {
		return ProgramUpdateResult{
			OK:      false,
			Code:    "not_confirmed",
			Summary: cp.SummaryNotConfirmed,
		}
	}

	if env.IsElevated != nil && env.IsElevated() {
		return ProgramUpdateResult{
			OK:      false,
			Code:    "elevated_refused",
			Summary: cp.ElevatedRefused,
		}
	}

	now := env.Now()
	plan, rejectCode := c.acquireAndTake(strings.TrimSpace(planID), now)
	if rejectCode != "" {
		summary := cp.SummaryPlanInvalid
		if rejectCode == "update_in_progress" {
			summary = cp.UpdateInProgress
		}
		return ProgramUpdateResult{
			OK:      false,
			Code:    rejectCode,
			Summary: summary,
		}
	}
	defer c.releaseActive()

	if openJournal, missingCells, jerr := checkOpenUpdateJournal(env.JournalPath); jerr != nil {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "pending_recovery_open",
			Summary:     cp.SummaryJournalFailed,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	} else if openJournal != nil {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "pending_recovery_open",
			Summary:     fmt.Sprintf(cp.SummaryPendingRecoveryOpen, openJournal.ProgramName, strings.Join(missingCells, ", ")),
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	// Defense-in-depth re-validation of the allowlisted maker command.
	if err := validateAllowlistedUpdateCmd(plan.CmdSpec); err != nil {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "not_supported",
			Summary:     cp.NotSupported,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	// Use the freshly-read cells passed by ExecuteProgramUpdate (read right before
	// creating this fresh context, so the fresh context deadline is preserved).
	freshCells, freshReadable := cells, cellsReadable
	freshSnap := scanner.Scan(ctx, freshCells, freshReadable)
	var freshEntry *ProgramLiveEntry
	for i := range freshSnap.Programs {
		if freshSnap.Programs[i].ID == plan.ProgramID {
			freshEntry = &freshSnap.Programs[i]
			break
		}
	}
	if freshEntry == nil || freshEntry.FoundOnlyRunning || plan.EntrySnapshot.FoundOnlyRunning {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "not_supported",
			Summary:     cp.NotSupported,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	if !checkProgramCellsNamed(freshSnap.CellsReadable, freshEntry) {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "cells_unnamed",
			Summary:     cp.CellsUnnamed,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	currentUID := strings.TrimSpace(env.CurrentUserID())
	if currentUID == "" || !strings.EqualFold(currentUID, plan.OwnerID) {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "owner_mismatch",
			Summary:     cp.SummaryOwnerMismatch,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	// Check for unowned processes or newly started cells BEFORE stopping anything!
	var freshOwnedRecords []ProgramUpdateCellRecord
	if freshEntry.Running && len(freshEntry.Processes) > 0 {
		owned, err := env.OwnedProgramCells(ctx, *freshEntry)
		if err != nil {
			owned = nil
		}
		var freshSignal []restartTargetProc
		var unowned bool
		freshSignal, _, freshOwnedRecords, unowned = filterOwnedProgramProcessesForUpdate(*freshEntry, owned, currentUID)
		if unowned || len(freshSignal) == 0 {
			return ProgramUpdateResult{
				OK:          false,
				Code:        "not_owned_by_a4sx",
				Summary:     cp.NotOwnedByA4sx,
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
		var addedCells []string
		for _, r := range freshOwnedRecords {
			if strings.TrimSpace(r.CellName) == "" {
				return ProgramUpdateResult{
					OK:          false,
					Code:        "cells_unnamed",
					Summary:     cp.CellsUnnamed,
					ProgramID:   plan.ProgramID,
					ProgramName: plan.ProgramName,
				}
			}
			if !confirmedCellRefsContain(plan.ConfirmedCellRefs, cellRecordRef(r)) || !plan.ConfirmedPIDSet[r.PID] {
				addedCells = appendUniqueStr(addedCells, r.CellName)
			}
		}
		if len(addedCells) > 0 {
			sort.Strings(addedCells)
			return ProgramUpdateResult{
				OK:           false,
				Code:         "cells_changed_meanwhile",
				Summary:      fmt.Sprintf(cp.SummaryCellsChanged, strings.Join(addedCells, ", ")),
				ProgramID:    plan.ProgramID,
				ProgramName:  plan.ProgramName,
				OldVersion:   plan.OldVersion,
				NewCellNames: addedCells,
			}
		}
	}

	// Also check active cell refs from freshSnap.Cells even if process wasn't spawned yet.
	freshActiveRefs := collectActiveCellRefs(*freshEntry, freshOwnedRecords)
	var addedActive []string
	for _, ref := range freshActiveRefs {
		if !confirmedCellRefsContain(plan.ConfirmedCellRefs, ref) {
			addedActive = appendUniqueStr(addedActive, ref.Name)
		}
	}
	if len(addedActive) > 0 {
		sort.Strings(addedActive)
		return ProgramUpdateResult{
			OK:           false,
			Code:         "cells_changed_meanwhile",
			Summary:      fmt.Sprintf(cp.SummaryCellsChanged, strings.Join(addedActive, ", ")),
			ProgramID:    plan.ProgramID,
			ProgramName:  plan.ProgramName,
			OldVersion:   plan.OldVersion,
			NewCellNames: addedActive,
		}
	}

	// Re-verify PID + OwnerID + StartTimeUnixNano + ExePath BEFORE writing journal / signaling.
	procs, err := env.ListProcesses(ctx)
	if err != nil {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "pid_start_time_mismatch",
			Summary:     cp.SummaryPIDMismatch,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}
	liveByPID := indexLiveProcsByPID(procs)
	toSignal := make([]restartTargetProc, 0, len(plan.SignalTargets))
	for _, t := range plan.SignalTargets {
		alive, code := verifyTargetAgainstLive(liveByPID, currentUID, t, plan.GOOS, env.SelfPID)
		if code != "" {
			summary := cp.SummaryPIDMismatch
			if code == "owner_mismatch" {
				summary = cp.SummaryOwnerMismatch
			}
			return ProgramUpdateResult{
				OK:          false,
				Code:        code,
				Summary:     summary,
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
		if alive {
			toSignal = append(toSignal, t)
		}
	}

	// STEP 1: Persist crash-safe journal atomically BEFORE stopping a single cell!
	journalCells := make([]ProgramUpdateCellRecord, len(plan.OwnedCells))
	copy(journalCells, plan.OwnedCells)
	ts := env.Now().UTC().Format(time.RFC3339)
	journal := ProgramUpdateJournalEntry{
		Version:        1,
		UpdateID:       plan.ID,
		ProgramID:      plan.ProgramID,
		ProgramName:    plan.ProgramName,
		OldVersion:     plan.OldVersion,
		TargetVersion:  plan.TargetVersion,
		Stage:          updateStageStoppingCells,
		CreatedAt:      ts,
		UpdatedAt:      ts,
		CellsToRecover: journalCells,
	}
	if err := writeProgramUpdateJournal(env.JournalPath, journal); err != nil {
		return ProgramUpdateResult{
			OK:          false,
			Code:        "journal_write_failed",
			Summary:     cp.SummaryJournalFailed,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	stoppedMap := buildStoppedProcMap(plan.WaitTargets)

	// STEP 2: Stop ONLY our a4sx-owned cells in deterministic sorted order.
	stoppedPIDs := make([]int, 0, len(toSignal))
	stoppedPIDSet := make(map[int]bool, len(toSignal))
	askedToStopPIDSet := make(map[int]bool, len(toSignal))
	askedToStopTargets := make([]restartTargetProc, 0, len(toSignal))

	markAskedToStop := func(t restartTargetProc) {
		askedToStopPIDSet[t.PID] = true
		askedToStopTargets = append(askedToStopTargets, t)
		for i := range journal.CellsToRecover {
			if journal.CellsToRecover[i].PID == t.PID {
				journal.CellsToRecover[i].AskedToStop = true
			}
		}
		journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
		_ = writeProgramUpdateJournal(env.JournalPath, journal)
	}

	filterRestoredToAsked := func(restored []string) []string {
		askedNames := make(map[string]bool, len(askedToStopPIDSet))
		for _, cell := range plan.OwnedCells {
			if askedToStopPIDSet[cell.PID] {
				askedNames[strings.ToLower(strings.TrimSpace(cell.CellName))] = true
			}
		}
		var out []string
		for _, name := range restored {
			if askedNames[strings.ToLower(strings.TrimSpace(name))] {
				out = append(out, name)
			}
		}
		return out
	}

	recoverStoppedCellsOnAbort := func(abortCode string) ProgramUpdateResult {
		// Only cells we asked to stop need recovery; untouched cells were never
		// signaled and must not be double-launched.
		for i := range journal.CellsToRecover {
			if !askedToStopPIDSet[journal.CellsToRecover[i].PID] {
				journal.CellsToRecover[i].Recovered = true
			}
		}
		restored, missing, allRecovered, newAlive := recoverAndVerifyUpdateCells(
			ctx,
			scanner,
			env,
			&journal,
			stoppedMap,
			freshCells,
			freshReadable,
		)
		askedRestored := filterRestoredToAsked(restored)
		summary := formatUpdateAbortedAfterStopSummary(cp, plan.ProgramName, askedRestored, missing)
		return ProgramUpdateResult{
			OK:              false,
			Code:            abortCode,
			Summary:         summary,
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			OldVersion:      plan.OldVersion,
			CellsRestored:   allRecovered,
			NewProcessAlive: newAlive,
			RestoredCells:   askedRestored,
			MissingCells:    missing,
			StoppedPIDs:     stoppedPIDs,
		}
	}

	recoverAskedToStopOnCloseError := func() ProgramUpdateResult {
		// Mark ONLY untouched cells (never asked to stop) as already recovered so
		// they are not double-launched. Every cell we asked to stop (including the
		// one whose GracefulCloseCell returned an error!) stays unrecovered and is
		// verified through recoverAfterStopTimeout so a cell stopped despite a
		// close timeout/error is ALWAYS brought back and never lost!
		for i := range journal.CellsToRecover {
			if !askedToStopPIDSet[journal.CellsToRecover[i].PID] {
				journal.CellsToRecover[i].Recovered = true
			}
		}
		journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
		_ = writeProgramUpdateJournal(env.JournalPath, journal)

		var stillAlive []restartTargetProc
		curProcs, perr := env.ListProcesses(ctx)
		if perr != nil {
			stillAlive = append(stillAlive, askedToStopTargets...)
		} else {
			stillAlive = remainingMatchingTargets(curProcs, currentUID, askedToStopTargets, plan.GOOS)
		}
		restored, missing, allRecovered, newAlive := recoverAfterStopTimeout(
			ctx,
			scanner,
			env,
			currentUID,
			plan,
			&journal,
			stoppedMap,
			stillAlive,
			freshCells,
			freshReadable,
		)
		askedRestored := filterRestoredToAsked(restored)
		return ProgramUpdateResult{
			OK:              false,
			Code:            "cells_still_running",
			Summary:         cp.SummaryCellsStillRunning,
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			OldVersion:      plan.OldVersion,
			CellsRestored:   allRecovered,
			NewProcessAlive: newAlive,
			RestoredCells:   askedRestored,
			MissingCells:    missing,
			StoppedPIDs:     stoppedPIDs,
		}
	}

	for _, t := range toSignal {
		// Re-verify process identity right before each signal.
		curProcs, perr := env.ListProcesses(ctx)
		if perr != nil {
			if len(askedToStopPIDSet) > 0 {
				return recoverStoppedCellsOnAbort("pid_start_time_mismatch")
			}
			_ = removeProgramUpdateJournal(env.JournalPath)
			return ProgramUpdateResult{
				OK:          false,
				Code:        "pid_start_time_mismatch",
				Summary:     cp.SummaryPIDMismatch,
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
				StoppedPIDs: stoppedPIDs,
			}
		}
		alive, code := verifyTargetAgainstLive(indexLiveProcsByPID(curProcs), currentUID, t, plan.GOOS, env.SelfPID)
		if code != "" {
			if len(askedToStopPIDSet) > 0 {
				return recoverStoppedCellsOnAbort(code)
			}
			_ = removeProgramUpdateJournal(env.JournalPath)
			summary := cp.SummaryPIDMismatch
			if code == "owner_mismatch" {
				summary = cp.SummaryOwnerMismatch
			}
			return ProgramUpdateResult{
				OK:          false,
				Code:        code,
				Summary:     summary,
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
				StoppedPIDs: stoppedPIDs,
			}
		}
		if !alive {
			continue
		}
		// Record explicit "asked to stop" state BEFORE calling GracefulCloseCell so
		// even if GracefulCloseCell returns an error (e.g. StopCellInMesh timed out
		// while still stopping the cell), the cell is NEVER dropped or forgotten!
		markAskedToStop(t)
		if sigErr := env.GracefulCloseCell(ctx, t); sigErr != nil {
			return recoverAskedToStopOnCloseError()
		}
		stoppedPIDs = append(stoppedPIDs, t.PID)
		stoppedPIDSet[t.PID] = true
	}

	if len(plan.WaitTargets) > 0 {
		waitEnv := ProgramsRestartEnv{
			GOOS:          plan.GOOS,
			CurrentUserID: env.CurrentUserID,
			ListProcesses: env.ListProcesses,
			Now:           env.Now,
			Sleep:         env.Sleep,
			PollInterval:  env.PollInterval,
		}
		remaining := waitForTargetsExit(ctx, waitEnv, currentUID, plan.WaitTargets, plan.GOOS, env.StopTimeout)
		if len(remaining) > 0 {
			// NEVER falsely mark a signaled cell that was still alive at the 10 s
			// timeout as "restored" (it may exit right after the timeout!).
			restored, missing, allRecovered, newAlive := recoverAfterStopTimeout(
				ctx,
				scanner,
				env,
				currentUID,
				plan,
				&journal,
				stoppedMap,
				remaining,
				freshCells,
				freshReadable,
			)
			return ProgramUpdateResult{
				OK:              false,
				Code:            "cells_still_running",
				Summary:         cp.SummaryCellsStillRunning,
				ProgramID:       plan.ProgramID,
				ProgramName:     plan.ProgramName,
				OldVersion:      plan.OldVersion,
				CellsRestored:   allRecovered,
				NewProcessAlive: newAlive,
				RestoredCells:   restored,
				MissingCells:    missing,
				StoppedPIDs:     stoppedPIDs,
			}
		}
	}

	// STEP 3: Run the maker's own allowlisted command (direct argv, NO shell!).
	journal.Stage = updateStageRunningUpdater
	journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
	_ = writeProgramUpdateJournal(env.JournalPath, journal)

	cmdCtx, cmdCancel := context.WithTimeout(ctx, env.UpdateTimeout)
	output, runErr := env.RunUpdater(cmdCtx, plan.CmdSpec.Bin, plan.CmdSpec.Args...)
	cmdCancel()
	makerLastLine := sanitizeMakerLastLine(output)

	// STEP 4: Measure installed version again (read-only), retrying up to ~60 s
	// so a freshly written binary slowed by first-launch virus scanning is not
	// falsely called broken, and distinguishing timeout from broken binary.
	journal.Stage = updateStageVerifyingVer
	journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
	_ = writeProgramUpdateJournal(env.JournalPath, journal)

	rawAfterVersion, versionTimedOut := measureVersionAfterUpdate(ctx, env, plan.EntrySnapshot)
	afterVersion := rawAfterVersion

	// STEP 5: Bring ALL recorded cells back via Open again (ALWAYS, even on failure!)
	// AND verify that new process(es) are alive & cells actually came back!
	journal.Stage = updateStageRecoveringCells
	journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
	_ = writeProgramUpdateJournal(env.JournalPath, journal)

	restoredCells, missingCells, allRecovered, newAlive := recoverAndVerifyUpdateCells(
		ctx,
		scanner,
		env,
		&journal,
		stoppedMap,
		freshCells,
		freshReadable,
	)
	hasCells := len(journal.CellsToRecover) > 0

	// STEP 6: Honest outcome reporting (names BOTH restored and missing cells!).
	if rawAfterVersion == "" {
		if versionTimedOut && runErr == nil {
			return ProgramUpdateResult{
				OK:              false,
				Code:            "version_check_timed_out",
				Summary:         fmt.Sprintf(cp.SummaryVersionCheckTimedOut, plan.ProgramName),
				ProgramID:       plan.ProgramID,
				ProgramName:     plan.ProgramName,
				OldVersion:      plan.OldVersion,
				TargetVersion:   plan.TargetVersion,
				AfterVersion:    "",
				MakerLastLine:   makerLastLine,
				CellsRestored:   allRecovered,
				NewProcessAlive: newAlive,
				RestoredCells:   restoredCells,
				MissingCells:    missingCells,
				StoppedPIDs:     stoppedPIDs,
			}
		}
		if !versionTimedOut {
			reinstallURL := officialReinstallURL(plan.ProgramID)
			summary := formatUpdateBrokenAfterSummary(cp, plan.ProgramName, makerLastLine, reinstallURL, hasCells, missingCells)
			return ProgramUpdateResult{
				OK:              false,
				Code:            "program_broken_after_update",
				Summary:         summary,
				ProgramID:       plan.ProgramID,
				ProgramName:     plan.ProgramName,
				OldVersion:      plan.OldVersion,
				TargetVersion:   plan.TargetVersion,
				AfterVersion:    "",
				ReinstallHint:   reinstallURL,
				MakerLastLine:   makerLastLine,
				CellsRestored:   allRecovered,
				NewProcessAlive: newAlive,
				RestoredCells:   restoredCells,
				MissingCells:    missingCells,
				StoppedPIDs:     stoppedPIDs,
			}
		}
	}

	if runErr != nil {
		code := "update_failed_cells_restored"
		if !allRecovered {
			code = "update_failed_recovery_incomplete"
		}
		summary := formatUpdateFailureSummary(cp, plan.ProgramName, plan.OldVersion, makerLastLine, hasCells, restoredCells, missingCells)
		return ProgramUpdateResult{
			OK:              false,
			Code:            code,
			Summary:         summary,
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			OldVersion:      plan.OldVersion,
			TargetVersion:   plan.TargetVersion,
			AfterVersion:    afterVersion,
			MakerLastLine:   makerLastLine,
			CellsRestored:   allRecovered,
			NewProcessAlive: newAlive,
			RestoredCells:   restoredCells,
			MissingCells:    missingCells,
			StoppedPIDs:     stoppedPIDs,
		}
	}

	if afterVersion == "" || (plan.OldVersion != "" && compareVersions(afterVersion, plan.OldVersion) == 0) {
		summary := formatUpdateUnchangedSummary(cp, plan.ProgramName, plan.OldVersion, makerLastLine, hasCells, restoredCells, missingCells)
		return ProgramUpdateResult{
			OK:              false,
			Code:            "version_unchanged_cells_restored",
			Summary:         summary,
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			OldVersion:      plan.OldVersion,
			TargetVersion:   plan.TargetVersion,
			AfterVersion:    afterVersion,
			MakerLastLine:   makerLastLine,
			CellsRestored:   allRecovered,
			NewProcessAlive: newAlive,
			RestoredCells:   restoredCells,
			MissingCells:    missingCells,
			StoppedPIDs:     stoppedPIDs,
		}
	}

	// Version updated, but if cells were stopped and NOT all came back, report honestly!
	if hasCells && (!allRecovered || len(missingCells) > 0) {
		summary := fmt.Sprintf(cp.SummaryUpdatedRecoveryIncomplete, plan.ProgramName, plan.OldVersion, afterVersion)
		if len(restoredCells) > 0 && len(missingCells) > 0 {
			summary = fmt.Sprintf(cp.SummaryUpdatedPartialCells, plan.ProgramName, plan.OldVersion, afterVersion, strings.Join(restoredCells, ", "), strings.Join(missingCells, ", "))
		} else if len(missingCells) > 0 {
			summary = fmt.Sprintf(cp.SummaryUpdatedNoCellsBack, plan.ProgramName, plan.OldVersion, afterVersion, strings.Join(missingCells, ", "))
		}
		return ProgramUpdateResult{
			OK:              false,
			Code:            "partial_recovery",
			Summary:         summary,
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			OldVersion:      plan.OldVersion,
			TargetVersion:   plan.TargetVersion,
			AfterVersion:    afterVersion,
			MakerLastLine:   makerLastLine,
			CellsRestored:   false,
			NewProcessAlive: newAlive,
			RestoredCells:   restoredCells,
			MissingCells:    missingCells,
			StoppedPIDs:     stoppedPIDs,
		}
	}

	summary := fmt.Sprintf(cp.SummaryUpdatedNoCells, plan.ProgramName, plan.OldVersion, afterVersion)
	if hasCells {
		summary = fmt.Sprintf(cp.SummaryUpdated, plan.ProgramName, plan.OldVersion, afterVersion)
	}
	return ProgramUpdateResult{
		OK:              true,
		Code:            "updated",
		Summary:         summary,
		ProgramID:       plan.ProgramID,
		ProgramName:     plan.ProgramName,
		OldVersion:      plan.OldVersion,
		TargetVersion:   plan.TargetVersion,
		AfterVersion:    afterVersion,
		MakerLastLine:   makerLastLine,
		CellsRestored:   allRecovered,
		NewProcessAlive: newAlive,
		RestoredCells:   restoredCells,
		StoppedPIDs:     stoppedPIDs,
	}
}

func formatUpdateFailureSummary(cp programsUpdateCopy, name, oldVer, lastLine string, hasCells bool, restored, missing []string) string {
	if hasCells && len(missing) > 0 {
		if len(restored) > 0 {
			if lastLine != "" {
				return fmt.Sprintf(cp.SummaryFailedPartialCells, name, lastLine, oldVer, strings.Join(restored, ", "), strings.Join(missing, ", "))
			}
			return fmt.Sprintf(cp.SummaryFailedPartialCellsNoLine, name, oldVer, strings.Join(restored, ", "), strings.Join(missing, ", "))
		}
		if lastLine != "" {
			return fmt.Sprintf(cp.SummaryFailedNoCellsBack, name, lastLine, oldVer, strings.Join(missing, ", "))
		}
		return fmt.Sprintf(cp.SummaryFailedNoCellsBackNoLine, name, oldVer, strings.Join(missing, ", "))
	}
	switch {
	case hasCells && lastLine != "":
		return fmt.Sprintf(cp.SummaryFailedRestored, name, lastLine, oldVer)
	case hasCells:
		return fmt.Sprintf(cp.SummaryFailedRestoredNoLine, name, oldVer)
	case lastLine != "":
		return fmt.Sprintf(cp.SummaryFailedNoCells, name, lastLine, oldVer)
	default:
		return fmt.Sprintf(cp.SummaryFailedNoCellsNoLine, name, oldVer)
	}
}

func formatUpdateUnchangedSummary(cp programsUpdateCopy, name, oldVer, lastLine string, hasCells bool, restored, missing []string) string {
	if hasCells && len(missing) > 0 {
		if len(restored) > 0 {
			if lastLine != "" {
				return fmt.Sprintf(cp.SummaryUnchangedPartialCells, name, oldVer, lastLine, strings.Join(restored, ", "), strings.Join(missing, ", "))
			}
			return fmt.Sprintf(cp.SummaryUnchangedPartialNoLine, name, oldVer, strings.Join(restored, ", "), strings.Join(missing, ", "))
		}
		if lastLine != "" {
			return fmt.Sprintf(cp.SummaryUnchangedNoCellsBack, name, oldVer, lastLine, strings.Join(missing, ", "))
		}
		return fmt.Sprintf(cp.SummaryUnchangedNoCellsBackNoLn, name, oldVer, strings.Join(missing, ", "))
	}
	switch {
	case hasCells && lastLine != "":
		return fmt.Sprintf(cp.SummaryUnchangedRestored, name, oldVer, lastLine)
	case hasCells:
		return fmt.Sprintf(cp.SummaryUnchangedRestoredNoLine, name, oldVer)
	case lastLine != "":
		return fmt.Sprintf(cp.SummaryUnchangedNoCells, name, oldVer, lastLine)
	default:
		return fmt.Sprintf(cp.SummaryUnchangedNoCellsNoLine, name, oldVer)
	}
}

func formatUpdateBrokenAfterSummary(cp programsUpdateCopy, name, lastLine, reinstallURL string, hasCells bool, missing []string) string {
	if hasCells && len(missing) > 0 {
		if lastLine != "" {
			return fmt.Sprintf(cp.SummaryBrokenAfterUpdateMissLine, name, lastLine, strings.Join(missing, ", "), reinstallURL)
		}
		return fmt.Sprintf(cp.SummaryBrokenAfterUpdateMissing, name, strings.Join(missing, ", "), reinstallURL)
	}
	if lastLine != "" {
		return fmt.Sprintf(cp.SummaryBrokenAfterUpdateLine, name, lastLine, reinstallURL)
	}
	return fmt.Sprintf(cp.SummaryBrokenAfterUpdate, name, reinstallURL)
}

func formatUpdateAbortedAfterStopSummary(cp programsUpdateCopy, name string, restored, missing []string) string {
	if len(missing) > 0 {
		if len(restored) > 0 {
			return fmt.Sprintf(cp.SummaryAbortedAfterStopPartial, name, strings.Join(restored, ", "), strings.Join(missing, ", "))
		}
		return fmt.Sprintf(cp.SummaryAbortedAfterStopNoneBack, name, strings.Join(missing, ", "))
	}
	return fmt.Sprintf(cp.SummaryAbortedAfterStopRestored, name)
}

func isOpenAgainBusyError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, openagain.ErrBusy) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "busy")
}

// recoverOneCellWithBusyRetry invokes env.RecoverCell for a single cell,
// retrying briefly when Open again reports transient ErrBusy while the
// previous cell's launch lock is still clearing.
func recoverOneCellWithBusyRetry(ctx context.Context, env ProgramsUpdateEnv, cell ProgramUpdateCellRecord) error {
	deadline := env.Now().Add(env.VerifyRecoveryTimeout)
	for {
		err := env.RecoverCell(ctx, cell)
		if err == nil || !isOpenAgainBusyError(err) {
			return err
		}
		if !env.Now().Before(deadline) || ctx.Err() != nil {
			return err
		}
		env.Sleep(ctx, env.VerifyPollInterval)
	}
}

// recoverAfterStopTimeout handles recovery when at least one signaled cell was
// still running at StopTimeout. It recovers already-stopped cells first, then
// re-checks signaled cells that were still alive at StopTimeout:
//   - If a cell's old (PID, StartTime) exited right after StopTimeout, it
//     relaunches it and verifies a NEW process came back.
//   - If a cell's old (PID, StartTime) is still alive, it avoids double-launching
//     it, NEVER falsely marks it "restored", and keeps the recovery journal.
func recoverAfterStopTimeout(
	ctx context.Context,
	scanner *ProgramsLiveScanner,
	env ProgramsUpdateEnv,
	currentUID string,
	plan storedUpdatePlan,
	journal *ProgramUpdateJournalEntry,
	stoppedMap map[int]int64,
	remaining []restartTargetProc,
	fallbackCells []ProgramLiveCell,
	fallbackReadable bool,
) (restored []string, missing []string, allRecovered bool, newAlive bool) {
	if journal == nil || len(journal.CellsToRecover) == 0 {
		return nil, nil, true, false
	}

	readCurrent := func() ([]ProgramLiveCell, bool) {
		if env.ReadCells != nil {
			return env.ReadCells()
		}
		return fallbackCells, fallbackReadable
	}

	remTargetByPID := make(map[int]restartTargetProc, len(remaining))
	for _, r := range remaining {
		remTargetByPID[r.PID] = r
	}

	oldProcStillAlive := func(target restartTargetProc) bool {
		procs, err := env.ListProcesses(ctx)
		if err != nil {
			return true
		}
		rem := remainingMatchingTargets(procs, currentUID, []restartTargetProc{target}, plan.GOOS)
		return len(rem) > 0
	}

	launchAndVerifyOne := func(cell *ProgramUpdateCellRecord) {
		if err := recoverOneCellWithBusyRetry(ctx, env, *cell); err != nil {
			return
		}
		deadline := env.Now().Add(env.VerifyRecoveryTimeout)
		for {
			curCells, curReadable := readCurrent()
			aliveNow, _ := findNewProgramProcess(ctx, scanner, journal.ProgramID, stoppedMap, curCells, curReadable)
			if aliveNow {
				newAlive = true
			}
			if aliveNow && curReadable && isCellRefActiveInLiveCells(curCells, journal.ProgramID, cellRecordRef(*cell)) {
				cell.Recovered = true
				journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
				_ = writeProgramUpdateJournal(env.JournalPath, *journal)
				return
			}
			if !env.Now().Before(deadline) || ctx.Err() != nil {
				return
			}
			env.Sleep(ctx, env.VerifyPollInterval)
		}
	}

	// Pass 1: recover cells that already stopped before StopTimeout.
	for i := range journal.CellsToRecover {
		cell := &journal.CellsToRecover[i]
		if cell.Recovered {
			continue
		}
		if _, wasRemaining := remTargetByPID[cell.PID]; wasRemaining {
			continue
		}
		launchAndVerifyOne(cell)
	}

	// Pass 2: watch cells that were still alive at StopTimeout briefly in case
	// they exit right after the 10 s mark. If one exits, relaunch and verify a
	// NEW process; if its old PID stays alive, never double-launch and never
	// falsely claim it is restored.
	grace := env.StopTimeout
	if grace > 2*time.Second {
		grace = 2 * time.Second
	}
	if env.VerifyRecoveryTimeout > 0 && grace > env.VerifyRecoveryTimeout {
		grace = env.VerifyRecoveryTimeout
	}
	graceDeadline := env.Now().Add(grace)
	for i := range journal.CellsToRecover {
		cell := &journal.CellsToRecover[i]
		if cell.Recovered {
			continue
		}
		target, wasRemaining := remTargetByPID[cell.PID]
		if !wasRemaining {
			continue
		}
		exitedLate := false
		for {
			if !oldProcStillAlive(target) {
				exitedLate = true
				break
			}
			if !env.Now().Before(graceDeadline) || ctx.Err() != nil {
				break
			}
			env.Sleep(ctx, env.PollInterval)
		}
		if exitedLate {
			launchAndVerifyOne(cell)
		}
	}

	allRecovered = true
	for _, cell := range journal.CellsToRecover {
		if cell.Recovered {
			restored = append(restored, cell.CellName)
		} else {
			allRecovered = false
			missing = append(missing, cell.CellName)
		}
	}
	if allRecovered {
		_ = removeProgramUpdateJournal(env.JournalPath)
	}
	return restored, missing, allRecovered, newAlive
}

// recoverAndVerifyUpdateCells brings back every unrecovered cell via Open again
// strictly ONE AFTER THE OTHER (so single-slot Open again never returns ErrBusy
// on cell 2+), verifying via fresh process + fresh cells polling that each cell
// came back before starting the next. The journal is deleted ONLY once every
// cell is verified back!
func recoverAndVerifyUpdateCells(
	ctx context.Context,
	scanner *ProgramsLiveScanner,
	env ProgramsUpdateEnv,
	journal *ProgramUpdateJournalEntry,
	stoppedMap map[int]int64,
	fallbackCells []ProgramLiveCell,
	fallbackReadable bool,
) (restored []string, missing []string, allRecovered bool, newAlive bool) {
	if journal == nil || len(journal.CellsToRecover) == 0 {
		if journal != nil {
			_ = removeProgramUpdateJournal(env.JournalPath)
		}
		return nil, nil, true, false
	}

	readCurrent := func() ([]ProgramLiveCell, bool) {
		if env.ReadCells != nil {
			return env.ReadCells()
		}
		return fallbackCells, fallbackReadable
	}

	// Pre-start already-running check ONCE before launching ANY cell so a newly
	// launched cell 1 process cannot make a stale snapshot falsely skip cell 2.
	preCells, preReadable := readCurrent()
	preAlive, _ := findNewProgramProcess(ctx, scanner, journal.ProgramID, stoppedMap, preCells, preReadable)
	if preAlive {
		newAlive = true
		for i := range journal.CellsToRecover {
			cell := &journal.CellsToRecover[i]
			if cell.Recovered {
				continue
			}
			if preReadable && isCellRefActiveInLiveCells(preCells, journal.ProgramID, cellRecordRef(*cell)) {
				cell.Recovered = true
				journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
				_ = writeProgramUpdateJournal(env.JournalPath, *journal)
			}
		}
	}

	for i := range journal.CellsToRecover {
		cell := &journal.CellsToRecover[i]
		if cell.Recovered {
			continue
		}

		// Launch this single cell, retrying briefly on transient Open again ErrBusy.
		if err := recoverOneCellWithBusyRetry(ctx, env, *cell); err != nil {
			continue
		}

		// Wait for THIS cell to be verified live before starting the next cell so
		// single-slot Open again finishes cleanly and never rejects the next cell.
		deadline := env.Now().Add(env.VerifyRecoveryTimeout)
		for {
			curCells, curReadable := readCurrent()
			aliveNow, _ := findNewProgramProcess(ctx, scanner, journal.ProgramID, stoppedMap, curCells, curReadable)
			if aliveNow {
				newAlive = true
			}
			if aliveNow && curReadable && isCellRefActiveInLiveCells(curCells, journal.ProgramID, cellRecordRef(*cell)) {
				cell.Recovered = true
				journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
				_ = writeProgramUpdateJournal(env.JournalPath, *journal)
				break
			}
			if !env.Now().Before(deadline) || ctx.Err() != nil {
				break
			}
			env.Sleep(ctx, env.VerifyPollInterval)
		}
	}

	allRecovered = true
	for _, cell := range journal.CellsToRecover {
		if cell.Recovered {
			restored = append(restored, cell.CellName)
		} else {
			allRecovered = false
			missing = append(missing, cell.CellName)
		}
	}
	if allRecovered {
		_ = removeProgramUpdateJournal(env.JournalPath)
	}
	return restored, missing, allRecovered, newAlive
}

// recoverUpdateCells brings back every unrecovered cell strictly one after the
// other (used by RecoverPendingProgramUpdates after an abrupt crash), checking
// whether each cell is already running BEFORE starting it, retrying transient
// Open again ErrBusy, updating the journal on each step, and deleting it ONLY
// when all recorded cells recovered.
func recoverUpdateCells(ctx context.Context, scanner *ProgramsLiveScanner, env ProgramsUpdateEnv, journal *ProgramUpdateJournalEntry) ([]string, []string, bool) {
	if journal == nil {
		return nil, nil, true
	}

	var preCells []ProgramLiveCell
	var preReadable bool
	if env.ReadCells != nil {
		preCells, preReadable = env.ReadCells()
	}
	programRunning := false
	if scanner != nil {
		snap := scanner.Scan(ctx, preCells, preReadable)
		for _, entry := range snap.Programs {
			if entry.ID == journal.ProgramID && entry.Running && len(entry.Processes) > 0 {
				programRunning = true
				break
			}
		}
	}

	var restored []string
	var missing []string
	allRecovered := true
	for i := range journal.CellsToRecover {
		cell := &journal.CellsToRecover[i]
		if cell.Recovered {
			restored = append(restored, cell.CellName)
			continue
		}
		if programRunning && preReadable && isCellRefActiveInLiveCells(preCells, journal.ProgramID, cellRecordRef(*cell)) {
			cell.Recovered = true
			restored = append(restored, cell.CellName)
			journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
			_ = writeProgramUpdateJournal(env.JournalPath, *journal)
			continue
		}
		if err := recoverOneCellWithBusyRetry(ctx, env, *cell); err != nil {
			allRecovered = false
			missing = append(missing, cell.CellName)
			continue
		}
		cell.Recovered = true
		restored = append(restored, cell.CellName)
		journal.UpdatedAt = env.Now().UTC().Format(time.RFC3339)
		_ = writeProgramUpdateJournal(env.JournalPath, *journal)
	}
	if allRecovered {
		_ = removeProgramUpdateJournal(env.JournalPath)
	}
	return restored, missing, allRecovered
}

// peekPending inspects any leftover crash-recovery journal in a strictly
// read-only pass so the UI can show missing cells at startup and ask the user
// to bring them back.
func (c *programsUpdateController) peekPending(
	env ProgramsUpdateEnv,
	defaultJournalPath string,
) PendingProgramUpdateStatus {
	cp := getProgramsUpdateCopy()
	env = fillUpdateEnvDefaults(env, nil, defaultJournalPath)

	if c.isActive() {
		return PendingProgramUpdateStatus{Pending: false}
	}
	journal, err := readProgramUpdateJournal(env.JournalPath)
	if err != nil || journal == nil {
		return PendingProgramUpdateStatus{Pending: false}
	}
	var missing []string
	for _, cell := range journal.CellsToRecover {
		if !cell.Recovered && strings.TrimSpace(cell.CellName) != "" {
			missing = append(missing, strings.TrimSpace(cell.CellName))
		}
	}
	if len(missing) == 0 {
		return PendingProgramUpdateStatus{Pending: false}
	}
	return PendingProgramUpdateStatus{
		Pending:           true,
		ProgramID:         journal.ProgramID,
		ProgramName:       journal.ProgramName,
		Stage:             journal.Stage,
		MissingCells:      missing,
		Message:           fmt.Sprintf(cp.PendingRecoveryMessage, journal.ProgramName, strings.Join(missing, ", ")),
		ActionLabel:       cp.PendingRecoveryAction,
		DismissLabel:      cp.PendingRecoveryDismiss,
		LeaveStoppedLabel: cp.PendingRecoveryLeaveStopped,
	}
}

// dismissPending deletes ONLY the pending update recovery journal note — never
// touching any cell, session, config, or chat files — so the user can choose to
// leave unrecovered cells stopped and unblock future updates.
func (c *programsUpdateController) dismissPending(
	env ProgramsUpdateEnv,
	defaultJournalPath string,
) ProgramUpdateRecoveryResult {
	cp := getProgramsUpdateCopy()
	env = fillUpdateEnvDefaults(env, nil, defaultJournalPath)

	if c.isActive() {
		return ProgramUpdateRecoveryResult{
			OK:      false,
			Code:    "update_in_progress",
			Summary: cp.UpdateInProgress,
		}
	}

	journal, err := readProgramUpdateJournal(env.JournalPath)
	if err != nil {
		return ProgramUpdateRecoveryResult{
			OK:      false,
			Code:    "journal_read_failed",
			Summary: cp.SummaryJournalFailed,
		}
	}
	if journal == nil {
		return ProgramUpdateRecoveryResult{
			OK:             true,
			Code:           "none_pending",
			Summary:        cp.SummaryRecoveryNone,
			Pending:        false,
			JournalCleared: true,
		}
	}

	var leftStopped []string
	for _, cell := range journal.CellsToRecover {
		if !cell.Recovered && strings.TrimSpace(cell.CellName) != "" {
			leftStopped = append(leftStopped, strings.TrimSpace(cell.CellName))
		}
	}

	if err := removeProgramUpdateJournal(env.JournalPath); err != nil {
		return ProgramUpdateRecoveryResult{
			OK:             false,
			Code:           "journal_write_failed",
			Summary:        cp.SummaryJournalFailed,
			Pending:        true,
			ProgramID:      journal.ProgramID,
			ProgramName:    journal.ProgramName,
			RemainingCells: leftStopped,
			JournalCleared: false,
		}
	}

	if len(leftStopped) == 0 {
		return ProgramUpdateRecoveryResult{
			OK:             true,
			Code:           "none_pending",
			Summary:        cp.SummaryRecoveryNone,
			Pending:        false,
			ProgramID:      journal.ProgramID,
			ProgramName:    journal.ProgramName,
			JournalCleared: true,
		}
	}

	return ProgramUpdateRecoveryResult{
		OK:             true,
		Code:           "left_stopped",
		Summary:        fmt.Sprintf(cp.SummaryPendingLeftStopped, strings.Join(leftStopped, ", "), journal.ProgramName),
		Pending:        false,
		ProgramID:      journal.ProgramID,
		ProgramName:    journal.ProgramName,
		RemainingCells: leftStopped,
		JournalCleared: true,
	}
}

// recoverPending restores cells recorded in a leftover crash-recovery journal.
// Idempotent when no journal exists.
func (c *programsUpdateController) recoverPending(
	ctx context.Context,
	scanner *ProgramsLiveScanner,
	env ProgramsUpdateEnv,
	defaultJournalPath string,
) ProgramUpdateRecoveryResult {
	cp := getProgramsUpdateCopy()
	env = fillUpdateEnvDefaults(env, scanner, defaultJournalPath)

	if c.isActive() {
		return ProgramUpdateRecoveryResult{
			OK:      false,
			Code:    "update_in_progress",
			Summary: cp.UpdateInProgress,
		}
	}

	journal, err := readProgramUpdateJournal(env.JournalPath)
	if err != nil {
		return ProgramUpdateRecoveryResult{
			OK:      false,
			Code:    "journal_read_failed",
			Summary: cp.SummaryJournalFailed,
		}
	}
	if journal == nil {
		return ProgramUpdateRecoveryResult{
			OK:             true,
			Code:           "none_pending",
			Summary:        cp.SummaryRecoveryNone,
			Pending:        false,
			JournalCleared: true,
		}
	}

	recovered, remaining, allRecovered := recoverUpdateCells(ctx, scanner, env, journal)
	if !allRecovered {
		summary := fmt.Sprintf(cp.SummaryRecoveryIncomplete, journal.ProgramName)
		if len(recovered) > 0 && len(remaining) > 0 {
			summary = fmt.Sprintf(cp.SummaryRecoveryPartial, journal.ProgramName, strings.Join(recovered, ", "), strings.Join(remaining, ", "))
		}
		return ProgramUpdateRecoveryResult{
			OK:             false,
			Code:           "recovery_incomplete",
			Summary:        summary,
			Pending:        true,
			ProgramID:      journal.ProgramID,
			ProgramName:    journal.ProgramName,
			RecoveredCells: recovered,
			RemainingCells: remaining,
			JournalCleared: false,
		}
	}
	return ProgramUpdateRecoveryResult{
		OK:             true,
		Code:           "recovered",
		Summary:        fmt.Sprintf(cp.SummaryRecoveryDone, len(recovered), journal.ProgramName),
		Pending:        true,
		ProgramID:      journal.ProgramID,
		ProgramName:    journal.ProgramName,
		RecoveredCells: recovered,
		JournalCleared: true,
	}
}
