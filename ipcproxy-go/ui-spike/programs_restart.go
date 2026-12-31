package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	restartProgramAntigravity = "antigravity"
	restartProgramClaudeCode  = "claude-code"

	restartTurnRunning = "running"
	restartTurnIdle    = "idle"
	restartTurnUnknown = "unknown"

	restartUnsavedUnknown = "unknown"

	restartPlanKindGraceful = "graceful"
	restartPlanKindForce    = "force"

	defaultRestartPlanTTL          = 60 * time.Second
	defaultRestartGracefulTimeout  = 10 * time.Second
	defaultRestartForceTimeout     = 5 * time.Second
	defaultRestartPollInterval     = 200 * time.Millisecond
	defaultRestartVerifyTimeout    = 5 * time.Second
	defaultRestartLateWatchTimeout = 10 * time.Minute
	defaultRestartLateWatchPoll    = 1 * time.Second
	maxStoredRestartPlans          = 32
)

var (
	// errNoVisibleWindow is returned by graceful close when 0 visible top-level
	// windows were reached (for example tray-only or console-only processes).
	// Callers MUST treat this as its own error and NEVER route to "End anyway".
	errNoVisibleWindow = errors.New("no_visible_window")

	// errProcessGone indicates the target PID already exited before or during
	// signaling ("Gone = done"). Never used for PID-reuse or owner mismatches.
	errProcessGone = errors.New("process_gone")

	// errOpenAgainUnavailable is returned when no real Open again / sidebar
	// cell relauncher is available for a harness (fail closed; never spawn a
	// detached terminal-less `--resume` process).
	errOpenAgainUnavailable = errors.New("openagain_unavailable")
)

func isProcessGoneErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errProcessGone) || errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(err.Error()), "process_gone")
}

type programsRestartCopy struct {
	Disabled                         string `json:"disabled"`
	NotSupported                     string `json:"not_supported"`
	NotRunning                       string `json:"not_running"`
	CellsUnnamed                     string `json:"cells_unnamed"`
	NotOwnedByA4sx                   string `json:"not_owned_by_a4sx"`
	ElevatedNotAllowed               string `json:"elevated_not_allowed"`
	MultipleInstallPaths             string `json:"multiple_install_paths"`
	RelaunchTargetMissing            string `json:"relaunch_target_missing"`
	TitleWithCells                   string `json:"title_with_cells"`
	TitleNoCells                     string `json:"title_no_cells"`
	TitleNoMemWithCells              string `json:"title_no_mem_with_cells"`
	TitleNoMemNoCells                string `json:"title_no_mem_no_cells"`
	OneCell                          string `json:"one_cell"`
	ManyCells                        string `json:"many_cells"`
	WhatHappensAntigravity           string `json:"what_happens_antigravity"`
	WhatHappensClaude                string `json:"what_happens_claude"`
	WhatLostAntigravityUnsavedUnk    string `json:"what_lost_antigravity_unsaved_unknown"`
	WhatLostAntigravityTerminals     string `json:"what_lost_antigravity_terminals"`
	WhatLostAntigravityTerminalCells string `json:"what_lost_antigravity_terminal_cells"`
	WhatLostAntigravityTerminalChats string `json:"what_lost_antigravity_terminal_chats"`
	WhatLostAntigravityArgs          string `json:"what_lost_antigravity_args"`
	WhatLostClaudeUnsavedUnk         string `json:"what_lost_claude_unsaved_unknown"`
	WhatLostTurnUnknown              string `json:"what_lost_turn_unknown"`
	WhatLostTurnRunning              string `json:"what_lost_turn_running"`
	WhatLostSelfHost                 string `json:"what_lost_self_host"`
	HowCellsReturnAntigravity        string `json:"how_cells_return_antigravity"`
	HowCellsReturnClaude             string `json:"how_cells_return_claude"`
	SecondQuestionTitle              string `json:"second_question_title"`
	SecondQuestionWarning            string `json:"second_question_warning"`
	ConfirmLabel                     string `json:"confirm_label"`
	ForceConfirmLabel                string `json:"force_confirm_label"`
	CancelLabel                      string `json:"cancel_label"`
	SummaryPlanInvalid               string `json:"summary_plan_invalid"`
	SummaryNotConfirmed              string `json:"summary_not_confirmed"`
	SummaryPIDMismatch               string `json:"summary_pid_mismatch"`
	SummaryOwnerMismatch             string `json:"summary_owner_mismatch"`
	SummaryCellsChangedMeanwhile     string `json:"summary_cells_changed_meanwhile"`
	SummaryNoVisibleWindow           string `json:"summary_no_visible_window"`
	SummaryRestarted                 string `json:"summary_restarted"`
	SummaryRestartedLate             string `json:"summary_restarted_late"`
	SummaryRestartedAfterForce       string `json:"summary_restarted_after_force"`
	SummaryRelaunchFailed            string `json:"summary_relaunch_failed"`
	SummaryRestartNoProcess          string `json:"summary_restart_no_process"`
	SummaryRestartPartialCells       string `json:"summary_restart_partial_cells"`
	SummaryRestartNoCellsBack        string `json:"summary_restart_no_cells_back"`
	SummarySignalFailed              string `json:"summary_signal_failed"`
	SummaryForceFailed               string `json:"summary_force_failed"`
	SummaryStillRunningAfterForce    string `json:"summary_still_running_after_force"`
	SummaryWatchingAfterCancel       string `json:"summary_watching_after_cancel"`
	SummaryClosedAfterCancel         string `json:"summary_closed_after_cancel"`
	SummaryPendingInterrupted        string `json:"summary_pending_interrupted"`
	SummaryPendingReopened           string `json:"summary_pending_reopened"`
	SummaryPendingAlreadyRunning     string `json:"summary_pending_already_running"`
	SummaryPendingDismissed          string `json:"summary_pending_dismissed"`
	PendingReopenLabel               string `json:"pending_reopen_label"`
	PendingDismissLabel              string `json:"pending_dismiss_label"`
}

var (
	restartCopyOnce sync.Once
	restartCopyData programsRestartCopy
)

func getProgramsRestartCopy() programsRestartCopy {
	restartCopyOnce.Do(func() {
		raw, err := assetsFS.ReadFile("assets/programs_restart_copy.json")
		if err != nil {
			return
		}
		_ = json.Unmarshal(raw, &restartCopyData)
	})
	return restartCopyData
}

// OwnedClaudeCell identifies one CLI harness process/session actually spawned
// and managed by a4sx itself. User-opened terminal sessions (including ccattach
// attachments) are NEVER included and are refused with not_owned_by_a4sx.
type OwnedClaudeCell struct {
	CellName          string
	InstanceID        string
	MeshID            string
	ChatID            string
	Harness           string
	PID               int
	StartTimeUnixNano int64
	SessionID         string
	Cwd               string
	Busy              bool
}

// AppRelaunchSpec holds the exact verified target to relaunch for a desktop harness.
type AppRelaunchSpec struct {
	ProgramID  string
	GOOS       string
	ExePath    string
	BundlePath string
	Env        []string
}

// RestartCellProcessRef maps a running process PID to its live mesh cell or
// plain unattached chat across any harness so Restart can detect cells and
// open chats running inside Antigravity's terminals.
type RestartCellProcessRef struct {
	PID         int
	CellName    string
	InstanceID  string
	MeshID      string
	Harness     string
	Busy        bool
	IsPlainChat bool
	ChatLabel   string
}

// PendingProgramRestartStatus is returned by GetPendingProgramRestart to surface
// either a late-exit watch outcome or an interrupted restart journal at startup.
type PendingProgramRestartStatus struct {
	OK              bool   `json:"ok"`
	HasPending      bool   `json:"has_pending"`
	Code            string `json:"code,omitempty"`
	ProgramID       string `json:"program_id,omitempty"`
	ProgramName     string `json:"program_name,omitempty"`
	Stage           string `json:"stage,omitempty"`
	StartedAt       string `json:"started_at,omitempty"`
	LaunchPath      string `json:"launch_path,omitempty"`
	CanReopen       bool   `json:"can_reopen,omitempty"`
	Summary         string `json:"summary,omitempty"`
	ReopenLabel     string `json:"reopen_label,omitempty"`
	DismissLabel    string `json:"dismiss_label,omitempty"`
	RelaunchedPath  string `json:"relaunched_path,omitempty"`
	NewProcessAlive bool   `json:"new_process_alive,omitempty"`
	NewProcessPID   int    `json:"new_process_pid,omitempty"`
}

// ClaudeRelaunchSpec holds the verified target to bring a CLI cell back via Open again.
type ClaudeRelaunchSpec struct {
	BinaryPath string
	SessionID  string
	Cwd        string
	CellName   string
	InstanceID string
	MeshID     string
	ChatID     string
	Harness    string
}

type restartTargetProc struct {
	PID               int
	ParentPID         int
	OwnerID           string
	StartTimeUnixNano int64
	ExePath           string
	BundlePath        string
	IsRoot            bool
	IsLanguageServer  bool
	SessionID         string
	Cwd               string
	CellName          string
	InstanceID        string
	MeshID            string
	ChatID            string
}

// ProgramRestartPlan is the server-prepared confirmation payload shown before any signal is sent.
type ProgramRestartPlan struct {
	OK                 bool     `json:"ok"`
	Code               string   `json:"code,omitempty"`
	Summary            string   `json:"summary,omitempty"`
	PlanID             string   `json:"plan_id,omitempty"`
	ExpiresAt          string   `json:"expires_at,omitempty"`
	ProgramID          string   `json:"program_id,omitempty"`
	ProgramName        string   `json:"program_name,omitempty"`
	MemoryBytes        uint64   `json:"memory_bytes,omitempty"`
	MemoryLabel        string   `json:"memory_label,omitempty"`
	CellsAtWork        int      `json:"cells_at_work"`
	NamedCells         []string `json:"named_cells,omitempty"`
	TerminalCells      []string `json:"terminal_cells,omitempty"`
	TerminalChats      []string `json:"terminal_chats,omitempty"`
	AllCellsNamed      bool     `json:"all_cells_named"`
	RunningTurnStatus  string   `json:"running_turn_status,omitempty"`
	UnsavedWorkStatus  string   `json:"unsaved_work_status,omitempty"`
	IsSelfHost         bool     `json:"is_self_host,omitempty"`
	Title              string   `json:"title,omitempty"`
	WhatHappens        string   `json:"what_happens,omitempty"`
	WhatCouldBeLost    []string `json:"what_could_be_lost,omitempty"`
	HowCellsComeBack   string   `json:"how_cells_come_back,omitempty"`
	ConfirmLabel       string   `json:"confirm_label,omitempty"`
	CancelLabel        string   `json:"cancel_label,omitempty"`
	TargetProcessCount int      `json:"target_process_count,omitempty"`
	HasLanguageServer  bool     `json:"has_language_server,omitempty"`
}

// ProgramRestartResult is returned by ExecuteProgramRestart and ForceEndProgramRestart.
type ProgramRestartResult struct {
	OK                    bool     `json:"ok"`
	Code                  string   `json:"code,omitempty"`
	Summary               string   `json:"summary,omitempty"`
	ProgramID             string   `json:"program_id,omitempty"`
	ProgramName           string   `json:"program_name,omitempty"`
	NeedsSecondQuestion   bool     `json:"needs_second_question,omitempty"`
	ForcePlanID           string   `json:"force_plan_id,omitempty"`
	SecondQuestionTitle   string   `json:"second_question_title,omitempty"`
	SecondQuestionWarning string   `json:"second_question_warning,omitempty"`
	ForceConfirmLabel     string   `json:"force_confirm_label,omitempty"`
	CancelLabel           string   `json:"cancel_label,omitempty"`
	RelaunchedPath        string   `json:"relaunched_path,omitempty"`
	ResumedSessions       []string `json:"resumed_sessions,omitempty"`
	GracefulSignaledPIDs  []int    `json:"graceful_signaled_pids,omitempty"`
	ForceKilledPIDs       []int    `json:"force_killed_pids,omitempty"`
	RemainingPIDs         []int    `json:"remaining_pids,omitempty"`
	NewProcessAlive       bool     `json:"new_process_alive,omitempty"`
	NewProcessPID         int      `json:"new_process_pid,omitempty"`
	ExpectedCells         []string `json:"expected_cells,omitempty"`
	RestoredCells         []string `json:"restored_cells,omitempty"`
	MissingCells          []string `json:"missing_cells,omitempty"`
}

// ProgramsRestartEnv injects OS process/signal/relaunch operations so every rule
// can be tested deterministically without touching any real host process.
type ProgramsRestartEnv struct {
	GOOS                  string
	CurrentUserID         func() string
	IsElevated            func() bool
	Environ               func() []string
	ListProcesses         func(ctx context.Context) ([]ProcSample, error)
	ReadCells             func(ctx context.Context) ([]ProgramLiveCell, bool)
	LiveCellPIDs          func(ctx context.Context) []RestartCellProcessRef
	OwnedClaudeCells      func(ctx context.Context) ([]OwnedClaudeCell, error)
	CheckRelaunchTarget   func(spec AppRelaunchSpec) error
	DetectRunningTurn     func(ctx context.Context, entry ProgramLiveEntry, targets []restartTargetProc) string
	IsSelfHost            func(ctx context.Context, entry ProgramLiveEntry, targets []restartTargetProc) bool
	GracefulCloseApp      func(ctx context.Context, target restartTargetProc) error
	GracefulCloseClaude   func(ctx context.Context, target restartTargetProc) error
	ForceEndProc          func(ctx context.Context, target restartTargetProc) error
	RelaunchApp           func(ctx context.Context, spec AppRelaunchSpec) error
	RelaunchClaude        func(ctx context.Context, spec ClaudeRelaunchSpec) error
	JournalPath           string
	Now                   func() time.Time
	Sleep                 func(ctx context.Context, d time.Duration)
	WatchNow              func() time.Time
	WatchSleep            func(ctx context.Context, d time.Duration)
	PlanTTL               time.Duration
	GracefulTimeout       time.Duration
	ForceTimeout          time.Duration
	PollInterval          time.Duration
	VerifyRestartTimeout  time.Duration
	VerifyPollInterval    time.Duration
	LateWatchTimeout      time.Duration
	LateWatchPollInterval time.Duration
	SelfPID               int
}

// expectedCellRef identifies one expected cell for comeback verification,
// already-running checks, and cells-changed detection. Matching compares
// InstanceID when present, falling back to (MeshID, Name) ONLY when InstanceID
// is empty.
type expectedCellRef struct {
	Name       string
	InstanceID string
	MeshID     string
	Harness    string
}

type storedRestartPlan struct {
	ID               string
	Kind             string // restartPlanKindGraceful | restartPlanKindForce
	ProgramID        string
	ProgramName      string
	GOOS             string
	OwnerID          string
	SignalTargets    []restartTargetProc
	WaitTargets      []restartTargetProc
	ExpectedCells    []string
	ExpectedCellRefs []expectedCellRef
	AppRelaunch      AppRelaunchSpec
	ClaudeRelaunch   []ClaudeRelaunchSpec
	StartedAt        time.Time
	ExpiresAt        time.Time
}

type restartLateWatch struct {
	ID               string
	ProgramID        string
	ProgramName      string
	GOOS             string
	OwnerID          string
	WaitTargets      []restartTargetProc
	ExpectedCells    []string
	ExpectedCellRefs []expectedCellRef
	AppRelaunch      AppRelaunchSpec
	JournalPath      string
	StartedAt        time.Time
	WatchUntil       time.Time
	Cancelled        bool
	SkipJournalWrite bool
	Handled          bool
	Status           string // "watching" | "restarted" | "relaunch_failed" | "closed_after_cancel" | "expired" | "superseded"
	Summary          string
	RelaunchedPath   string
	NewProcessAlive  bool
	NewProcessPID    int
	cancelFn         context.CancelFunc
	doneCh           chan struct{}
	loopDoneCh       chan struct{}
}

type programsRestartController struct {
	mu            sync.Mutex
	plans         map[string]storedRestartPlan
	watches       map[string]*restartLateWatch
	lastCompleted *restartLateWatch
}

func newProgramsRestartController() *programsRestartController {
	return &programsRestartController{
		plans:   make(map[string]storedRestartPlan),
		watches: make(map[string]*restartLateWatch),
	}
}

func (c *programsRestartController) store(p storedRestartPlan, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.plans == nil {
		c.plans = make(map[string]storedRestartPlan)
	}
	for id, old := range c.plans {
		if now.After(old.ExpiresAt) {
			delete(c.plans, id)
		}
	}
	for len(c.plans) >= maxStoredRestartPlans {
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

func (c *programsRestartController) take(id, wantKind string, now time.Time) (storedRestartPlan, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.plans == nil {
		return storedRestartPlan{}, false
	}
	p, ok := c.plans[id]
	if !ok {
		return storedRestartPlan{}, false
	}
	if p.Kind != wantKind {
		return storedRestartPlan{}, false
	}
	delete(c.plans, id)
	if now.After(p.ExpiresAt) {
		return storedRestartPlan{}, false
	}
	return p, true
}

func newRestartPlanID(prefix string) (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf[:]), nil
}

// normalizeRestartProgramID restricts v1 Restart strictly to Antigravity.
// Claude Code and all other harnesses return "" (rejected with not_supported).
func normalizeRestartProgramID(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case restartProgramAntigravity:
		return restartProgramAntigravity
	default:
		return ""
	}
}

func fillRestartEnvDefaults(env ProgramsRestartEnv, scanner *ProgramsLiveScanner) ProgramsRestartEnv {
	if strings.TrimSpace(env.GOOS) == "" {
		if scanner != nil && strings.TrimSpace(scanner.env.GOOS) != "" {
			env.GOOS = scanner.env.GOOS
		} else {
			env.GOOS = runtime.GOOS
		}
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
	if env.Environ == nil {
		env.Environ = os.Environ
	}
	if env.ListProcesses == nil {
		if scanner != nil && scanner.env.ListProcesses != nil {
			env.ListProcesses = scanner.env.ListProcesses
		} else {
			env.ListProcesses = defaultListProcesses
		}
	}
	if env.CheckRelaunchTarget == nil {
		statFn := os.Stat
		if scanner != nil && scanner.env.Stat != nil {
			statFn = scanner.env.Stat
		}
		env.CheckRelaunchTarget = func(spec AppRelaunchSpec) error {
			return defaultCheckRelaunchTarget(spec, statFn)
		}
	}
	if env.OwnedClaudeCells == nil {
		env.OwnedClaudeCells = func(ctx context.Context) ([]OwnedClaudeCell, error) {
			return defaultOwnedA4sxCells(ctx, nil, ProgramLiveEntry{ID: restartProgramClaudeCode}, env.ListProcesses)
		}
	}
	if env.GracefulCloseApp == nil {
		env.GracefulCloseApp = defaultGracefulCloseApp
	}
	if env.GracefulCloseClaude == nil {
		env.GracefulCloseClaude = defaultGracefulCloseClaude
	}
	if env.ForceEndProc == nil {
		env.ForceEndProc = defaultForceEndProc
	}
	if env.RelaunchApp == nil {
		env.RelaunchApp = defaultRelaunchApp
	}
	if env.RelaunchClaude == nil {
		env.RelaunchClaude = func(context.Context, ClaudeRelaunchSpec) error {
			return errOpenAgainUnavailable
		}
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
		env.PlanTTL = defaultRestartPlanTTL
	}
	if env.GracefulTimeout <= 0 {
		env.GracefulTimeout = defaultRestartGracefulTimeout
	}
	if env.ForceTimeout <= 0 {
		env.ForceTimeout = defaultRestartForceTimeout
	}
	if env.PollInterval <= 0 {
		env.PollInterval = defaultRestartPollInterval
	}
	if env.VerifyRestartTimeout <= 0 {
		env.VerifyRestartTimeout = defaultRestartVerifyTimeout
	}
	if env.VerifyPollInterval <= 0 {
		if env.PollInterval > 0 {
			env.VerifyPollInterval = env.PollInterval
		} else {
			env.VerifyPollInterval = defaultRestartPollInterval
		}
	}
	if env.WatchNow == nil {
		env.WatchNow = time.Now
	}
	if env.WatchSleep == nil {
		env.WatchSleep = func(ctx context.Context, d time.Duration) {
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
	if env.LateWatchTimeout == 0 {
		env.LateWatchTimeout = defaultRestartLateWatchTimeout
	}
	if env.LateWatchPollInterval <= 0 {
		env.LateWatchPollInterval = defaultRestartLateWatchPoll
	}
	if env.SelfPID <= 0 {
		env.SelfPID = os.Getpid()
	}
	return env
}

func isOSAbsPath(p, goos string) bool {
	s := strings.TrimSpace(p)
	if s == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(goos), "windows") {
		if len(s) >= 3 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
			return true
		}
		return strings.HasPrefix(s, `\\`)
	}
	return strings.HasPrefix(s, "/")
}

func relaunchTargetPath(spec AppRelaunchSpec) string {
	if strings.EqualFold(strings.TrimSpace(spec.GOOS), "darwin") {
		bundle := strings.TrimSpace(spec.BundlePath)
		if bundle == "" {
			bundle = extractAppBundlePath(spec.ExePath)
		}
		return bundle
	}
	return strings.TrimSpace(spec.ExePath)
}

func defaultCheckRelaunchTarget(spec AppRelaunchSpec, statFn func(string) (fs.FileInfo, error)) error {
	if statFn == nil {
		statFn = os.Stat
	}
	goos := strings.ToLower(strings.TrimSpace(spec.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "darwin" {
		bundle := strings.TrimSpace(spec.BundlePath)
		if bundle == "" {
			bundle = extractAppBundlePath(spec.ExePath)
		}
		if bundle == "" || !isOSAbsPath(bundle, goos) || strings.ContainsRune(bundle, 0) || !strings.HasSuffix(strings.ToLower(bundle), ".app") {
			return errors.New("invalid_bundle_path")
		}
		if _, err := statFn(bundle); err != nil {
			return err
		}
		return nil
	}
	exe := strings.TrimSpace(spec.ExePath)
	if exe == "" || !isOSAbsPath(exe, goos) || strings.ContainsRune(exe, 0) {
		return errors.New("invalid_exe_path")
	}
	info, err := statFn(exe)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return errors.New("launch_target_is_dir")
	}
	if goos == "linux" && info.Sys() != nil && info.Mode().Perm()&0o111 == 0 {
		return errors.New("launch_target_not_executable")
	}
	return nil
}

func isAntigravityNamedExe(exePath, goos string) bool {
	base := pathBaseLower(exePath)
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "windows":
		return base == "antigravity.exe"
	case "darwin":
		return base == "antigravity"
	default:
		return base == "antigravity" || base == "antigravity-app"
	}
}

func canonicalAntigravityInstallKey(exePath, bundlePath, goos string) string {
	g := strings.ToLower(strings.TrimSpace(goos))
	if g == "darwin" {
		b := strings.TrimSpace(bundlePath)
		if b == "" {
			b = extractAppBundlePath(exePath)
		}
		if b != "" {
			return normalizePathForMatch(b, g)
		}
	}
	return normalizePathForMatch(exePath, g)
}

// distinctAntigravityInstallPaths returns all distinct normalized executable or
// bundle paths across matched Antigravity processes and current-user live procs.
// Unrelated .app bundles launched from Antigravity's terminals are ignored.
// More than one distinct Antigravity path indicates two separate copies (or a
// user's own binary also named antigravity) and must be refused before closing anything.
func distinctAntigravityInstallPaths(targets []restartTargetProc, userProcs []ProcSample, goos string) []string {
	seen := make(map[string]bool)
	var out []string
	g := strings.ToLower(strings.TrimSpace(goos))
	bundleIDByPID := make(map[int]string, len(userProcs))
	for _, p := range userProcs {
		if p.PID > 0 && strings.TrimSpace(p.BundleID) != "" {
			bundleIDByPID[p.PID] = strings.TrimSpace(p.BundleID)
		}
	}
	add := func(exe, bundle string) {
		key := canonicalAntigravityInstallKey(exe, bundle, g)
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, key)
	}
	for _, t := range targets {
		isAgyBundle := g == "darwin" && strings.EqualFold(bundleIDByPID[t.PID], bundleIDAntigravity)
		if t.IsRoot || isAntigravityNamedExe(t.ExePath, g) || isAgyBundle {
			add(t.ExePath, t.BundlePath)
		}
	}
	for _, p := range userProcs {
		if g == "darwin" {
			if strings.EqualFold(strings.TrimSpace(p.BundleID), bundleIDAntigravity) || isAntigravityNamedExe(p.ExePath, g) {
				add(p.ExePath, p.BundlePath)
			}
			continue
		}
		if isAntigravityNamedExe(p.ExePath, g) {
			add(p.ExePath, p.BundlePath)
		}
	}
	sort.Strings(out)
	return out
}

// collectAntigravityDescendantPIDs builds the set of all PIDs belonging to
// Antigravity's wait targets plus any current-user descendants (respecting
// child.StartTimeUnixNano >= parent.StartTimeUnixNano to guard against PID reuse).
func collectAntigravityDescendantPIDs(waitTargets []restartTargetProc, userProcs []ProcSample) map[int]bool {
	byPID := make(map[int]ProcSample, len(userProcs))
	children := make(map[int][]ProcSample, len(userProcs))
	for _, p := range userProcs {
		if p.PID <= 0 {
			continue
		}
		byPID[p.PID] = p
		if p.ParentPID > 0 && p.ParentPID != p.PID {
			children[p.ParentPID] = append(children[p.ParentPID], p)
		}
	}
	visited := make(map[int]bool, len(waitTargets)*2)
	queue := make([]int, 0, len(waitTargets)*2)
	for _, t := range waitTargets {
		if t.PID > 0 && !visited[t.PID] {
			visited[t.PID] = true
			queue = append(queue, t.PID)
			if _, ok := byPID[t.PID]; !ok {
				byPID[t.PID] = ProcSample{
					PID:               t.PID,
					ParentPID:         t.ParentPID,
					StartTimeUnixNano: t.StartTimeUnixNano,
				}
			}
		}
	}
	for head := 0; head < len(queue); head++ {
		pid := queue[head]
		parent := byPID[pid]
		for _, child := range children[pid] {
			if visited[child.PID] {
				continue
			}
			if parent.StartTimeUnixNano > 0 && child.StartTimeUnixNano > 0 && child.StartTimeUnixNano < parent.StartTimeUnixNano {
				continue
			}
			visited[child.PID] = true
			queue = append(queue, child.PID)
		}
	}
	return visited
}

func restartHarnessDisplayLabel(harness string) string {
	switch normalizeLiveHarnessID(harness) {
	case "claude-code":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "opencode":
		return "OpenCode"
	case "grok":
		return "Grok"
	case "cursor":
		return "Cursor"
	case "chatgpt":
		return "ChatGPT"
	case "antigravity":
		return "Antigravity"
	default:
		return "chat"
	}
}

// findDescendantOtherProgramCells inspects live cell/session PIDs to find
// (1) named mesh cells and (2) plain unattached chats running inside
// Antigravity's process tree (for example inside built-in terminals).
// Plain chats never trigger hasUnnamedDescendant; only an actual cell session
// without a name triggers hasUnnamedDescendant.
func findDescendantOtherProgramCells(
	descendantPIDs map[int]bool,
	cellPIDs []RestartCellProcessRef,
) ([]RestartCellProcessRef, []string, bool) {
	if len(descendantPIDs) == 0 || len(cellPIDs) == 0 {
		return nil, nil, false
	}
	var out []RestartCellProcessRef
	var plainChats []string
	seenCell := make(map[string]bool)
	seenChat := make(map[string]bool)
	for _, c := range cellPIDs {
		if c.PID <= 0 || !descendantPIDs[c.PID] {
			continue
		}
		if c.IsPlainChat {
			label := strings.TrimSpace(c.ChatLabel)
			if label == "" {
				label = restartHarnessDisplayLabel(c.Harness)
			}
			key := strings.ToLower(label)
			if !seenChat[key] {
				seenChat[key] = true
				plainChats = append(plainChats, label)
			}
			continue
		}
		name := strings.TrimSpace(c.CellName)
		if name == "" {
			return nil, nil, true
		}
		key := cellIdentityKey(c.InstanceID, c.MeshID, name)
		if seenCell[key] {
			continue
		}
		seenCell[key] = true
		c.CellName = name
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CellName != out[j].CellName {
			return out[i].CellName < out[j].CellName
		}
		return out[i].PID < out[j].PID
	})
	sort.Strings(plainChats)
	return out, plainChats, false
}

func parseLaunchPIDFromBytes(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if strings.HasPrefix(trimmed, "{") {
		var info struct {
			PID int `json:"pid"`
		}
		if json.Unmarshal([]byte(trimmed), &info) == nil && info.PID > 0 {
			return info.PID
		}
		return 0
	}
	if pid, err := strconv.Atoi(trimmed); err == nil && pid > 0 {
		return pid
	}
	return 0
}

// launchSupervisorFits says whether a process that began at startNano can have written a launch-*.json with this `started`
// (whole seconds): it began before that. Two seconds are for the rounding and for how Linux counts a process's start.
func launchSupervisorFits(startNano, started int64) bool {
	return startNano > 0 && started > 0 && startNano <= (started+2)*int64(time.Second)
}

func isLaunchPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	start, err := pf.ProcStart(pid)
	return err == nil && strings.TrimSpace(start) != ""
}

// isLaunchLockHeld checks strictly read-only whether a `launch-*.lock` file
// belongs to a live `a4sx launch` supervisor process. It NEVER opens the lock
// file read-write, NEVER creates it, and NEVER acquires a file lock (avoiding
// races with concurrent `a4sx launch` startups). Never follows symlinks.
func isLaunchLockHeld(lockPath string) bool {
	p := strings.TrimSpace(lockPath)
	if p == "" {
		return false
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}

	pid := 0
	if strings.HasSuffix(p, ".lock") {
		infoPath := strings.TrimSuffix(p, ".lock") + ".json"
		if raw, rerr := cli.ReadRegularNoFollow(infoPath, 65536); rerr == nil {
			pid = parseLaunchPIDFromBytes(raw)
		}
	}
	if pid <= 0 && fi.Size() > 0 {
		if raw, rerr := cli.ReadRegularNoFollow(p, 4096); rerr == nil {
			pid = parseLaunchPIDFromBytes(raw)
		}
	}
	if pid <= 0 {
		return false
	}
	return isLaunchPIDAlive(pid)
}

// defaultOwnedA4sxCells returns ONLY CLI cells that were actually spawned and
// managed by a4sx itself:
//  1. Explicit launch records registered on UI (u.launchedCellPIDs).
//  2. Running processes directly supervised by an actively locked `a4sx launch`
//     lock file (`agents/<cell>/state/launch-*.lock` + `launch-*.json`).
//
// User-opened terminal chats attached via `ccattach` are NEVER included here
// and MUST NEVER be stopped by Restart or Update!
func defaultOwnedA4sxCells(
	ctx context.Context,
	u *UI,
	entry ProgramLiveEntry,
	listProcs func(context.Context) ([]ProcSample, error),
) ([]OwnedClaudeCell, error) {
	wantHarness := normalizeLiveHarnessID(entry.ID)
	var out []OwnedClaudeCell
	seenPID := make(map[int]bool)

	addOwned := func(oc OwnedClaudeCell) {
		if oc.PID <= 0 || seenPID[oc.PID] {
			return
		}
		if oc.Harness != "" && wantHarness != "" && normalizeLiveHarnessID(oc.Harness) != wantHarness {
			return
		}
		seenPID[oc.PID] = true
		out = append(out, oc)
	}

	// Source 1: explicit a4sx-launched cell PIDs tracked by UI.
	if u != nil {
		u.launchedCellPIDsMu.Lock()
		for _, oc := range u.launchedCellPIDs {
			addOwned(oc)
		}
		u.launchedCellPIDsMu.Unlock()
	}

	// Source 2: active `a4sx launch` lock files (`agents/<cell>/state/launch-*.lock`)
	// whose supervisor PID is the parent of a running process in entry.Processes / procs.
	// NEVER reads `ccattach` sessions or bindings!
	stateDir := strings.TrimSpace(cli.StateA4sx())
	if stateDir == "" {
		return out, nil
	}
	cellsList := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
	if len(cellsList) == 0 {
		return out, nil
	}

	var procs []ProcSample
	if len(entry.Processes) > 0 {
		procs = make([]ProcSample, 0, len(entry.Processes))
		for _, p := range entry.Processes {
			procs = append(procs, ProcSample{
				PID:               p.PID,
				ParentPID:         p.ParentPID,
				StartTimeUnixNano: p.StartTimeUnixNano,
				ExePath:           p.ExePath,
			})
		}
	} else if listProcs != nil {
		if lp, err := listProcs(ctx); err == nil {
			procs = lp
		}
	}
	if len(procs) == 0 {
		return out, nil
	}

	// A launch that ended abruptly leaves its launch-*.json behind, and its pid may belong to another program by now (a
	// terminal, say, with the person's own chat in it). Only the process that already ran when the launch wrote the file
	// is its supervisor. One that can't be looked at isn't.
	var all []ProcSample
	if listProcs != nil {
		all, _ = listProcs(ctx)
	}
	supervisorSince := func(pid int, started int64) bool {
		for _, p := range all {
			if p.PID == pid {
				return launchSupervisorFits(p.StartTimeUnixNano, started)
			}
		}
		return false
	}

	for _, c := range cellsList {
		if c.Duplicate || c.MovedAway != nil {
			continue
		}
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		agentDir := launch.AgentStateDir(name)
		entries, err := os.ReadDir(agentDir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() || !strings.HasPrefix(de.Name(), "launch-") || !strings.HasSuffix(de.Name(), ".lock") {
				continue
			}
			lockPath := filepath.Join(agentDir, de.Name())
			if !isLaunchLockHeld(lockPath) {
				continue
			}
			infoPath := strings.TrimSuffix(lockPath, ".lock") + ".json"
			raw, err := cli.ReadRegularNoFollow(infoPath, 65536)
			if err != nil {
				continue
			}
			var info struct {
				PID     int    `json:"pid"`
				Started int64  `json:"started"`
				Cwd     string `json:"cwd"`
			}
			if json.Unmarshal([]byte(raw), &info) != nil || info.PID <= 0 {
				continue
			}
			if !supervisorSince(info.PID, info.Started) {
				continue
			}
			// Match running harness processes spawned directly by this locked `a4sx launch` supervisor.
			for _, p := range procs {
				if p.PID <= 0 {
					continue
				}
				if p.PID == info.PID || p.ParentPID == info.PID {
					addOwned(OwnedClaudeCell{
						CellName:          name,
						InstanceID:        strings.TrimSpace(c.InstanceID),
						MeshID:            strings.TrimSpace(c.MeshID),
						Harness:           wantHarness,
						PID:               p.PID,
						StartTimeUnixNano: p.StartTimeUnixNano,
						Cwd:               strings.TrimSpace(info.Cwd),
						Busy:              true,
					})
				}
			}
		}
	}

	return out, nil
}

func isLanguageServerProc(p ProgramLiveProcess) bool {
	base := pathBaseLower(p.ExePath)
	if strings.Contains(base, "language_server") || strings.Contains(base, "language-server") {
		return true
	}
	cmd := strings.ToLower(p.CommandLine)
	return strings.Contains(cmd, "language_server")
}

func isActiveToolChildProc(p ProgramLiveProcess) bool {
	if p.IsRoot || isLanguageServerProc(p) {
		return false
	}
	switch pathBaseLower(p.ExePath) {
	case "sh", "bash", "zsh", "fish", "dash", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	default:
		return false
	}
}

func formatRestartMemoryLabel(bytes uint64) string {
	if bytes == 0 {
		return ""
	}
	const (
		KiB = 1024
		MiB = 1024 * KiB
		GiB = 1024 * MiB
	)
	if bytes >= GiB {
		gb := float64(bytes) / float64(GiB)
		if gb >= 10 {
			return fmt.Sprintf("%d GB", int64(math.Round(gb)))
		}
		tenths := int64(math.Round(gb * 10))
		if tenths%10 == 0 {
			return fmt.Sprintf("%d GB", tenths/10)
		}
		return fmt.Sprintf("%.1f GB", float64(tenths)/10.0)
	}
	if bytes >= MiB {
		return fmt.Sprintf("%d MB", int64(math.Round(float64(bytes)/float64(MiB))))
	}
	kb := int64(math.Round(float64(bytes) / float64(KiB)))
	if kb < 1 {
		kb = 1
	}
	return fmt.Sprintf("%d KB", kb)
}

func formatRestartTitle(c programsRestartCopy, programName string, memBytes uint64, cellsAtWork int) string {
	memLabel := formatRestartMemoryLabel(memBytes)
	var cellsPhrase string
	if cellsAtWork == 1 {
		cellsPhrase = c.OneCell
	} else if cellsAtWork > 1 {
		cellsPhrase = fmt.Sprintf(c.ManyCells, cellsAtWork)
	}
	switch {
	case memLabel != "" && cellsPhrase != "":
		return fmt.Sprintf(c.TitleWithCells, programName, memLabel, cellsPhrase)
	case memLabel != "":
		return fmt.Sprintf(c.TitleNoCells, programName, memLabel)
	case cellsPhrase != "":
		return fmt.Sprintf(c.TitleNoMemWithCells, programName, cellsPhrase)
	default:
		return fmt.Sprintf(c.TitleNoMemNoCells, programName)
	}
}

func checkProgramCellsNamed(cellsReadable bool, entry *ProgramLiveEntry) bool {
	if !cellsReadable || entry == nil || !entry.AllCellsNamed {
		return false
	}
	for _, c := range entry.Cells {
		if strings.TrimSpace(c.Name) == "" {
			return false
		}
	}
	return true
}

func checkLiveCellsNamedForProgram(cells []ProgramLiveCell, cellsReadable bool, programID string) bool {
	if !cellsReadable || runningCellOfNoKnownProgram(cells) {
		return false
	}
	grouped := groupLiveCellsByHarness(cells)
	for _, c := range grouped[programID] {
		if strings.TrimSpace(c.Name) == "" {
			return false
		}
	}
	return true
}

func cellIdentityKey(instanceID, meshID, name string) string {
	if id := strings.TrimSpace(instanceID); id != "" {
		return "id:" + id
	}
	return "mn:" + strings.ToLower(strings.TrimSpace(meshID)) + "\x00" + strings.ToLower(strings.TrimSpace(name))
}

func expectedCellRefMatches(a, b expectedCellRef) bool {
	aID := strings.TrimSpace(a.InstanceID)
	bID := strings.TrimSpace(b.InstanceID)
	if aID != "" || bID != "" {
		if aID != "" && bID != "" {
			return aID == bID
		}
		// When one side has a concrete InstanceID and the other does not,
		// do NOT collide by name alone across meshes.
		return false
	}
	aName := strings.TrimSpace(a.Name)
	bName := strings.TrimSpace(b.Name)
	if aName == "" || !strings.EqualFold(aName, bName) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(a.MeshID), strings.TrimSpace(b.MeshID))
}

func liveCellIdentityMatches(live ProgramLiveCell, want expectedCellRef) bool {
	wantID := strings.TrimSpace(want.InstanceID)
	if wantID != "" {
		return strings.TrimSpace(live.InstanceID) == wantID
	}
	wantName := strings.TrimSpace(want.Name)
	liveName := strings.TrimSpace(live.Name)
	if wantName == "" || !strings.EqualFold(liveName, wantName) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(live.MeshID), strings.TrimSpace(want.MeshID))
}

func isCellRefActiveInLiveCells(cells []ProgramLiveCell, programID string, want expectedCellRef) bool {
	grouped := groupLiveCellsByHarness(cells)
	targetHarness := strings.TrimSpace(want.Harness)
	if targetHarness == "" {
		targetHarness = programID
	}
	for _, c := range grouped[targetHarness] {
		if !(c.Busy || isLiveCellStateBusy(c.State)) {
			continue
		}
		if liveCellIdentityMatches(c, want) {
			return true
		}
	}
	return false
}

func activeCellRefsForProgram(cells []ProgramLiveCell, programID string) []expectedCellRef {
	grouped := groupLiveCellsByHarness(cells)
	seen := make(map[string]bool)
	var out []expectedCellRef
	for _, c := range grouped[programID] {
		if !(c.Busy || isLiveCellStateBusy(c.State)) {
			continue
		}
		n := strings.TrimSpace(c.Name)
		if n == "" {
			continue
		}
		ref := expectedCellRef{
			Name:       n,
			InstanceID: strings.TrimSpace(c.InstanceID),
			MeshID:     strings.TrimSpace(c.MeshID),
		}
		key := cellIdentityKey(ref.InstanceID, ref.MeshID, ref.Name)
		if !seen[key] {
			seen[key] = true
			out = append(out, ref)
		}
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

func expectedCellDisplayNames(refs []expectedCellRef) []string {
	if len(refs) == 0 {
		return nil
	}
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if n := strings.TrimSpace(r.Name); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func activeCellNamesForProgram(cells []ProgramLiveCell, programID string) []string {
	return expectedCellDisplayNames(activeCellRefsForProgram(cells, programID))
}

func detectRunningTurnDefault(entry ProgramLiveEntry, targets []restartTargetProc) string {
	for _, c := range entry.Cells {
		st := strings.ToLower(strings.TrimSpace(c.State))
		if st == "working" || st == "busy" || st == "in_turn" {
			return restartTurnRunning
		}
	}
	for _, p := range entry.Processes {
		if isActiveToolChildProc(p) {
			return restartTurnRunning
		}
	}
	_ = targets
	return restartTurnUnknown
}

func detectSelfHostDefault(entry ProgramLiveEntry, targets []restartTargetProc) bool {
	if entry.ID != restartProgramAntigravity {
		return false
	}
	ppid := os.Getppid()
	vscodePID, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("VSCODE_PID")))
	for _, t := range targets {
		if t.PID <= 0 {
			continue
		}
		if t.PID == ppid || (vscodePID > 0 && t.PID == vscodePID) {
			return true
		}
	}
	for _, p := range entry.Processes {
		if p.PID <= 0 {
			continue
		}
		if p.PID == ppid || (vscodePID > 0 && p.PID == vscodePID) {
			return true
		}
	}
	return false
}

func collectAntigravityOwnDirs(entry ProgramLiveEntry, goos string) []string {
	var ownDirs []string
	addDir := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		if isProgramsOwnDir(d, restartProgramAntigravity) {
			ownDirs = appendUniqueStr(ownDirs, d)
		}
	}
	if b := strings.TrimSpace(entry.BundlePath); b != "" {
		addDir(b)
	}
	if exe := strings.TrimSpace(entry.BinaryPath); exe != "" {
		if b := extractAppBundlePath(exe); b != "" {
			addDir(b)
		} else {
			addDir(pathDirSlash(exe))
		}
	}
	for _, p := range entry.Processes {
		if !p.IsRoot {
			continue
		}
		if b := strings.TrimSpace(p.BundlePath); b != "" {
			addDir(b)
		}
		if exe := strings.TrimSpace(p.ExePath); exe != "" {
			if b := extractAppBundlePath(exe); b != "" {
				addDir(b)
			} else {
				addDir(pathDirSlash(exe))
			}
		}
	}
	return ownDirs
}

// isAntigravityOwnProcess reports whether p belongs to Antigravity itself
// (root process, language_server, Antigravity-named helper, or process inside
// Antigravity's own .app bundle / install directory) rather than an unrelated
// third-party program (such as a browser) launched from its built-in terminal.
func isAntigravityOwnProcess(p ProgramLiveProcess, ownDirs []string, goos string) bool {
	if p.IsRoot || isLanguageServerProc(p) || isAntigravityNamedExe(p.ExePath, goos) {
		return true
	}
	for _, dir := range ownDirs {
		if pathWithinDir(p.ExePath, dir, goos) || pathWithinDir(p.BundlePath, dir, goos) {
			return true
		}
	}
	return false
}

func buildAntigravityTargets(entry ProgramLiveEntry, ownerID, goos string) ([]restartTargetProc, []restartTargetProc, AppRelaunchSpec, bool) {
	if len(entry.Processes) == 0 {
		return nil, nil, AppRelaunchSpec{}, false
	}
	ownDirs := collectAntigravityOwnDirs(entry, goos)
	var signalTargets []restartTargetProc
	var waitTargets []restartTargetProc
	hasLangSrv := false
	relaunch := AppRelaunchSpec{
		ProgramID:  restartProgramAntigravity,
		ExePath:    strings.TrimSpace(entry.BinaryPath),
		BundlePath: strings.TrimSpace(entry.BundlePath),
	}

	for _, p := range entry.Processes {
		if !isAntigravityOwnProcess(p, ownDirs, goos) {
			continue
		}
		isLS := isLanguageServerProc(p)
		if isLS {
			hasLangSrv = true
		}
		t := restartTargetProc{
			PID:               p.PID,
			ParentPID:         p.ParentPID,
			OwnerID:           ownerID,
			StartTimeUnixNano: p.StartTimeUnixNano,
			ExePath:           p.ExePath,
			BundlePath:        p.BundlePath,
			IsRoot:            p.IsRoot,
			IsLanguageServer:  isLS,
		}
		waitTargets = append(waitTargets, t)
		if p.IsRoot {
			signalTargets = append(signalTargets, t)
			if strings.TrimSpace(p.BundlePath) != "" {
				relaunch.BundlePath = strings.TrimSpace(p.BundlePath)
			}
			if strings.TrimSpace(p.ExePath) != "" {
				relaunch.ExePath = strings.TrimSpace(p.ExePath)
			}
		}
	}
	if len(signalTargets) == 0 {
		for _, t := range waitTargets {
			if !t.IsLanguageServer {
				signalTargets = append(signalTargets, t)
			}
		}
	}
	if len(signalTargets) == 0 {
		signalTargets = append(signalTargets, waitTargets...)
	}
	sortRestartTargets(signalTargets)
	sortRestartTargets(waitTargets)
	return signalTargets, waitTargets, relaunch, hasLangSrv
}

func sortRestartTargets(targets []restartTargetProc) {
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].IsRoot != targets[j].IsRoot {
			return targets[i].IsRoot
		}
		return targets[i].PID < targets[j].PID
	})
}

// prepareProgramRestart builds a verified, single-use server-side restart plan.
func (c *programsRestartController) prepare(
	ctx context.Context,
	programID string,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
	cells []ProgramLiveCell,
	cellsReadable bool,
) ProgramRestartPlan {
	cp := getProgramsRestartCopy()
	env = fillRestartEnvDefaults(env, scanner)

	normID := normalizeRestartProgramID(programID)
	if normID == "" {
		return ProgramRestartPlan{
			OK:        false,
			Code:      "not_supported",
			Summary:   cp.NotSupported,
			ProgramID: strings.TrimSpace(programID),
		}
	}

	// Restart #6: Refuse when running as administrator / elevated.
	if env.IsElevated != nil && env.IsElevated() {
		return ProgramRestartPlan{
			OK:          false,
			Code:        "elevated_not_allowed",
			Summary:     fmt.Sprintf(cp.ElevatedNotAllowed, "Antigravity"),
			ProgramID:   normID,
			ProgramName: "Antigravity",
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
		return ProgramRestartPlan{
			OK:        false,
			Code:      "not_supported",
			Summary:   cp.NotSupported,
			ProgramID: normID,
		}
	}

	// Rule 4: NOTHING IS RESTARTED WHILE ITS CELLS CAN'T BE NAMED!
	if !checkProgramCellsNamed(snap.CellsReadable, entry) {
		return ProgramRestartPlan{
			OK:            false,
			Code:          "cells_unnamed",
			Summary:       cp.CellsUnnamed,
			ProgramID:     entry.ID,
			ProgramName:   entry.Name,
			AllCellsNamed: false,
		}
	}

	if !entry.Running || len(entry.Processes) == 0 {
		return ProgramRestartPlan{
			OK:            false,
			Code:          "not_running",
			Summary:       fmt.Sprintf(cp.NotRunning, entry.Name),
			ProgramID:     entry.ID,
			ProgramName:   entry.Name,
			AllCellsNamed: true,
		}
	}

	ownerID := strings.TrimSpace(env.CurrentUserID())
	if ownerID == "" {
		return ProgramRestartPlan{
			OK:          false,
			Code:        "owner_mismatch",
			Summary:     cp.SummaryOwnerMismatch,
			ProgramID:   entry.ID,
			ProgramName: entry.Name,
		}
	}

	signalTargets, waitTargets, appRelaunch, hasLangSrv := buildAntigravityTargets(*entry, ownerID, env.GOOS)
	appRelaunch.GOOS = env.GOOS
	memBytes := entry.MemoryBytes

	for _, t := range waitTargets {
		if t.PID <= 0 || t.PID == env.SelfPID || t.StartTimeUnixNano <= 0 || strings.TrimSpace(t.ExePath) == "" {
			return ProgramRestartPlan{
				OK:            false,
				Code:          "pid_start_time_mismatch",
				Summary:       cp.SummaryPIDMismatch,
				ProgramID:     entry.ID,
				ProgramName:   entry.Name,
				AllCellsNamed: true,
			}
		}
	}

	var userProcs []ProcSample
	if allProcs, perr := env.ListProcesses(ctx); perr == nil {
		userProcs = filterCurrentUserProcs(allProcs, ownerID)
	}

	// Restart #7: Refuse when more than one distinct Antigravity binary/bundle path is running.
	if paths := distinctAntigravityInstallPaths(waitTargets, userProcs, env.GOOS); len(paths) > 1 {
		return ProgramRestartPlan{
			OK:            false,
			Code:          "multiple_install_paths",
			Summary:       fmt.Sprintf(cp.MultipleInstallPaths, entry.Name),
			ProgramID:     entry.ID,
			ProgramName:   entry.Name,
			AllCellsNamed: true,
		}
	}

	// Restart #8: Verify the launch file/bundle exists and is launchable BEFORE closing anything.
	if env.CheckRelaunchTarget != nil {
		if err := env.CheckRelaunchTarget(appRelaunch); err != nil {
			return ProgramRestartPlan{
				OK:            false,
				Code:          "relaunch_target_missing",
				Summary:       fmt.Sprintf(cp.RelaunchTargetMissing, entry.Name),
				ProgramID:     entry.ID,
				ProgramName:   entry.Name,
				AllCellsNamed: true,
			}
		}
	}

	namedCells := make([]string, 0, len(entry.Cells))
	expectedRefs := make([]expectedCellRef, 0, len(entry.Cells))
	seenRef := make(map[string]bool)
	for _, cell := range entry.Cells {
		if cell.Busy || isLiveCellStateBusy(cell.State) {
			if n := strings.TrimSpace(cell.Name); n != "" {
				namedCells = append(namedCells, n)
				ref := expectedCellRef{
					Name:       n,
					InstanceID: strings.TrimSpace(cell.InstanceID),
					MeshID:     strings.TrimSpace(cell.MeshID),
					Harness:    entry.ID,
				}
				key := cellIdentityKey(ref.InstanceID, ref.MeshID, ref.Name)
				if !seenRef[key] {
					seenRef[key] = true
					expectedRefs = append(expectedRefs, ref)
				}
			}
		}
	}

	// Restart #4: Detect cells of OTHER programs and plain open chats running inside
	// Antigravity's built-in terminals (descendants of Antigravity's PIDs). Name and
	// count cells; disclose plain chats; refuse safely if any actual cell cannot be named.
	var terminalCells []string
	var terminalChats []string
	if env.LiveCellPIDs != nil {
		descPIDs := collectAntigravityDescendantPIDs(waitTargets, userProcs)
		descCells, descChats, hasUnnamedDesc := findDescendantOtherProgramCells(descPIDs, env.LiveCellPIDs(ctx))
		if hasUnnamedDesc {
			return ProgramRestartPlan{
				OK:            false,
				Code:          "cells_unnamed",
				Summary:       cp.CellsUnnamed,
				ProgramID:     entry.ID,
				ProgramName:   entry.Name,
				AllCellsNamed: false,
			}
		}
		terminalChats = descChats
		for _, dc := range descCells {
			ref := expectedCellRef{
				Name:       dc.CellName,
				InstanceID: strings.TrimSpace(dc.InstanceID),
				MeshID:     strings.TrimSpace(dc.MeshID),
				Harness:    normalizeLiveHarnessID(dc.Harness),
			}
			key := cellIdentityKey(ref.InstanceID, ref.MeshID, ref.Name)
			if !seenRef[key] {
				seenRef[key] = true
				namedCells = append(namedCells, dc.CellName)
				expectedRefs = append(expectedRefs, ref)
				if ref.Harness != entry.ID {
					terminalCells = append(terminalCells, dc.CellName)
				}
			}
		}
	}

	sort.Slice(expectedRefs, func(i, j int) bool {
		if expectedRefs[i].Name != expectedRefs[j].Name {
			return expectedRefs[i].Name < expectedRefs[j].Name
		}
		if expectedRefs[i].MeshID != expectedRefs[j].MeshID {
			return expectedRefs[i].MeshID < expectedRefs[j].MeshID
		}
		return expectedRefs[i].InstanceID < expectedRefs[j].InstanceID
	})
	cellsAtWork := entry.CellsAtWork + len(terminalCells)
	if cellsAtWork < len(namedCells) {
		cellsAtWork = len(namedCells)
	}

	turnStatus := restartTurnUnknown
	if env.DetectRunningTurn != nil {
		switch strings.ToLower(strings.TrimSpace(env.DetectRunningTurn(ctx, *entry, waitTargets))) {
		case restartTurnRunning:
			turnStatus = restartTurnRunning
		case restartTurnIdle:
			turnStatus = restartTurnIdle
		default:
			turnStatus = restartTurnUnknown
		}
	} else {
		turnStatus = detectRunningTurnDefault(*entry, waitTargets)
	}

	isSelfHost := false
	if env.IsSelfHost != nil {
		isSelfHost = env.IsSelfHost(ctx, *entry, waitTargets)
	} else {
		isSelfHost = detectSelfHostDefault(*entry, waitTargets)
	}

	whatHappens := cp.WhatHappensAntigravity
	howCellsBack := cp.HowCellsReturnAntigravity
	whatCouldBeLost := []string{
		cp.WhatLostAntigravityUnsavedUnk,
		cp.WhatLostAntigravityTerminals,
		cp.WhatLostAntigravityArgs,
	}
	if len(terminalCells) > 0 {
		whatCouldBeLost = append(whatCouldBeLost, fmt.Sprintf(cp.WhatLostAntigravityTerminalCells, strings.Join(terminalCells, ", ")))
	}
	if len(terminalChats) > 0 {
		whatCouldBeLost = append(whatCouldBeLost, fmt.Sprintf(cp.WhatLostAntigravityTerminalChats, strings.Join(terminalChats, ", ")))
	}
	if isSelfHost {
		whatCouldBeLost = append(whatCouldBeLost, cp.WhatLostSelfHost)
	}

	switch turnStatus {
	case restartTurnRunning:
		whatCouldBeLost = append(whatCouldBeLost, cp.WhatLostTurnRunning)
	case restartTurnUnknown:
		whatCouldBeLost = append(whatCouldBeLost, cp.WhatLostTurnUnknown)
	}

	planID, err := newRestartPlanID("rpl_")
	if err != nil {
		return ProgramRestartPlan{
			OK:          false,
			Code:        "internal_error",
			ProgramID:   entry.ID,
			ProgramName: entry.Name,
		}
	}

	now := env.Now()
	expiresAt := now.Add(env.PlanTTL)
	expectedCells := append([]string(nil), namedCells...)
	sort.Strings(expectedCells)

	c.store(storedRestartPlan{
		ID:               planID,
		Kind:             restartPlanKindGraceful,
		ProgramID:        entry.ID,
		ProgramName:      entry.Name,
		GOOS:             env.GOOS,
		OwnerID:          ownerID,
		SignalTargets:    signalTargets,
		WaitTargets:      waitTargets,
		ExpectedCells:    expectedCells,
		ExpectedCellRefs: expectedRefs,
		AppRelaunch:      appRelaunch,
		ExpiresAt:        expiresAt,
	}, now)

	return ProgramRestartPlan{
		OK:                 true,
		Code:               "ready",
		PlanID:             planID,
		ExpiresAt:          expiresAt.UTC().Format(time.RFC3339),
		ProgramID:          entry.ID,
		ProgramName:        entry.Name,
		MemoryBytes:        memBytes,
		MemoryLabel:        formatRestartMemoryLabel(memBytes),
		CellsAtWork:        cellsAtWork,
		NamedCells:         namedCells,
		TerminalCells:      terminalCells,
		TerminalChats:      terminalChats,
		AllCellsNamed:      true,
		RunningTurnStatus:  turnStatus,
		UnsavedWorkStatus:  restartUnsavedUnknown,
		IsSelfHost:         isSelfHost,
		Title:              formatRestartTitle(cp, entry.Name, memBytes, cellsAtWork),
		WhatHappens:        whatHappens,
		WhatCouldBeLost:    whatCouldBeLost,
		HowCellsComeBack:   howCellsBack,
		ConfirmLabel:       fmt.Sprintf(cp.ConfirmLabel, entry.Name),
		CancelLabel:        cp.CancelLabel,
		TargetProcessCount: len(waitTargets),
		HasLanguageServer:  hasLangSrv,
	}
}

// verifyTargetAgainstLive re-checks PID, OwnerID, StartTimeUnixNano, and ExePath right before signaling.
// Returns (alive, mismatchCode). If alive == false and mismatchCode == "", the process already exited.
func verifyTargetAgainstLive(
	liveByPID map[int]ProcSample,
	currentUID string,
	target restartTargetProc,
	goos string,
	selfPID int,
) (alive bool, mismatchCode string) {
	if target.PID <= 0 || target.PID == selfPID || target.StartTimeUnixNano <= 0 {
		return false, "pid_start_time_mismatch"
	}
	live, exists := liveByPID[target.PID]
	if !exists {
		return false, ""
	}
	wantUID := strings.TrimSpace(currentUID)
	gotUID := strings.TrimSpace(live.OwnerID)
	if wantUID == "" || gotUID == "" || !strings.EqualFold(gotUID, wantUID) {
		return false, "owner_mismatch"
	}
	if live.StartTimeUnixNano <= 0 || live.StartTimeUnixNano != target.StartTimeUnixNano {
		return false, "pid_start_time_mismatch"
	}
	wantExe := normalizePathForMatch(target.ExePath, goos)
	gotExe := normalizePathForMatch(live.ExePath, goos)
	if wantExe == "" || gotExe == "" || gotExe != wantExe {
		return false, "pid_start_time_mismatch"
	}
	return true, ""
}

func indexLiveProcsByPID(procs []ProcSample) map[int]ProcSample {
	m := make(map[int]ProcSample, len(procs))
	for _, p := range procs {
		if p.PID > 0 {
			m[p.PID] = p
		}
	}
	return m
}

func remainingMatchingTargets(
	procs []ProcSample,
	currentUID string,
	waitTargets []restartTargetProc,
	goos string,
) []restartTargetProc {
	liveByPID := indexLiveProcsByPID(procs)
	var rem []restartTargetProc
	for _, t := range waitTargets {
		live, ok := liveByPID[t.PID]
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(live.OwnerID), strings.TrimSpace(currentUID)) {
			continue
		}
		if live.StartTimeUnixNano != t.StartTimeUnixNano {
			continue
		}
		if normalizePathForMatch(live.ExePath, goos) != normalizePathForMatch(t.ExePath, goos) {
			continue
		}
		rem = append(rem, t)
	}
	return rem
}

func waitForTargetsExit(
	ctx context.Context,
	env ProgramsRestartEnv,
	currentUID string,
	waitTargets []restartTargetProc,
	goos string,
	timeout time.Duration,
) []restartTargetProc {
	deadline := env.Now().Add(timeout)
	for {
		procs, err := env.ListProcesses(ctx)
		if err != nil {
			return waitTargets
		}
		rem := remainingMatchingTargets(procs, currentUID, waitTargets, goos)
		if len(rem) == 0 {
			return nil
		}
		if !env.Now().Before(deadline) || ctx.Err() != nil {
			return rem
		}
		env.Sleep(ctx, env.PollInterval)
	}
}

func relaunchPlanTargets(ctx context.Context, env ProgramsRestartEnv, plan storedRestartPlan) (string, []string, error) {
	if plan.ProgramID == restartProgramAntigravity {
		spec := plan.AppRelaunch
		if spec.GOOS == "" {
			spec.GOOS = plan.GOOS
		}
		if env.Environ != nil {
			spec.Env = scrubA4SXEnv(env.Environ())
		} else {
			spec.Env = scrubA4SXEnv(os.Environ())
		}
		if err := env.RelaunchApp(ctx, spec); err != nil {
			return "", nil, err
		}
		if spec.GOOS == "darwin" && strings.TrimSpace(spec.BundlePath) != "" {
			return spec.BundlePath, nil, nil
		}
		return spec.ExePath, nil, nil
	}

	var resumed []string
	var lastPath string
	for _, spec := range plan.ClaudeRelaunch {
		if err := env.RelaunchClaude(ctx, spec); err != nil {
			return lastPath, resumed, err
		}
		lastPath = spec.BinaryPath
		resumed = append(resumed, spec.SessionID)
	}
	return lastPath, resumed, nil
}

func buildStoppedProcMap(targets []restartTargetProc) map[int]int64 {
	m := make(map[int]int64, len(targets))
	for _, t := range targets {
		if t.PID > 0 {
			m[t.PID] = t.StartTimeUnixNano
		}
	}
	return m
}

// findNewProgramProcess checks whether at least one current-user process for
// programID is alive whose (PID, StartTimeUnixNano) is strictly newer than any
// previously stopped process in stoppedMap.
func findNewProgramProcess(
	ctx context.Context,
	scanner *ProgramsLiveScanner,
	programID string,
	stoppedMap map[int]int64,
	cells []ProgramLiveCell,
	cellsReadable bool,
) (alive bool, pid int) {
	if scanner == nil {
		return false, 0
	}
	snap := scanner.Scan(ctx, cells, cellsReadable)
	for _, entry := range snap.Programs {
		if entry.ID != programID || !entry.Running {
			continue
		}
		for _, p := range entry.Processes {
			if p.PID <= 0 {
				continue
			}
			oldStart, wasOld := stoppedMap[p.PID]
			if !wasOld || (p.StartTimeUnixNano > 0 && p.StartTimeUnixNano != oldStart) {
				return true, p.PID
			}
		}
	}
	return false, 0
}

func partitionRecoveredCellsByRef(expected []expectedCellRef, liveCells []ProgramLiveCell, cellsReadable bool, programID string) (restored, missing []string) {
	if len(expected) == 0 {
		return nil, nil
	}
	if !cellsReadable {
		return nil, expectedCellDisplayNames(expected)
	}
	for _, ref := range expected {
		if isCellRefActiveInLiveCells(liveCells, programID, ref) {
			restored = append(restored, ref.Name)
		} else {
			missing = append(missing, ref.Name)
		}
	}
	return restored, missing
}

// verifyRestartRecovery polls fresh processes and fresh cells after relaunch to
// confirm BOTH that a new process is alive AND which expected cells came back
// versus which did not.
func verifyRestartRecovery(
	ctx context.Context,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
	plan storedRestartPlan,
	stoppedMap map[int]int64,
	expectedRefs []expectedCellRef,
	fallbackCells []ProgramLiveCell,
	fallbackReadable bool,
) (newAlive bool, newPID int, restored []string, missing []string) {
	deadline := env.Now().Add(env.VerifyRestartTimeout)
	for {
		curCells, curReadable := fallbackCells, fallbackReadable
		if env.ReadCells != nil {
			curCells, curReadable = env.ReadCells(ctx)
		}
		newAlive, newPID = findNewProgramProcess(ctx, scanner, plan.ProgramID, stoppedMap, curCells, curReadable)
		restored, missing = partitionRecoveredCellsByRef(expectedRefs, curCells, curReadable, plan.ProgramID)
		if newAlive && len(missing) == 0 {
			return newAlive, newPID, restored, nil
		}
		if !env.Now().Before(deadline) || ctx.Err() != nil {
			return newAlive, newPID, restored, missing
		}
		env.Sleep(ctx, env.VerifyPollInterval)
	}
}

func formatRestartRecoveryOutcome(
	cp programsRestartCopy,
	plan storedRestartPlan,
	successCode string,
	successSummary string,
	newAlive bool,
	newPID int,
	expected []string,
	restored []string,
	missing []string,
	relaunchedPath string,
	resumedSessions []string,
	signaledPIDs []int,
	killedPIDs []int,
) ProgramRestartResult {
	base := ProgramRestartResult{
		ProgramID:            plan.ProgramID,
		ProgramName:          plan.ProgramName,
		RelaunchedPath:       relaunchedPath,
		ResumedSessions:      resumedSessions,
		GracefulSignaledPIDs: signaledPIDs,
		ForceKilledPIDs:      killedPIDs,
		NewProcessAlive:      newAlive,
		NewProcessPID:        newPID,
		ExpectedCells:        expected,
		RestoredCells:        restored,
		MissingCells:         missing,
	}
	if !newAlive {
		base.OK = false
		base.Code = "restart_incomplete"
		base.Summary = fmt.Sprintf(cp.SummaryRestartNoProcess, plan.ProgramName, plan.ProgramName)
		return base
	}
	if len(missing) > 0 {
		base.OK = false
		base.Code = "partial_recovery"
		if len(restored) > 0 {
			base.Summary = fmt.Sprintf(cp.SummaryRestartPartialCells, plan.ProgramName, strings.Join(restored, ", "), strings.Join(missing, ", "))
		} else {
			base.Summary = fmt.Sprintf(cp.SummaryRestartNoCellsBack, plan.ProgramName, strings.Join(missing, ", "))
		}
		return base
	}
	base.OK = true
	base.Code = successCode
	base.Summary = successSummary
	return base
}

func writeRestartJournalStage(path string, plan storedRestartPlan, stage string, startedAt, now time.Time) {
	p := strings.TrimSpace(path)
	if p == "" {
		return
	}
	if startedAt.IsZero() {
		startedAt = now
	}
	_ = writeProgramRestartJournal(p, ProgramRestartJournalEntry{
		Version:     1,
		ProgramID:   plan.ProgramID,
		ProgramName: plan.ProgramName,
		GOOS:        plan.GOOS,
		ExePath:     strings.TrimSpace(plan.AppRelaunch.ExePath),
		BundlePath:  strings.TrimSpace(plan.AppRelaunch.BundlePath),
		Stage:       stage,
		StartedAt:   startedAt.UTC().Format(time.RFC3339),
		UpdatedAt:   now.UTC().Format(time.RFC3339),
	})
}

// execute runs GRACEFUL close ONLY after verifying single-use PlanID, fresh cells
// named, owner, PID, StartTimeUnixNano, ExePath, elevation, single install path,
// and launch target existence. Never calls ForceEndProc!
func (c *programsRestartController) execute(
	ctx context.Context,
	planID string,
	confirmed bool,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
	cells []ProgramLiveCell,
	cellsReadable bool,
) ProgramRestartResult {
	cp := getProgramsRestartCopy()
	env = fillRestartEnvDefaults(env, scanner)

	if !confirmed {
		return ProgramRestartResult{
			OK:      false,
			Code:    "not_confirmed",
			Summary: cp.SummaryNotConfirmed,
		}
	}

	now := env.Now()
	plan, ok := c.take(strings.TrimSpace(planID), restartPlanKindGraceful, now)
	if !ok {
		return ProgramRestartResult{
			OK:      false,
			Code:    "invalid_plan",
			Summary: cp.SummaryPlanInvalid,
		}
	}

	// Restart #6: Refuse when running as administrator / elevated.
	if env.IsElevated != nil && env.IsElevated() {
		return ProgramRestartResult{
			OK:          false,
			Code:        "elevated_not_allowed",
			Summary:     fmt.Sprintf(cp.ElevatedNotAllowed, plan.ProgramName),
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	// Use the freshly-read cells passed by ExecuteProgramRestart (read right before
	// creating this fresh context, so the fresh context deadline is preserved).
	freshCells, freshReadable := cells, cellsReadable

	// Rule 4 re-check right before signaling.
	if !checkLiveCellsNamedForProgram(freshCells, freshReadable, plan.ProgramID) {
		return ProgramRestartResult{
			OK:          false,
			Code:        "cells_unnamed",
			Summary:     cp.CellsUnnamed,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	expectedRefs := activeCellRefsForProgram(freshCells, plan.ProgramID)
	if len(expectedRefs) == 0 && len(plan.ExpectedCellRefs) > 0 {
		expectedRefs = append([]expectedCellRef(nil), plan.ExpectedCellRefs...)
	}
	expectedCells := expectedCellDisplayNames(expectedRefs)

	currentUID := strings.TrimSpace(env.CurrentUserID())
	procs, err := env.ListProcesses(ctx)
	if err != nil {
		return ProgramRestartResult{
			OK:          false,
			Code:        "signal_failed",
			Summary:     fmt.Sprintf(cp.SummarySignalFailed, plan.ProgramName),
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}
	liveByPID := indexLiveProcsByPID(procs)
	userProcs := filterCurrentUserProcs(procs, currentUID)

	// Restart #4 & 0007b #5: Re-check descendant cells right before signaling.
	// Refuse if any descendant cell is unnamed OR if a new terminal cell started
	// after Question 1 that was not named in the approved plan!
	if env.LiveCellPIDs != nil {
		descPIDs := collectAntigravityDescendantPIDs(plan.WaitTargets, userProcs)
		descCells, _, hasUnnamedDesc := findDescendantOtherProgramCells(descPIDs, env.LiveCellPIDs(ctx))
		if hasUnnamedDesc {
			return ProgramRestartResult{
				OK:          false,
				Code:        "cells_unnamed",
				Summary:     cp.CellsUnnamed,
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
		var newlyStarted []string
		for _, dc := range descCells {
			cand := expectedCellRef{
				Name:       dc.CellName,
				InstanceID: strings.TrimSpace(dc.InstanceID),
				MeshID:     strings.TrimSpace(dc.MeshID),
				Harness:    normalizeLiveHarnessID(dc.Harness),
			}
			planned := false
			for _, pr := range plan.ExpectedCellRefs {
				if expectedCellRefMatches(pr, cand) {
					planned = true
					break
				}
			}
			if !planned {
				newlyStarted = append(newlyStarted, dc.CellName)
			}
		}
		if len(newlyStarted) > 0 {
			sort.Strings(newlyStarted)
			return ProgramRestartResult{
				OK:          false,
				Code:        "cells_changed_meanwhile",
				Summary:     fmt.Sprintf(cp.SummaryCellsChangedMeanwhile, strings.Join(newlyStarted, ", ")),
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
	}

	// Restart #7: Refuse before signaling if a second Antigravity install path appeared.
	if paths := distinctAntigravityInstallPaths(plan.WaitTargets, userProcs, plan.GOOS); len(paths) > 1 {
		return ProgramRestartResult{
			OK:          false,
			Code:        "multiple_install_paths",
			Summary:     fmt.Sprintf(cp.MultipleInstallPaths, plan.ProgramName),
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	// Restart #8: Re-verify the launch file/bundle exists BEFORE closing anything.
	if env.CheckRelaunchTarget != nil {
		if err := env.CheckRelaunchTarget(plan.AppRelaunch); err != nil {
			return ProgramRestartResult{
				OK:          false,
				Code:        "relaunch_target_missing",
				Summary:     fmt.Sprintf(cp.RelaunchTargetMissing, plan.ProgramName),
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
	}

	// Rule 1: Verify EVERY signal target's PID + Owner + StartTimeUnixNano + ExePath BEFORE sending any signal.
	toSignal := make([]restartTargetProc, 0, len(plan.SignalTargets))
	for _, t := range plan.SignalTargets {
		alive, code := verifyTargetAgainstLive(liveByPID, currentUID, t, plan.GOOS, env.SelfPID)
		if code != "" {
			summary := cp.SummaryPIDMismatch
			if code == "owner_mismatch" {
				summary = cp.SummaryOwnerMismatch
			}
			return ProgramRestartResult{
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

	// Patch 0012-A: Supersede and stop any previous background late-exit watcher
	// for this program BEFORE signaling close, so an older watcher cannot observe
	// the PIDs exiting during this Restart and open Antigravity a second time.
	c.cancelWatchesForProgram(ctx, plan.ProgramID)

	// Restart #9: Write secret-free restart journal BEFORE sending any close signal.
	startedAt := env.Now()
	plan.StartedAt = startedAt
	writeRestartJournalStage(env.JournalPath, plan, "closing", startedAt, startedAt)

	signaledPIDs := make([]int, 0, len(toSignal))
	closedAny := false
	sawNoVisibleWindow := false
	for _, t := range toSignal {
		sigErr := env.GracefulCloseApp(ctx, t)
		if isProcessGoneErr(sigErr) {
			// Restart #5: Process already exited while sending signals ("Gone = done").
			continue
		}
		if errors.Is(sigErr, errNoVisibleWindow) {
			// Fix #1: track zero visible windows reached; NEVER treat as force-end timeout!
			sawNoVisibleWindow = true
			continue
		}
		if sigErr != nil {
			if !closedAny {
				_ = removeProgramRestartJournal(env.JournalPath)
			} else {
				// 0007b #2: Some windows already received a close signal — keep watching
				// in case Antigravity finishes closing on its own and preserve the journal!
				watchPlan := plan
				watchPlan.ID = "sig_" + plan.ID
				watchPlan.OwnerID = currentUID
				watchPlan.ExpectedCells = expectedCells
				watchPlan.ExpectedCellRefs = expectedRefs
				c.startLateWatchWithMode(watchPlan, scanner, env, false)
			}
			return ProgramRestartResult{
				OK:                   false,
				Code:                 "signal_failed",
				Summary:              fmt.Sprintf(cp.SummarySignalFailed, plan.ProgramName),
				ProgramID:            plan.ProgramID,
				ProgramName:          plan.ProgramName,
				GracefulSignaledPIDs: signaledPIDs,
			}
		}
		closedAny = true
		signaledPIDs = append(signaledPIDs, t.PID)
	}

	// Fix #1: If 0 visible windows were reached across all signal targets, return a
	// distinct error and NEVER mint a ForcePlanID or prompt "End anyway"!
	if sawNoVisibleWindow && !closedAny {
		_ = removeProgramRestartJournal(env.JournalPath)
		return ProgramRestartResult{
			OK:                  false,
			Code:                "no_visible_window",
			Summary:             fmt.Sprintf(cp.SummaryNoVisibleWindow, plan.ProgramName),
			ProgramID:           plan.ProgramID,
			ProgramName:         plan.ProgramName,
			NeedsSecondQuestion: false,
		}
	}

	// Wait for FULL exit of ALL targets (including Antigravity language_server!).
	remaining := waitForTargetsExit(ctx, env, currentUID, plan.WaitTargets, plan.GOOS, env.GracefulTimeout)
	if len(remaining) > 0 {
		// Rule 3: ZERO hard kills without a second question!
		forceID, err := newRestartPlanID("fpl_")
		if err != nil {
			return ProgramRestartResult{
				OK:                   false,
				Code:                 "internal_error",
				ProgramID:            plan.ProgramID,
				ProgramName:          plan.ProgramName,
				GracefulSignaledPIDs: signaledPIDs,
			}
		}
		fNow := env.Now()
		forcePlan := storedRestartPlan{
			ID:               forceID,
			Kind:             restartPlanKindForce,
			ProgramID:        plan.ProgramID,
			ProgramName:      plan.ProgramName,
			GOOS:             plan.GOOS,
			OwnerID:          currentUID,
			SignalTargets:    remaining,
			WaitTargets:      remaining,
			ExpectedCells:    expectedCells,
			ExpectedCellRefs: expectedRefs,
			AppRelaunch:      plan.AppRelaunch,
			ClaudeRelaunch:   plan.ClaudeRelaunch,
			StartedAt:        startedAt,
			ExpiresAt:        fNow.Add(env.PlanTTL),
		}
		c.store(forcePlan, fNow)

		// Restart #3: Keep watching remaining PIDs in the background so if the user
		// finishes saving after 10 s (or even > 60 s / after Cancel), Antigravity is
		// automatically reopened or the user is clearly offered to open it again.
		c.startLateWatch(forcePlan, scanner, env)

		remPIDs := make([]int, 0, len(remaining))
		for _, r := range remaining {
			remPIDs = append(remPIDs, r.PID)
		}
		secondTitle := fmt.Sprintf(cp.SecondQuestionTitle, plan.ProgramName)
		return ProgramRestartResult{
			OK:                    false,
			Code:                  "still_running_needs_second_question",
			Summary:               secondTitle,
			ProgramID:             plan.ProgramID,
			ProgramName:           plan.ProgramName,
			NeedsSecondQuestion:   true,
			ForcePlanID:           forceID,
			SecondQuestionTitle:   secondTitle,
			SecondQuestionWarning: cp.SecondQuestionWarning,
			ForceConfirmLabel:     cp.ForceConfirmLabel,
			CancelLabel:           cp.CancelLabel,
			GracefulSignaledPIDs:  signaledPIDs,
			RemainingPIDs:         remPIDs,
		}
	}

	writeRestartJournalStage(env.JournalPath, plan, "relaunching", startedAt, env.Now())

	relaunchedPath, resumedSessions, err := relaunchPlanTargets(ctx, env, plan)
	if err != nil {
		writeRestartJournalStage(env.JournalPath, plan, "closed", startedAt, env.Now())
		return ProgramRestartResult{
			OK:                   false,
			Code:                 "relaunch_failed",
			Summary:              fmt.Sprintf(cp.SummaryRelaunchFailed, plan.ProgramName),
			ProgramID:            plan.ProgramID,
			ProgramName:          plan.ProgramName,
			GracefulSignaledPIDs: signaledPIDs,
		}
	}

	// Fix #4: Verify new process is actually alive AND cells came back!
	stoppedMap := buildStoppedProcMap(plan.WaitTargets)
	newAlive, newPID, restoredCells, missingCells := verifyRestartRecovery(
		ctx,
		scanner,
		env,
		plan,
		stoppedMap,
		expectedRefs,
		freshCells,
		freshReadable,
	)

	if newAlive {
		_ = removeProgramRestartJournal(env.JournalPath)
	} else {
		writeRestartJournalStage(env.JournalPath, plan, "closed", startedAt, env.Now())
	}

	return formatRestartRecoveryOutcome(
		cp,
		plan,
		"restarted",
		fmt.Sprintf(cp.SummaryRestarted, plan.ProgramName),
		newAlive,
		newPID,
		expectedCells,
		restoredCells,
		missingCells,
		relaunchedPath,
		resumedSessions,
		signaledPIDs,
		nil,
	)
}

// forceEnd runs hard-end ONLY after explicit second confirmation, valid single-use
// ForcePlanID, fresh cells check, and fresh PID + OwnerID + StartTimeUnixNano +
// ExePath re-verification. Coordinated via mutex with the background late watcher
// so duplicate relaunches are impossible, and if Antigravity already exited cleanly
// (even past the 60 s force-kill TTL), relaunches it instead of leaving it closed.
func (c *programsRestartController) forceEnd(
	ctx context.Context,
	forcePlanID string,
	confirmedSecondQuestion bool,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
	cells []ProgramLiveCell,
	cellsReadable bool,
) ProgramRestartResult {
	cp := getProgramsRestartCopy()
	env = fillRestartEnvDefaults(env, scanner)

	if !confirmedSecondQuestion {
		return ProgramRestartResult{
			OK:      false,
			Code:    "not_confirmed",
			Summary: cp.SummaryNotConfirmed,
		}
	}

	// Restart #6: Refuse when running as administrator / elevated.
	if env.IsElevated != nil && env.IsElevated() {
		return ProgramRestartResult{
			OK:          false,
			Code:        "elevated_not_allowed",
			Summary:     fmt.Sprintf(cp.ElevatedNotAllowed, "Antigravity"),
			ProgramID:   restartProgramAntigravity,
			ProgramName: "Antigravity",
		}
	}

	id := strings.TrimSpace(forcePlanID)
	now := env.Now()

	// Coordinate with any background late-watch goroutine under c.mu.
	c.mu.Lock()
	watch := c.watches[id]
	if watch != nil && watch.Handled {
		doneCh := watch.doneCh
		if doneCh != nil && watch.Status == "relaunching" {
			c.mu.Unlock()
			select {
			case <-doneCh:
			case <-ctx.Done():
			}
			c.mu.Lock()
		}
		status := watch.Status
		res := ProgramRestartResult{
			OK:              status == "restarted",
			Code:            status,
			Summary:         watch.Summary,
			ProgramID:       watch.ProgramID,
			ProgramName:     watch.ProgramName,
			RelaunchedPath:  watch.RelaunchedPath,
			NewProcessAlive: watch.NewProcessAlive,
			NewProcessPID:   watch.NewProcessPID,
		}
		if res.Code == "" || res.Code == "relaunching" {
			res.Code = "invalid_plan"
			res.Summary = cp.SummaryPlanInvalid
		}
		c.mu.Unlock()
		return res
	}
	plan, hasPlan := c.plans[id]
	if !hasPlan || plan.Kind != restartPlanKindForce {
		c.mu.Unlock()
		return ProgramRestartResult{
			OK:      false,
			Code:    "invalid_plan",
			Summary: cp.SummaryPlanInvalid,
		}
	}
	expired := now.After(plan.ExpiresAt)
	delete(c.plans, id)
	wasCancelled := false
	hadWatch := false
	if !expired && watch != nil {
		// Claim ownership before releasing lock so background watcher cannot also relaunch.
		hadWatch = true
		wasCancelled = watch.Cancelled
		watch.Handled = true
		if watch.cancelFn != nil {
			watch.cancelFn()
		}
	}
	c.mu.Unlock()

	currentUID := strings.TrimSpace(env.CurrentUserID())

	// 0007b #2: If forceEnd returns early after claiming an active watch, re-arm
	// watching so Antigravity is never left closed without notice and the journal
	// is never deleted while the old process is still closing.
	rearmWatch := func(targets []restartTargetProc, notifyOnly bool) {
		if !hadWatch || len(targets) == 0 {
			return
		}
		rp := plan
		rp.OwnerID = currentUID
		rp.WaitTargets = append([]restartTargetProc(nil), targets...)
		c.startLateWatchWithMode(rp, scanner, env, wasCancelled || notifyOnly)
	}

	// Restart #3: If the 60 s force-kill TTL expired while the user kept "Save?" open,
	// we NEVER force-kill, BUT if all target PIDs already exited cleanly on their own,
	// we relaunch Antigravity instead of returning "expired" and leaving it closed!
	if expired {
		procs, perr := env.ListProcesses(ctx)
		if perr != nil || len(remainingMatchingTargets(procs, currentUID, plan.WaitTargets, plan.GOOS)) > 0 {
			// Patch 0012-A: Stop this expired force plan's watcher so it cannot
			// race with a subsequent Restart (and remove its stale journal when
			// targets are confirmed still running).
			var waitLoopCh chan struct{}
			c.mu.Lock()
			if w := c.watches[id]; w != nil {
				if !w.Handled {
					w.Handled = true
					w.Status = "expired"
					if w.cancelFn != nil {
						w.cancelFn()
					}
				}
				waitLoopCh = w.loopDoneCh
				delete(c.watches, id)
			}
			c.mu.Unlock()
			if waitLoopCh != nil {
				select {
				case <-waitLoopCh:
				case <-ctx.Done():
				}
			}
			if perr == nil {
				_ = removeProgramRestartJournal(env.JournalPath)
			}
			return ProgramRestartResult{
				OK:      false,
				Code:    "invalid_plan",
				Summary: cp.SummaryPlanInvalid,
			}
		}
		// All original target PIDs are gone! Claim watch atomically to guarantee no duplicate relaunch.
		c.mu.Lock()
		if w := c.watches[id]; w != nil {
			if w.Handled {
				doneCh := w.doneCh
				if doneCh != nil && w.Status == "relaunching" {
					c.mu.Unlock()
					select {
					case <-doneCh:
					case <-ctx.Done():
					}
					c.mu.Lock()
				}
				res := ProgramRestartResult{
					OK:              w.Status == "restarted",
					Code:            w.Status,
					Summary:         w.Summary,
					ProgramID:       w.ProgramID,
					ProgramName:     w.ProgramName,
					RelaunchedPath:  w.RelaunchedPath,
					NewProcessAlive: w.NewProcessAlive,
					NewProcessPID:   w.NewProcessPID,
				}
				c.mu.Unlock()
				return res
			}
			w.Handled = true
			if w.cancelFn != nil {
				w.cancelFn()
			}
		}
		c.mu.Unlock()

		stoppedMap := buildStoppedProcMap(plan.WaitTargets)
		if alreadyAlive, alreadyPID := findNewProgramProcess(ctx, scanner, plan.ProgramID, stoppedMap, cells, cellsReadable); alreadyAlive {
			_ = removeProgramRestartJournal(env.JournalPath)
			return ProgramRestartResult{
				OK:              true,
				Code:            "restarted",
				Summary:         fmt.Sprintf(cp.SummaryRestartedLate, plan.ProgramName),
				ProgramID:       plan.ProgramID,
				ProgramName:     plan.ProgramName,
				NewProcessAlive: true,
				NewProcessPID:   alreadyPID,
			}
		}

		if env.CheckRelaunchTarget != nil {
			if err := env.CheckRelaunchTarget(plan.AppRelaunch); err != nil {
				writeRestartJournalStage(env.JournalPath, plan, "closed", plan.StartedAt, env.Now())
				return ProgramRestartResult{
					OK:          false,
					Code:        "relaunch_target_missing",
					Summary:     fmt.Sprintf(cp.RelaunchTargetMissing, plan.ProgramName),
					ProgramID:   plan.ProgramID,
					ProgramName: plan.ProgramName,
				}
			}
		}

		writeRestartJournalStage(env.JournalPath, plan, "relaunching", plan.StartedAt, env.Now())
		relaunchedPath, resumedSessions, err := relaunchPlanTargets(ctx, env, plan)
		if err != nil {
			writeRestartJournalStage(env.JournalPath, plan, "closed", plan.StartedAt, env.Now())
			return ProgramRestartResult{
				OK:          false,
				Code:        "relaunch_failed",
				Summary:     fmt.Sprintf(cp.SummaryRelaunchFailed, plan.ProgramName),
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
		newAlive, newPID, restoredCells, missingCells := verifyRestartRecovery(
			ctx,
			scanner,
			env,
			plan,
			stoppedMap,
			plan.ExpectedCellRefs,
			cells,
			cellsReadable,
		)
		if newAlive {
			_ = removeProgramRestartJournal(env.JournalPath)
		} else {
			writeRestartJournalStage(env.JournalPath, plan, "closed", plan.StartedAt, env.Now())
		}
		return formatRestartRecoveryOutcome(
			cp,
			plan,
			"restarted",
			fmt.Sprintf(cp.SummaryRestartedLate, plan.ProgramName),
			newAlive,
			newPID,
			plan.ExpectedCells,
			restoredCells,
			missingCells,
			relaunchedPath,
			resumedSessions,
			nil,
			nil,
		)
	}

	// Use the freshly-read cells passed by ForceEndProgramRestart (read right before
	// creating this fresh context, so the fresh context deadline is preserved).
	freshCells, freshReadable := cells, cellsReadable

	// Rule 4 re-check right before hard-end.
	if !checkLiveCellsNamedForProgram(freshCells, freshReadable, plan.ProgramID) {
		rearmWatch(plan.WaitTargets, true)
		return ProgramRestartResult{
			OK:          false,
			Code:        "cells_unnamed",
			Summary:     cp.CellsUnnamed,
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}

	expectedRefs := activeCellRefsForProgram(freshCells, plan.ProgramID)
	if len(expectedRefs) == 0 && len(plan.ExpectedCellRefs) > 0 {
		expectedRefs = append([]expectedCellRef(nil), plan.ExpectedCellRefs...)
	}
	expectedCells := expectedCellDisplayNames(expectedRefs)

	procs, err := env.ListProcesses(ctx)
	if err != nil {
		rearmWatch(plan.WaitTargets, false)
		return ProgramRestartResult{
			OK:          false,
			Code:        "force_failed",
			Summary:     fmt.Sprintf(cp.SummaryForceFailed, plan.ProgramName),
			ProgramID:   plan.ProgramID,
			ProgramName: plan.ProgramName,
		}
	}
	liveByPID := indexLiveProcsByPID(procs)

	// Rule 1 re-check right before hard-end: refuse if ANY target's PID was reused or owner changed.
	toKill := make([]restartTargetProc, 0, len(plan.WaitTargets))
	for _, t := range plan.WaitTargets {
		alive, code := verifyTargetAgainstLive(liveByPID, currentUID, t, plan.GOOS, env.SelfPID)
		if code != "" {
			rearmWatch(plan.WaitTargets, true)
			summary := cp.SummaryPIDMismatch
			if code == "owner_mismatch" {
				summary = cp.SummaryOwnerMismatch
			}
			return ProgramRestartResult{
				OK:          false,
				Code:        code,
				Summary:     summary,
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
		if alive {
			toKill = append(toKill, t)
		}
	}

	// Restart #8: If targets are still running, verify launch target exists before force-killing.
	if len(toKill) > 0 && env.CheckRelaunchTarget != nil {
		if err := env.CheckRelaunchTarget(plan.AppRelaunch); err != nil {
			rearmWatch(plan.WaitTargets, true)
			return ProgramRestartResult{
				OK:          false,
				Code:        "relaunch_target_missing",
				Summary:     fmt.Sprintf(cp.RelaunchTargetMissing, plan.ProgramName),
				ProgramID:   plan.ProgramID,
				ProgramName: plan.ProgramName,
			}
		}
	}

	killedPIDs := make([]int, 0, len(toKill))
	for _, t := range toKill {
		if err := env.ForceEndProc(ctx, t); err != nil {
			// Restart #5: Process already exited right before kill ("Gone = done").
			if isProcessGoneErr(err) {
				continue
			}
			rearmWatch(plan.WaitTargets, false)
			return ProgramRestartResult{
				OK:              false,
				Code:            "force_failed",
				Summary:         fmt.Sprintf(cp.SummaryForceFailed, plan.ProgramName),
				ProgramID:       plan.ProgramID,
				ProgramName:     plan.ProgramName,
				ForceKilledPIDs: killedPIDs,
			}
		}
		killedPIDs = append(killedPIDs, t.PID)
	}

	remaining := waitForTargetsExit(ctx, env, currentUID, plan.WaitTargets, plan.GOOS, env.ForceTimeout)
	if len(remaining) > 0 {
		rearmWatch(remaining, false)
		remPIDs := make([]int, 0, len(remaining))
		for _, r := range remaining {
			remPIDs = append(remPIDs, r.PID)
		}
		return ProgramRestartResult{
			OK:              false,
			Code:            "still_running",
			Summary:         fmt.Sprintf(cp.SummaryStillRunningAfterForce, plan.ProgramName),
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			ForceKilledPIDs: killedPIDs,
			RemainingPIDs:   remPIDs,
		}
	}

	writeRestartJournalStage(env.JournalPath, plan, "relaunching", plan.StartedAt, env.Now())

	relaunchedPath, resumedSessions, err := relaunchPlanTargets(ctx, env, plan)
	if err != nil {
		writeRestartJournalStage(env.JournalPath, plan, "closed", plan.StartedAt, env.Now())
		return ProgramRestartResult{
			OK:              false,
			Code:            "relaunch_failed",
			Summary:         fmt.Sprintf(cp.SummaryRelaunchFailed, plan.ProgramName),
			ProgramID:       plan.ProgramID,
			ProgramName:     plan.ProgramName,
			ForceKilledPIDs: killedPIDs,
		}
	}

	// Fix #4: Verify new process is actually alive AND cells came back!
	stoppedMap := buildStoppedProcMap(plan.WaitTargets)
	newAlive, newPID, restoredCells, missingCells := verifyRestartRecovery(
		ctx,
		scanner,
		env,
		plan,
		stoppedMap,
		expectedRefs,
		freshCells,
		freshReadable,
	)

	if newAlive {
		_ = removeProgramRestartJournal(env.JournalPath)
	} else {
		writeRestartJournalStage(env.JournalPath, plan, "closed", plan.StartedAt, env.Now())
	}

	return formatRestartRecoveryOutcome(
		cp,
		plan,
		"restarted_after_force",
		fmt.Sprintf(cp.SummaryRestartedAfterForce, plan.ProgramName),
		newAlive,
		newPID,
		expectedCells,
		restoredCells,
		missingCells,
		relaunchedPath,
		resumedSessions,
		nil,
		killedPIDs,
	)
}

// cancelWatchesForProgram marks every existing watcher for programID as
// superseded, cancels its context, removes it from c.watches, and waits for its
// goroutine to exit (bounded by ctx) so it can never race with a fresh Restart.
func (c *programsRestartController) cancelWatchesForProgram(ctx context.Context, programID string) {
	var toWait []chan struct{}
	c.mu.Lock()
	for id, w := range c.watches {
		if w.ProgramID != programID {
			continue
		}
		if !w.Handled {
			w.Handled = true
			w.Status = "superseded"
			if w.cancelFn != nil {
				w.cancelFn()
			}
		} else if w.Status == "relaunching" && w.doneCh != nil {
			toWait = append(toWait, w.doneCh)
		}
		if w.loopDoneCh != nil {
			toWait = append(toWait, w.loopDoneCh)
		}
		delete(c.watches, id)
		delete(c.plans, id)
	}
	if c.lastCompleted != nil && c.lastCompleted.ProgramID == programID {
		c.lastCompleted = nil
	}
	c.mu.Unlock()

	for _, ch := range toWait {
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
}

func (c *programsRestartController) startLateWatch(
	plan storedRestartPlan,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
) {
	c.startLateWatchWithMode(plan, scanner, env, false)
}

func (c *programsRestartController) startLateWatchWithMode(
	plan storedRestartPlan,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
	cancelled bool,
) {
	if env.LateWatchTimeout < 0 {
		return
	}
	watchCtx, cancel := context.WithCancel(context.Background())
	watchNow := env.WatchNow
	if watchNow == nil {
		watchNow = time.Now
	}
	w := &restartLateWatch{
		ID:               plan.ID,
		ProgramID:        plan.ProgramID,
		ProgramName:      plan.ProgramName,
		GOOS:             plan.GOOS,
		OwnerID:          plan.OwnerID,
		WaitTargets:      append([]restartTargetProc(nil), plan.WaitTargets...),
		ExpectedCells:    append([]string(nil), plan.ExpectedCells...),
		ExpectedCellRefs: append([]expectedCellRef(nil), plan.ExpectedCellRefs...),
		AppRelaunch:      plan.AppRelaunch,
		JournalPath:      env.JournalPath,
		StartedAt:        plan.StartedAt,
		WatchUntil:       watchNow().Add(env.LateWatchTimeout),
		Cancelled:        cancelled,
		Status:           "watching",
		cancelFn:         cancel,
		doneCh:           make(chan struct{}),
		loopDoneCh:       make(chan struct{}),
	}

	c.mu.Lock()
	if c.watches == nil {
		c.watches = make(map[string]*restartLateWatch)
	}
	// Cancel any older active watch for the same program.
	for oldID, oldW := range c.watches {
		if oldW.ProgramID == plan.ProgramID && !oldW.Handled {
			oldW.Handled = true
			oldW.Status = "superseded"
			if oldW.cancelFn != nil {
				oldW.cancelFn()
			}
			delete(c.watches, oldID)
		}
	}
	c.watches[plan.ID] = w
	c.mu.Unlock()

	go c.runLateWatch(watchCtx, w, scanner, env)
}

func (c *programsRestartController) runLateWatch(
	ctx context.Context,
	w *restartLateWatch,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
) {
	if w != nil && w.loopDoneCh != nil {
		defer close(w.loopDoneCh)
	}
	for {
		env.WatchSleep(ctx, env.LateWatchPollInterval)
		if ctx.Err() != nil {
			return
		}
		if c.pollLateWatchOnce(ctx, w, scanner, env) {
			return
		}
		if !env.WatchNow().Before(w.WatchUntil) {
			var expiredJournal string
			c.mu.Lock()
			if !w.Handled {
				w.Handled = true
				w.Status = "expired"
				if !w.SkipJournalWrite {
					expiredJournal = w.JournalPath
				}
				delete(c.watches, w.ID)
			}
			c.mu.Unlock()
			if expiredJournal != "" {
				_ = removeProgramRestartJournal(expiredJournal)
			}
			return
		}
	}
}

// pollLateWatchOnce checks whether all watched targets have exited cleanly and
// handles late relaunch or closed-after-cancel reporting atomically under c.mu.
func (c *programsRestartController) pollLateWatchOnce(
	ctx context.Context,
	w *restartLateWatch,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
) bool {
	if w == nil {
		return true
	}
	c.mu.Lock()
	if w.Handled {
		c.mu.Unlock()
		return true
	}
	waitTargets := append([]restartTargetProc(nil), w.WaitTargets...)
	ownerID := w.OwnerID
	goos := w.GOOS
	programID := w.ProgramID
	programName := w.ProgramName
	appRelaunch := w.AppRelaunch
	journalPath := w.JournalPath
	startedAt := w.StartedAt
	expectedRefs := append([]expectedCellRef(nil), w.ExpectedCellRefs...)
	expectedCells := append([]string(nil), w.ExpectedCells...)
	watchID := w.ID
	c.mu.Unlock()

	procs, err := env.ListProcesses(ctx)
	if err != nil {
		return false
	}
	if len(remainingMatchingTargets(procs, ownerID, waitTargets, goos)) > 0 {
		return false
	}

	// All original target PIDs exited! Claim ownership atomically.
	c.mu.Lock()
	if w.Handled {
		c.mu.Unlock()
		return true
	}
	w.Handled = true
	w.Status = "relaunching"
	wasCancelled := w.Cancelled
	skipJournalWrite := w.SkipJournalWrite
	journalPath = w.JournalPath
	delete(c.plans, watchID)
	if w.cancelFn != nil {
		w.cancelFn()
	}
	doneCh := w.doneCh
	c.mu.Unlock()
	if doneCh != nil {
		defer close(doneCh)
	}

	cp := getProgramsRestartCopy()
	plan := storedRestartPlan{
		ID:               watchID,
		ProgramID:        programID,
		ProgramName:      programName,
		GOOS:             goos,
		OwnerID:          ownerID,
		WaitTargets:      waitTargets,
		ExpectedCells:    expectedCells,
		ExpectedCellRefs: expectedRefs,
		AppRelaunch:      appRelaunch,
		StartedAt:        startedAt,
	}
	stoppedMap := buildStoppedProcMap(waitTargets)

	// 0007b #1: w.cancelFn() above cancelled the watch loop's context!
	// Always use a FRESH bounded context for post-claim process check, relaunch,
	// and comeback verification so OS ListProcesses never receives a cancelled ctx.
	postTimeout := env.VerifyRestartTimeout + 10*time.Second
	if postTimeout < 15*time.Second {
		postTimeout = 15 * time.Second
	}
	postCtx, postCancel := context.WithTimeout(context.Background(), postTimeout)
	defer postCancel()

	// Check if Antigravity was already opened manually in the meantime.
	if alreadyAlive, alreadyPID := findNewProgramProcess(postCtx, scanner, programID, stoppedMap, nil, false); alreadyAlive {
		_ = removeProgramRestartJournal(journalPath)
		c.mu.Lock()
		w.Status = "restarted"
		w.NewProcessAlive = true
		w.NewProcessPID = alreadyPID
		w.Summary = fmt.Sprintf(cp.SummaryRestartedLate, programName)
		c.lastCompleted = w
		c.mu.Unlock()
		return true
	}

	// If the user clicked Cancel and Antigravity still finished closing on its own,
	// record a clear in-memory note and offer to open it again (never leave it silently closed!).
	// Patch 0012-C: After Cancel, NEVER write closed_after_cancel back to disk so a
	// later a4sx startup never tells a false story.
	if wasCancelled {
		if !skipJournalWrite && strings.TrimSpace(journalPath) != "" {
			writeRestartJournalStage(journalPath, plan, "closed_after_cancel", startedAt, env.WatchNow())
		}
		c.mu.Lock()
		w.Status = "closed_after_cancel"
		w.Summary = fmt.Sprintf(cp.SummaryClosedAfterCancel, programName)
		c.lastCompleted = w
		c.mu.Unlock()
		return true
	}

	// Not cancelled: user asked for Restart and Antigravity closed cleanly -> relaunch!
	if env.IsElevated != nil && env.IsElevated() {
		writeRestartJournalStage(journalPath, plan, "closed", startedAt, env.WatchNow())
		c.mu.Lock()
		w.Status = "relaunch_failed"
		w.Summary = fmt.Sprintf(cp.ElevatedNotAllowed, programName)
		c.lastCompleted = w
		c.mu.Unlock()
		return true
	}
	if env.CheckRelaunchTarget != nil {
		if err := env.CheckRelaunchTarget(appRelaunch); err != nil {
			writeRestartJournalStage(journalPath, plan, "closed", startedAt, env.WatchNow())
			c.mu.Lock()
			w.Status = "relaunch_failed"
			w.Summary = fmt.Sprintf(cp.RelaunchTargetMissing, programName)
			c.lastCompleted = w
			c.mu.Unlock()
			return true
		}
	}

	writeRestartJournalStage(journalPath, plan, "relaunching", startedAt, env.WatchNow())
	relaunchedPath, _, rerr := relaunchPlanTargets(postCtx, env, plan)
	if rerr != nil {
		writeRestartJournalStage(journalPath, plan, "closed", startedAt, env.WatchNow())
		c.mu.Lock()
		w.Status = "relaunch_failed"
		w.Summary = fmt.Sprintf(cp.SummaryRelaunchFailed, programName)
		c.lastCompleted = w
		c.mu.Unlock()
		return true
	}

	newAlive, newPID, _, _ := verifyRestartRecovery(postCtx, scanner, env, plan, stoppedMap, nil, nil, false)
	if newAlive {
		_ = removeProgramRestartJournal(journalPath)
		c.mu.Lock()
		w.Status = "restarted"
		w.RelaunchedPath = relaunchedPath
		w.NewProcessAlive = true
		w.NewProcessPID = newPID
		w.Summary = fmt.Sprintf(cp.SummaryRestartedLate, programName)
		c.lastCompleted = w
		c.mu.Unlock()
		return true
	}

	writeRestartJournalStage(journalPath, plan, "closed", startedAt, env.WatchNow())
	c.mu.Lock()
	w.Status = "relaunch_failed"
	w.RelaunchedPath = relaunchedPath
	w.Summary = fmt.Sprintf(cp.SummaryRestartNoProcess, programName, programName)
	c.lastCompleted = w
	c.mu.Unlock()
	return true
}

// cancelWatch marks an active force-question watch as cancelled (removing the
// force-kill plan so no hard-end can happen) AND immediately deletes any
// restart journal from disk (Patch 0012-C) while keeping a brief in-memory-only
// watcher for the current session in case Antigravity still closes right after Cancel.
func (c *programsRestartController) cancelWatch(forcePlanID, journalPath string) ProgramRestartResult {
	cp := getProgramsRestartCopy()
	id := strings.TrimSpace(forcePlanID)
	var watchJournal string
	var programID, programName string
	hasWatch := false

	c.mu.Lock()
	delete(c.plans, id)
	w := c.watches[id]
	if w != nil {
		hasWatch = true
		watchJournal = w.JournalPath
		programID = w.ProgramID
		programName = w.ProgramName
		w.Cancelled = true
		w.SkipJournalWrite = true
		w.JournalPath = ""
	}
	c.mu.Unlock()

	if strings.TrimSpace(watchJournal) != "" {
		_ = removeProgramRestartJournal(watchJournal)
	}
	if strings.TrimSpace(journalPath) != "" && journalPath != watchJournal {
		_ = removeProgramRestartJournal(journalPath)
	}

	if !hasWatch {
		return ProgramRestartResult{
			OK:      true,
			Code:    "cancelled",
			Summary: cp.SummaryPendingDismissed,
		}
	}
	return ProgramRestartResult{
		OK:          true,
		Code:        "watching_after_cancel",
		ProgramID:   programID,
		ProgramName: programName,
		Summary:     fmt.Sprintf(cp.SummaryWatchingAfterCancel, programName),
	}
}

// getPending checks (1) any active late watch (polling once immediately so callers
// see an exit right away), (2) any completed late watch outcome, and (3) any
// crash-recovery restart journal left on disk. If Antigravity is already running,
// a stale journal is cleared cleanly.
func (c *programsRestartController) getPending(
	ctx context.Context,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
) PendingProgramRestartStatus {
	cp := getProgramsRestartCopy()
	env = fillRestartEnvDefaults(env, scanner)

	// 1. Poll any active in-memory watch immediately, and wait for any in-flight
	// late relaunch to finish recording its outcome.
	c.mu.Lock()
	var activeWatches []*restartLateWatch
	var finishingChans []chan struct{}
	for _, w := range c.watches {
		if !w.Handled {
			activeWatches = append(activeWatches, w)
		} else if w.Status == "relaunching" && w.doneCh != nil {
			finishingChans = append(finishingChans, w.doneCh)
		}
	}
	c.mu.Unlock()

	for _, w := range activeWatches {
		_ = c.pollLateWatchOnce(ctx, w, scanner, env)
	}
	for _, ch := range finishingChans {
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}

	// 2. Check for a completed watch outcome (e.g. late auto-relaunch or closed after Cancel).
	c.mu.Lock()
	lc := c.lastCompleted
	if lc != nil {
		status := lc.Status
		res := PendingProgramRestartStatus{
			OK:              true,
			Code:            status,
			ProgramID:       lc.ProgramID,
			ProgramName:     lc.ProgramName,
			Stage:           status,
			StartedAt:       lc.StartedAt.UTC().Format(time.RFC3339),
			LaunchPath:      relaunchTargetPath(lc.AppRelaunch),
			Summary:         lc.Summary,
			RelaunchedPath:  lc.RelaunchedPath,
			NewProcessAlive: lc.NewProcessAlive,
			NewProcessPID:   lc.NewProcessPID,
		}
		switch status {
		case "restarted":
			res.HasPending = false
			// Clear one-shot completion notification after reporting it.
			c.lastCompleted = nil
			c.mu.Unlock()
			return res
		case "closed_after_cancel", "relaunch_failed":
			res.HasPending = true
			res.CanReopen = true
			res.ReopenLabel = fmt.Sprintf(cp.PendingReopenLabel, lc.ProgramName)
			res.DismissLabel = cp.PendingDismissLabel
			c.mu.Unlock()
			return res
		}
	}
	for _, w := range c.watches {
		if !w.Handled {
			res := PendingProgramRestartStatus{
				OK:          true,
				HasPending:  false,
				Code:        "watching",
				ProgramID:   w.ProgramID,
				ProgramName: w.ProgramName,
				Stage:       "watching",
			}
			c.mu.Unlock()
			return res
		}
	}
	c.mu.Unlock()

	// 3. Check restart journal on disk (Restart #9: app or computer ended mid-restart).
	entry, err := readProgramRestartJournal(env.JournalPath)
	if err != nil || entry == nil {
		return PendingProgramRestartStatus{
			OK:         true,
			HasPending: false,
			Code:       "none",
		}
	}

	// Check whether Antigravity is already running now; if so, clear the journal cleanly!
	if running, _ := findNewProgramProcess(ctx, scanner, entry.ProgramID, nil, nil, false); running {
		_ = removeProgramRestartJournal(env.JournalPath)
		return PendingProgramRestartStatus{
			OK:          true,
			HasPending:  false,
			Code:        "already_running",
			ProgramID:   entry.ProgramID,
			ProgramName: entry.ProgramName,
			Summary:     fmt.Sprintf(cp.SummaryPendingAlreadyRunning, entry.ProgramName),
		}
	}

	spec := AppRelaunchSpec{
		ProgramID:  entry.ProgramID,
		GOOS:       entry.GOOS,
		ExePath:    entry.ExePath,
		BundlePath: entry.BundlePath,
	}
	if spec.GOOS == "" {
		spec.GOOS = env.GOOS
	}
	code := "interrupted"
	summary := fmt.Sprintf(cp.SummaryPendingInterrupted, entry.ProgramName)
	if entry.Stage == "closed_after_cancel" {
		code = "closed_after_cancel"
		summary = fmt.Sprintf(cp.SummaryClosedAfterCancel, entry.ProgramName)
	}
	return PendingProgramRestartStatus{
		OK:           true,
		HasPending:   true,
		Code:         code,
		ProgramID:    entry.ProgramID,
		ProgramName:  entry.ProgramName,
		Stage:        entry.Stage,
		StartedAt:    entry.StartedAt,
		LaunchPath:   relaunchTargetPath(spec),
		CanReopen:    true,
		Summary:      summary,
		ReopenLabel:  fmt.Sprintf(cp.PendingReopenLabel, entry.ProgramName),
		DismissLabel: cp.PendingDismissLabel,
	}
}

// resolvePending handles the user's explicit choice ("reopen" or "dismiss") for
// an interrupted restart journal or a closed-after-cancel watch.
func (c *programsRestartController) resolvePending(
	ctx context.Context,
	action string,
	scanner *ProgramsLiveScanner,
	env ProgramsRestartEnv,
) ProgramRestartResult {
	cp := getProgramsRestartCopy()
	env = fillRestartEnvDefaults(env, scanner)

	normAction := strings.ToLower(strings.TrimSpace(action))
	if normAction == "dismiss" {
		c.mu.Lock()
		c.lastCompleted = nil
		c.mu.Unlock()
		_ = removeProgramRestartJournal(env.JournalPath)
		return ProgramRestartResult{
			OK:      true,
			Code:    "dismissed",
			Summary: cp.SummaryPendingDismissed,
		}
	}
	if normAction != "reopen" {
		return ProgramRestartResult{
			OK:      false,
			Code:    "not_supported",
			Summary: cp.NotSupported,
		}
	}

	// Restart #6: Refuse when running as administrator / elevated.
	if env.IsElevated != nil && env.IsElevated() {
		return ProgramRestartResult{
			OK:          false,
			Code:        "elevated_not_allowed",
			Summary:     fmt.Sprintf(cp.ElevatedNotAllowed, "Antigravity"),
			ProgramID:   restartProgramAntigravity,
			ProgramName: "Antigravity",
		}
	}

	var programID, programName string
	var spec AppRelaunchSpec
	c.mu.Lock()
	if c.lastCompleted != nil && (c.lastCompleted.Status == "closed_after_cancel" || c.lastCompleted.Status == "relaunch_failed") {
		programID = c.lastCompleted.ProgramID
		programName = c.lastCompleted.ProgramName
		spec = c.lastCompleted.AppRelaunch
	}
	c.mu.Unlock()

	if programID == "" {
		entry, err := readProgramRestartJournal(env.JournalPath)
		if err != nil || entry == nil {
			return ProgramRestartResult{
				OK:      false,
				Code:    "not_found",
				Summary: cp.SummaryPlanInvalid,
			}
		}
		programID = entry.ProgramID
		programName = entry.ProgramName
		spec = AppRelaunchSpec{
			ProgramID:  entry.ProgramID,
			GOOS:       entry.GOOS,
			ExePath:    entry.ExePath,
			BundlePath: entry.BundlePath,
		}
	}
	if spec.GOOS == "" {
		spec.GOOS = env.GOOS
	}
	if programName == "" {
		programName = "Antigravity"
	}

	// If already running, clear journal & watch cleanly without double-launching.
	if running, pid := findNewProgramProcess(ctx, scanner, programID, nil, nil, false); running {
		c.mu.Lock()
		c.lastCompleted = nil
		c.mu.Unlock()
		_ = removeProgramRestartJournal(env.JournalPath)
		return ProgramRestartResult{
			OK:              true,
			Code:            "already_running",
			Summary:         fmt.Sprintf(cp.SummaryPendingAlreadyRunning, programName),
			ProgramID:       programID,
			ProgramName:     programName,
			NewProcessAlive: true,
			NewProcessPID:   pid,
		}
	}

	// Restart #8: Verify launch target exists before attempting reopen.
	if env.CheckRelaunchTarget != nil {
		if err := env.CheckRelaunchTarget(spec); err != nil {
			return ProgramRestartResult{
				OK:          false,
				Code:        "relaunch_target_missing",
				Summary:     fmt.Sprintf(cp.RelaunchTargetMissing, programName),
				ProgramID:   programID,
				ProgramName: programName,
			}
		}
	}

	plan := storedRestartPlan{
		ProgramID:   programID,
		ProgramName: programName,
		GOOS:        spec.GOOS,
		AppRelaunch: spec,
	}
	relaunchedPath, _, err := relaunchPlanTargets(ctx, env, plan)
	if err != nil {
		return ProgramRestartResult{
			OK:          false,
			Code:        "relaunch_failed",
			Summary:     fmt.Sprintf(cp.SummaryRelaunchFailed, programName),
			ProgramID:   programID,
			ProgramName: programName,
		}
	}

	newAlive, newPID, _, _ := verifyRestartRecovery(ctx, scanner, env, plan, nil, nil, nil, false)
	if !newAlive {
		return ProgramRestartResult{
			OK:             false,
			Code:           "restart_incomplete",
			Summary:        fmt.Sprintf(cp.SummaryRestartNoProcess, programName, programName),
			ProgramID:      programID,
			ProgramName:    programName,
			RelaunchedPath: relaunchedPath,
		}
	}

	c.mu.Lock()
	c.lastCompleted = nil
	c.mu.Unlock()
	_ = removeProgramRestartJournal(env.JournalPath)

	return ProgramRestartResult{
		OK:              true,
		Code:            "reopened",
		Summary:         fmt.Sprintf(cp.SummaryPendingReopened, programName),
		ProgramID:       programID,
		ProgramName:     programName,
		RelaunchedPath:  relaunchedPath,
		NewProcessAlive: true,
		NewProcessPID:   newPID,
	}
}
