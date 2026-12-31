package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	HostConfigVersion      = 1
	DefaultDirName         = "orchestrator"
	DefaultConfigName      = "host-manifest.json"
	DefaultJournalName     = "update-state.json"
	DefaultLockName        = "orchestrator.lock"
	DefaultPIDName         = "orchestrator.pid"
	DefaultWatchdogLogName = "watchdog.log"
	VerifyPrevTimeout      = 10 * time.Second
)

var (
	ErrConfigMissing = errors.New("orchestrator: config_missing")
	ErrConfigInvalid = errors.New("orchestrator: config_invalid")
	ErrLockFailed    = errors.New("orchestrator: lock_failed")
	testGuardActive  bool
)

// GuardSideEffectsForTest makes DefaultStopper panic loudly unless tests supply
// explicit ProcLookupFunc and SignalVerifiedFunc stubs (nil never means the real
// host process lookup or termination in tests). Production binaries never call it.
func GuardSideEffectsForTest() {
	testGuardActive = true
}

// PathError wraps an error with the exact filesystem path that triggered it
// (config, lock, or journal) so callers never misreport an unrelated path.
type PathError struct {
	Path string
	Err  error
}

func (e *PathError) Error() string {
	if e == nil {
		return ""
	}
	if e.Path == "" {
		return e.Err.Error()
	}
	return fmt.Sprintf("%s: %s", e.Err.Error(), e.Path)
}

func (e *PathError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ErrorPath extracts the failing path from err if it wraps a *PathError,
// otherwise returns fallback.
func ErrorPath(err error, fallback string) string {
	var pe *PathError
	if errors.As(err, &pe) && pe.Path != "" {
		return pe.Path
	}
	return fallback
}

// HostConfig is the on-disk host-manifest.json schema shared by `a4sx orchestrate`
// and the windowless `a4sx-watchdog` entry point.
type HostConfig = HostManifest

// HostTargetConfig is one managed cell/harness entry in host-manifest.json.
type HostTargetConfig = HostManifestTarget

// HostRunOptions configures a single RunHost invocation.
type HostRunOptions struct {
	ConfigPath            string
	ExplicitConfig        bool
	Once                  bool
	BaseCtx               context.Context
	Now                   func() time.Time
	TickCh                <-chan time.Time
	Probe                 HealthProbe
	Starter               Starter
	Stopper               Stopper
	StoppedCheck          func(Target) bool
	JournalStore          *JournalStore
	LocalHealthCheck      LocalHealthCheckFunc
	LockPath              string
	JournalPath           string
	MachineAutostartCheck func(installDir string) bool
	HasLiveSessionFunc    func(Target) bool
	StartHarnessFunc      func(attachDir, iid, harness string)
	StartMCPHarnessFunc   func(attachDir, iid, harnessKind, harnessDisplay string, scrubbedEnv []string)
	ProxyStateFunc        func(attachDir, iid string) cli.Obj
	ProcLookupFunc        func(pid int) *cli.ProcFacts
	SignalVerifiedFunc    func(pid int, start string) string
	OnStart               func() // invoked once after acquiring singleton lock (never on already_running)
	OnJournalWarning      func(code string)
}

// HostRunResult summarizes a completed RunHost invocation.
type HostRunResult struct {
	AlreadyRunning    bool
	AutostartDisabled bool
	RolledBack        bool
	FailedPath        string
	LockPath          string
	JournalPath       string
	Journal           *Journal
	Snapshot          SupervisorSnapshot
}

// DefaultDir returns the per-user orchestrator state directory.
func DefaultDir() string {
	return filepath.Join(cli.StateA4sx(), DefaultDirName)
}

// DefaultWatchdogLogPath returns the per-user watchdog log file path.
func DefaultWatchdogLogPath() string {
	return filepath.Join(DefaultDir(), DefaultWatchdogLogName)
}

// DefaultMachineAutostartEnabled checks whether machine-level autostart opt-in is enabled
// (macOS LaunchAgent plist on darwin; Linux systemd --user watchdog unit on linux;
// install-manifest.json Run entry or ScheduledTask on Windows).
func DefaultMachineAutostartEnabled(installDir string) bool {
	if runtime.GOOS == "darwin" {
		p, err := install.LaunchAgentPlistPath("", install.WatchdogLaunchAgentLabel)
		if err != nil || p == "" {
			return false
		}
		fi, err := os.Lstat(p)
		return err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && !isReparsePath(p)
	}
	if runtime.GOOS == "linux" {
		if install.WatchdogSystemdUnitInstalled("") {
			return true
		}
	}
	if installDir == "" {
		return false
	}
	m, err := install.ReadManifest(filepath.Join(installDir, install.ManifestFileName))
	if err != nil || m == nil {
		return false
	}
	return len(m.RegistryValues) > 0 || m.ScheduledTask != ""
}

// LoadHostConfig loads and validates host-manifest.json (returning a default empty
// config when explicit is false and the default file does not exist).
func LoadHostConfig(cfgPath string, explicit bool) (*HostConfig, error) {
	if cfgPath == "" {
		if explicit {
			return nil, &PathError{Path: "''", Err: ErrConfigInvalid}
		}
		cfgPath = filepath.Join(DefaultDir(), DefaultConfigName)
	}
	if strings.ContainsRune(cfgPath, 0) {
		return nil, &PathError{Path: cfgPath, Err: ErrSymlinkRefused}
	}
	if fi, err := os.Lstat(cfgPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cfgPath) || !fi.Mode().IsRegular() {
			return nil, &PathError{Path: cfgPath, Err: ErrSymlinkRefused}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if !explicit {
			return &HostConfig{V: HostConfigVersion}, nil
		}
		return nil, &PathError{Path: cfgPath, Err: ErrConfigMissing}
	} else {
		return nil, &PathError{Path: cfgPath, Err: ErrConfigInvalid}
	}

	raw, err := cli.ReadRegularNoFollow(cfgPath, MaxJournalBytes)
	if err != nil {
		if errors.Is(err, cli.ErrNotRegular) {
			return nil, &PathError{Path: cfgPath, Err: ErrSymlinkRefused}
		}
		return nil, &PathError{Path: cfgPath, Err: ErrConfigInvalid}
	}

	var cfg HostConfig
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&cfg); err != nil {
		return nil, &PathError{Path: cfgPath, Err: ErrConfigInvalid}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, &PathError{Path: cfgPath, Err: ErrConfigInvalid}
	}
	if cfg.V != HostConfigVersion {
		return nil, &PathError{Path: cfgPath, Err: ErrConfigInvalid}
	}
	for _, t := range cfg.Targets {
		if !ccattach.IIDRE.MatchString(t.InstanceID) {
			return nil, &PathError{Path: cfgPath, Err: ErrConfigInvalid}
		}
	}
	return &cfg, nil
}

// HostPIDRecord records the active orchestrator/watchdog process identity
// alongside orchestrator.lock so uninstall can stop it by verified PID +
// process start time without pattern-killing.
type HostPIDRecord struct {
	PID   int    `json:"pid"`
	Start string `json:"start"`
}

// ResolvePIDPath chooses the orchestrator PID metadata file path alongside lockPath.
func ResolvePIDPath(lockPath string) string {
	if lockPath != "" {
		return filepath.Join(filepath.Dir(lockPath), DefaultPIDName)
	}
	return filepath.Join(DefaultDir(), DefaultPIDName)
}

// WriteHostPIDRecord writes {pid, start} privately to pidPath.
func WriteHostPIDRecord(pidPath string, pid int, start string) error {
	if pidPath == "" || pid <= 0 || strings.TrimSpace(start) == "" {
		return ErrConfigInvalid
	}
	if strings.ContainsRune(pidPath, 0) {
		return ErrSymlinkRefused
	}
	if err := EnsurePrivateDirChain(filepath.Dir(pidPath)); err != nil {
		return err
	}
	if fi, err := os.Lstat(pidPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(pidPath) || !fi.Mode().IsRegular() {
			return ErrSymlinkRefused
		}
	}
	raw, err := json.Marshal(HostPIDRecord{PID: pid, Start: start})
	if err != nil {
		return err
	}
	return cli.WritePrivate(pidPath, raw)
}

// ReadHostPIDRecord reads and validates the {pid, start} record at pidPath
// without following symlinks/reparse points.
func ReadHostPIDRecord(pidPath string) (*HostPIDRecord, error) {
	if pidPath == "" || strings.ContainsRune(pidPath, 0) {
		return nil, ErrSymlinkRefused
	}
	raw, err := cli.ReadRegularNoFollow(pidPath, 4096)
	if err != nil {
		return nil, err
	}
	var rec HostPIDRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, ErrConfigInvalid
	}
	if rec.PID <= 0 || strings.TrimSpace(rec.Start) == "" {
		return nil, ErrConfigInvalid
	}
	return &rec, nil
}

// ResolveLockPath chooses the orchestrator singleton lock file path.
func ResolveLockPath(cfg *HostConfig, override string) string {
	if override != "" {
		return override
	}
	if cfg != nil && cfg.LockPath != "" {
		return cfg.LockPath
	}
	return filepath.Join(DefaultDir(), DefaultLockName)
}

// ResolveJournalPath chooses the orchestrator update-state journal path.
func ResolveJournalPath(cfg *HostConfig, override string) string {
	if override != "" {
		return override
	}
	if cfg != nil && cfg.JournalPath != "" {
		return cfg.JournalPath
	}
	return filepath.Join(DefaultDir(), DefaultJournalName)
}

// ResolveInstallDir chooses the native install directory whose record says what is set up (autostart, the version before
// an update): the config's, else the running copy's own (`install --dir`), else the default one.
func ResolveInstallDir(cfg *HostConfig) string {
	if cfg != nil && cfg.InstallDir != "" {
		return cfg.InstallDir
	}
	if exe, err := os.Executable(); err == nil {
		if dir := install.RunningInstallDir(exe); dir != "" {
			return dir
		}
	}
	dir, err := install.DefaultInstallDir()
	if err != nil {
		return ""
	}
	return dir
}

// isAllowedSystemSymlinkAncestor returns true only for well-known OS-managed root symlinks
// (such as macOS /var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc, or POSIX /var/run -> /run).
func isAllowedSystemSymlinkAncestor(p string) bool {
	if runtime.GOOS == "darwin" {
		switch p {
		case "/var", "/tmp", "/etc":
			return true
		}
	}
	if runtime.GOOS != "windows" && p == "/var/run" {
		return true
	}
	return false
}

// EnsurePrivateDirChain creates missing parent directories with private permissions,
// refusing symlinks, Windows reparse points, or non-directory components anywhere in the chain.
func EnsurePrivateDirChain(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	var missing []string
	var existingAnchor string
	for cur := abs; ; {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) || !fi.IsDir() {
				return ErrSymlinkRefused
			}
			existingAnchor = cur
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// Verify every existing ancestor above existingAnchor so an intermediate symlink or
	// Windows junction (e.g. <base>/evil_link/existing_sub/new_child) cannot bypass Lstat.
	for anc := filepath.Dir(existingAnchor); existingAnchor != "" && anc != filepath.Dir(anc); anc = filepath.Dir(anc) {
		if isAllowedSystemSymlinkAncestor(anc) {
			continue
		}
		fi, err := os.Lstat(anc)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(anc) || !fi.IsDir() {
			return ErrSymlinkRefused
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := pf.MkdirPrivate(missing[i]); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			fi, lerr := os.Lstat(missing[i])
			if lerr != nil {
				return lerr
			}
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(missing[i]) || !fi.IsDir() {
				return ErrSymlinkRefused
			}
		}
	}
	return nil
}

// AcquireLock acquires the non-blocking singleton orchestrator lock.
func AcquireLock(lockPath string) (*cli.FileLock, bool, error) {
	if lockPath == "" || strings.ContainsRune(lockPath, 0) {
		return nil, false, &PathError{Path: lockPath, Err: ErrSymlinkRefused}
	}
	if err := EnsurePrivateDirChain(filepath.Dir(lockPath)); err != nil {
		return nil, false, &PathError{Path: lockPath, Err: ErrSymlinkRefused}
	}
	if fi, err := os.Lstat(lockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(lockPath) || !fi.Mode().IsRegular() {
			return nil, false, &PathError{Path: lockPath, Err: ErrSymlinkRefused}
		}
	}
	lock, err := cli.TryLock(lockPath)
	if err != nil {
		if errors.Is(err, pf.ErrLocked) {
			return nil, true, nil
		}
		return nil, false, &PathError{Path: lockPath, Err: ErrLockFailed}
	}
	return lock, false, nil
}

// ProbeLocked returns true if the orchestrator lock file is currently held by another process.
func ProbeLocked(lockPath string) bool {
	if lockPath == "" {
		return false
	}
	fi, err := os.Lstat(lockPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparsePath(lockPath) || !fi.Mode().IsRegular() {
		return false
	}
	lock, err := cli.TryLock(lockPath)
	if err != nil {
		return errors.Is(err, pf.ErrLocked)
	}
	lock.Unlock()
	return false
}

// BuildJournalStore constructs a JournalStore with default previous-binary verification.
func BuildJournalStore(installDir string, opts HostRunOptions) *JournalStore {
	if opts.JournalStore != nil {
		return opts.JournalStore
	}
	return &JournalStore{
		Now:        opts.Now,
		InstallDir: installDir,
		VerifyPrev: func(prevExe, prevVersion string) error {
			if strings.TrimSpace(prevVersion) == "" {
				return ErrInvalidJournal
			}
			ctx, cancel := context.WithTimeout(context.Background(), VerifyPrevTimeout)
			defer cancel()
			return update.DefaultSelfCheckVersion(ctx, prevExe, prevVersion)
		},
	}
}

// DefaultStarter starts a target's proxy/harness via opts.StartHarnessFunc (or
// opts.StartMCPHarnessFunc for durable mcp-attach targets).
//
// Per T7 Option A (Spec v0.12.37 §41.I.3):
//   - Push-attached targets (agy-attach, claude-attach, codex-attach, grok-attach) re-verify
//     a live host session under attach.lock right before every respawn (C5: no ghost presence).
//   - Durable mcp-attach targets (claude-desktop, codex-desktop, cursor, or pull-mode
//     codex-cli/grok-build) do not require a live host session, respect the `stopped` sentinel,
//     and launch with `--harness-kind mcp-attach --harness <display>` and scrubbed env
//     (`agyattach.ScrubProxyEnv`), matching cdplugin conventions.
func DefaultStarter(_ context.Context, target Target, opts HostRunOptions) error {
	if !ccattach.IIDRE.MatchString(target.InstanceID) {
		return ErrNoStarter
	}
	stoppedCheck := opts.StoppedCheck
	if stoppedCheck == nil {
		stoppedCheck = IsTargetStopped
	}
	if stoppedCheck(target) {
		return ErrStartSkipped
	}

	h, ok := NormalizeBoundHarness(target.Harness)
	if !ok {
		return ErrStartSkipped
	}
	pk, ok := ResolveBoundProxyKind(h, target.ProxyKind)
	if !ok {
		return ErrStartSkipped
	}

	if isSessionAttachedProxyKind(pk) {
		hasLive := opts.HasLiveSessionFunc
		if hasLive == nil {
			hasLive = HasLiveSessionForTarget
		}
		if !hasLive(target) {
			return ErrStartSkipped
		}
		if opts.StartHarnessFunc == nil {
			return ErrNoStarter
		}
		opts.StartHarnessFunc(target.AttachDir, target.InstanceID, h)
		return nil
	}

	if pk == cli.MCPAttachHarness {
		scrubbedEnv := agyattach.ScrubProxyEnv(os.Environ())
		if opts.StartMCPHarnessFunc != nil {
			opts.StartMCPHarnessFunc(target.AttachDir, target.InstanceID, cli.MCPAttachHarness, h, scrubbedEnv)
			return nil
		}
		if opts.StartHarnessFunc == nil {
			return ErrNoStarter
		}
		opts.StartHarnessFunc(target.AttachDir, target.InstanceID, h)
		return nil
	}

	return ErrStartSkipped
}

// DefaultStopper stops a target's verified proxy process using opts hooks (or cli defaults).
func DefaultStopper(_ context.Context, target Target, opts HostRunOptions) error {
	if !ccattach.IIDRE.MatchString(target.InstanceID) {
		return nil
	}
	stateFn := opts.ProxyStateFunc
	if stateFn == nil {
		stateFn = defaultProxyState
	}
	procFn := opts.ProcLookupFunc
	if procFn == nil {
		if testGuardActive {
			panic("orchestrator test guard: real cli.Proc blocked; pass ProcLookupFunc stub (nil never means the real one in tests)")
		}
		procFn = cli.Proc
	}
	sigFn := opts.SignalVerifiedFunc
	if sigFn == nil {
		if testGuardActive {
			panic("orchestrator test guard: real cli.SignalVerified blocked; pass SignalVerifiedFunc stub (nil never means the real one in tests)")
		}
		sigFn = cli.SignalVerified
	}
	st := stateFn(target.AttachDir, target.InstanceID)
	if st == nil {
		return nil
	}
	pid, ok := ObjInt(st, "pid")
	start := cli.GetStr(st, "proc_start")
	if !ok || pid <= 0 || start == "" {
		return nil
	}
	p := procFn(pid)
	if p == nil || !p.Mine || p.Start != start {
		return nil
	}
	if sigErr := sigFn(pid, start); sigErr != "" {
		return errors.New(sigErr)
	}
	return nil
}

const maxDurationSec = math.MaxInt64 / int64(time.Second)

// secondsToDuration converts a whole number of seconds into a time.Duration
// without int64 overflow or negative wraparound.
func secondsToDuration(sec int) time.Duration {
	if sec <= 0 {
		return 0
	}
	if int64(sec) > maxDurationSec {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(sec) * time.Second
}

// BuildSupervisor builds a configured Supervisor from cfg and opts, optionally
// merging and re-discovering bound targets from bindings.json on every tick.
func BuildSupervisor(cfg *HostConfig, journalPath string, jStore *JournalStore, readOnly, discoverBound bool, opts HostRunOptions) *Supervisor {
	targets := make([]Target, 0, len(cfg.Targets))
	idxByIID := make(map[string]int, len(cfg.Targets))
	for _, t := range cfg.Targets {
		idxByIID[t.InstanceID] = len(targets)
		target := Target{
			InstanceID:          t.InstanceID,
			CellName:            t.CellName,
			Harness:             t.Harness,
			AttachDir:           t.AttachDir,
			FromManifest:        true,
			MaxRestartsInWindow: t.MaxRestartsInWindow,
			Window:              secondsToDuration(t.WindowSec),
			Cooldown:            secondsToDuration(t.CooldownSec),
			BackoffInitial:      secondsToDuration(t.BackoffInitialSec),
			BackoffMax:          secondsToDuration(t.BackoffMaxSec),
			HealthyResetWindow:  secondsToDuration(t.HealthyResetSec),
			ProbeTimeout:        secondsToDuration(t.ProbeTimeoutSec),
		}
		if discoverBound {
			// C2: bindings.json is the single source of truth for comes_back_after_restart
			// on default host-manifest.json targets (even before a live session registers).
			ApplyBoundAutostart(&target, "")
		}
		targets = append(targets, target)
	}

	var discoverFn func() []Target
	if discoverBound {
		// C2: bindings.json is the single source of truth for per-cell recovery;
		// re-discover on every supervisor tick so `cell autostart --as X on|off`
		// and newly bound cells take effect immediately without restarting.
		discoverFn = func() []Target {
			return DiscoverBoundTargets("")
		}
		for _, dt := range discoverFn() {
			if idx, exists := idxByIID[dt.InstanceID]; exists {
				targets[idx].Harness = dt.Harness
				targets[idx].ProxyKind = dt.ProxyKind
				targets[idx].AttachDir = dt.AttachDir
				targets[idx].Autostart = dt.Autostart
				targets[idx].FromBindings = true
				if dt.CellName != "" {
					targets[idx].CellName = dt.CellName
				}
				continue
			}
			idxByIID[dt.InstanceID] = len(targets)
			targets = append(targets, dt)
		}
	}

	var starter Starter
	var stopper Stopper
	if !readOnly {
		starter = opts.Starter
		if starter == nil {
			starter = StartFunc(func(ctx context.Context, target Target) error {
				return DefaultStarter(ctx, target, opts)
			})
		}
		stopper = opts.Stopper
		if stopper == nil {
			stopper = StopFunc(func(ctx context.Context, target Target) error {
				return DefaultStopper(ctx, target, opts)
			})
		}
	}

	return NewSupervisor(SupervisorConfig{
		Targets:          targets,
		Discover:         discoverFn,
		ReadOnly:         readOnly,
		Probe:            opts.Probe,
		Starter:          starter,
		Stopper:          stopper,
		StoppedCheck:     opts.StoppedCheck,
		Now:              opts.Now,
		ProbeInterval:    secondsToDuration(cfg.ProbeIntervalSec),
		DrainTimeout:     secondsToDuration(cfg.DrainTimeoutSec),
		TickCh:           opts.TickCh,
		JournalPath:      journalPath,
		JournalStore:     jStore,
		RequiredSoak:     secondsToDuration(cfg.RequiredSoakSec),
		InstallDir:       ResolveInstallDir(cfg),
		LocalHealthCheck: opts.LocalHealthCheck,
	})
}

// RunHost executes the complete orchestrator lifecycle (config load, singleton lock,
// machine-level autostart gate, boot-attempt journal check, bound target discovery,
// and supervisor loop) in-process.
func RunHost(opts HostRunOptions) (*HostRunResult, error) {
	cfg, err := LoadHostConfig(opts.ConfigPath, opts.ExplicitConfig)
	if err != nil {
		return nil, err
	}

	lockPath := ResolveLockPath(cfg, opts.LockPath)
	journalPath := ResolveJournalPath(cfg, opts.JournalPath)
	installDir := ResolveInstallDir(cfg)

	lock, alreadyRunning, err := AcquireLock(lockPath)
	if err != nil {
		return nil, err
	}
	if alreadyRunning {
		return &HostRunResult{
			AlreadyRunning: true,
			LockPath:       lockPath,
			JournalPath:    journalPath,
		}, nil
	}
	defer lock.Unlock()

	pidPath := ResolvePIDPath(lockPath)
	if start, startErr := pf.ProcStart(os.Getpid()); startErr == nil && start != "" {
		_ = WriteHostPIDRecord(pidPath, os.Getpid(), start)
		defer func() { _ = os.Remove(pidPath) }()
	}

	if opts.OnStart != nil {
		opts.OnStart()
	}

	baseCtx := opts.BaseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	// Whatever is wrong with the journal, the cells need their watchdog. A damaged one is set aside here. One of a
	// newer a4sx, or one that can't be read, is left alone: this run goes on without it, and the supervisor takes it
	// up as soon as it can be read.
	journalWarn, journalErr := updatejournal.Prepare(journalPath)
	if errors.Is(journalErr, updatejournal.ErrUnreadable) {
		journalWarn = updatejournal.WarningFor(journalErr)
	}
	if journalWarn != "" && opts.OnJournalWarning != nil {
		opts.OnJournalWarning(journalWarn)
	}
	withoutJournal := !updatejournal.Usable(journalWarn)
	loadJournal := func() (*Journal, error) {
		if withoutJournal {
			return idleJournal(), nil
		}
		return LoadJournal(journalPath)
	}

	v2Enabled := RollbackJournalEnabledForPath(journalPath) && !withoutJournal
	var (
		v2Store  *updatejournal.Store
		v2J      *updatejournal.JournalV2
		v2Exists bool
		v2Active bool
	)
	if v2Enabled {
		v2Store = &updatejournal.Store{Now: opts.Now}
		_, _ = v2Store.CloseIfReplaced(journalPath)
		var v2Err error
		v2J, v2Exists, v2Err = loadExistingV2Journal(v2Store, journalPath)
		if v2Err != nil {
			return nil, &PathError{Path: updatejournal.V2Path(journalPath), Err: v2Err}
		}
		if v2Exists && v2J != nil {
			if v2J.State == updatejournal.StateRollingBack {
				rbJ, rolledBack, _, rbErr := tryExecuteV2Rollback(v2Store, journalPath, installDir, "resuming interrupted rollback")
				if rbErr != nil {
					return nil, &PathError{Path: journalPath, Err: rbErr}
				}
				if rolledBack {
					curJournal, _ := LoadJournal(journalPath)
					return &HostRunResult{
						RolledBack:  true,
						LockPath:    lockPath,
						JournalPath: journalPath,
						Journal:     curJournal,
					}, nil
				}
				if rbJ != nil { // the update that runs right now, or a journal that was closed: there was no way back
					v2J = rbJ
				}
			}
			v2Active = isActiveV2State(v2J.State)
		}
	}

	autostartCheck := opts.MachineAutostartCheck
	if autostartCheck == nil {
		autostartCheck = DefaultMachineAutostartEnabled
	}

	// C1: Without an explicit --config, orchestrate / watchdog MUST NOT discover
	// or start cells when machine-level autostart opt-in is turned off.
	// When A4SX_ROLLBACK_JOURNAL=1 and an active v2 journal (pending_verify /
	// rolling_back) exists, still verify & commit/rollback the pending update
	// without discovering or touching any cells, then exit cleanly.
	if !opts.ExplicitConfig && !autostartCheck(installDir) {
		if v2Active {
			sup := NewSupervisor(SupervisorConfig{
				ReadOnly:         true,
				Now:              opts.Now,
				ProbeInterval:    secondsToDuration(cfg.ProbeIntervalSec),
				DrainTimeout:     secondsToDuration(cfg.DrainTimeoutSec),
				TickCh:           opts.TickCh,
				JournalPath:      journalPath,
				RequiredSoak:     secondsToDuration(cfg.RequiredSoakSec),
				InstallDir:       installDir,
				V2JournalStore:   v2Store,
				LocalHealthCheck: opts.LocalHealthCheck,
				ExitOnV2Rollback: true,
				ExitOnV2Settled:  true,
			})
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := sup.Run(ctx); err != nil {
				return nil, &PathError{Path: journalPath, Err: err}
			}
			curJournal, _ := LoadJournal(journalPath)
			if sup.V2RolledBack() {
				return &HostRunResult{
					RolledBack:  true,
					LockPath:    lockPath,
					JournalPath: journalPath,
					Journal:     curJournal,
					Snapshot:    sup.Snapshot(),
				}, nil
			}
			return &HostRunResult{
				AutostartDisabled: true,
				LockPath:          lockPath,
				JournalPath:       journalPath,
				Journal:           curJournal,
				Snapshot:          sup.Snapshot(),
			}, nil
		}
		curJournal, jerr := loadJournal()
		if jerr != nil {
			return nil, &PathError{Path: journalPath, Err: jerr}
		}
		return &HostRunResult{
			AutostartDisabled: true,
			LockPath:          lockPath,
			JournalPath:       journalPath,
			Journal:           curJournal,
		}, nil
	}

	jStore := BuildJournalStore(installDir, opts)

	if opts.Once {
		curJournal, jerr := loadJournal()
		if jerr != nil {
			return nil, &PathError{Path: journalPath, Err: jerr}
		}
		sup := BuildSupervisor(cfg, "", nil, false, !opts.ExplicitConfig, opts)
		sup.Step(baseCtx)
		return &HostRunResult{
			LockPath:    lockPath,
			JournalPath: journalPath,
			Journal:     curJournal,
			Snapshot:    sup.Snapshot(),
		}, nil
	}

	if v2Enabled && v2Exists || withoutJournal {
		if v2Active && v2J != nil && v2J.State == updatejournal.StatePendingVerify {
			if preJ, _, preErr := v2Store.RecordBootAttempt(journalPath, false); preErr == nil && preJ != nil {
				v2J = preJ
				v2Active = isActiveV2State(v2J.State)
			}
		}

		sup := BuildSupervisor(cfg, journalPath, jStore, false, !opts.ExplicitConfig, opts)
		sup.installDir = installDir
		if v2Store != nil {
			sup.v2Store = v2Store
		}
		sup.localHealthCheck = opts.LocalHealthCheck
		sup.exitOnV2Rollback = true
		sup.exitOnV2Settled = v2Active && len(cfg.Targets) == 0 && opts.ExplicitConfig

		ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
		defer stop()

		if err := sup.Run(ctx); err != nil {
			return nil, &PathError{Path: journalPath, Err: err}
		}
		curJournal, _ := loadJournal()
		return &HostRunResult{
			RolledBack:  sup.V2RolledBack(),
			LockPath:    lockPath,
			JournalPath: journalPath,
			Journal:     curJournal,
			Snapshot:    sup.Snapshot(),
		}, nil
	}

	bootRes, err := jStore.RecordBootAttempt(journalPath)
	if err != nil {
		return nil, &PathError{Path: journalPath, Err: err}
	}
	if bootRes.RolledBack {
		return &HostRunResult{
			RolledBack:  true,
			FailedPath:  bootRes.FailedPath,
			LockPath:    lockPath,
			JournalPath: journalPath,
			Journal:     bootRes.Journal,
		}, nil
	}

	sup := BuildSupervisor(cfg, journalPath, jStore, false, !opts.ExplicitConfig, opts)

	ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := sup.Run(ctx); err != nil {
		return nil, &PathError{Path: journalPath, Err: err}
	}
	curJournal, jerr := LoadJournal(journalPath)
	if jerr != nil {
		curJournal = bootRes.Journal
	}
	return &HostRunResult{
		LockPath:    lockPath,
		JournalPath: journalPath,
		Journal:     curJournal,
		Snapshot:    sup.Snapshot(),
	}, nil
}

func defaultProxyState(attachDir, iid string) cli.Obj {
	if strings.TrimSpace(attachDir) != "" {
		return ccattach.ProxyStateInDir(attachDir, iid)
	}
	return ccattach.ProxyState(iid)
}

func ObjInt(o cli.Obj, key string) (int, bool) {
	v, ok := o.Get(key)
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	}
	return 0, false
}
