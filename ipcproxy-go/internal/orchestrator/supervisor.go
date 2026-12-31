package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	DefaultMaxRestartsInWindow = 5
	DefaultBreakerWindow       = 10 * time.Minute
	DefaultBreakerCooldown     = 15 * time.Minute
	DefaultBackoffInitial      = 2 * time.Second
	DefaultBackoffMax          = 30 * time.Second
	DefaultHealthyResetWindow  = 5 * time.Minute
	DefaultProbeInterval       = 5 * time.Second
	DefaultProbeTimeout        = 3 * time.Second
	DefaultDrainTimeout        = 10 * time.Second

	attachStopFileName = "stopped"
)

// Supervisor sentinel errors.
var (
	ErrProxyNotRunning  = errors.New("orchestrator: proxy_not_running")
	ErrProbeUnreachable = errors.New("orchestrator: probe_unreachable")
	ErrWrongImpl        = errors.New("orchestrator: wrong_impl")
	ErrNoStarter        = errors.New("orchestrator: no_starter")
	ErrTerminalRefusal  = errors.New("orchestrator: terminal_refusal")
	ErrStartSkipped     = errors.New("orchestrator: start_skipped")
)

var proxyTokenRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TargetState describes a managed target's current supervision state.
type TargetState string

const (
	StatusIdle          TargetState = "idle"
	StatusStarting      TargetState = "starting"
	StatusHealthy       TargetState = "healthy"
	StatusRestarting    TargetState = "restarting"
	StatusStoppedByUser TargetState = "stopped_by_user"
	StatusTripped       TargetState = "tripped"
	StatusHaltedRefusal TargetState = "halted_refusal"
)

// Target is the declarative configuration for one managed cell/harness.
type Target struct {
	InstanceID          string
	CellName            string
	Harness             string
	ProxyKind           string
	AttachDir           string
	Autostart           bool
	FromBindings        bool // when true, Supervisor re-reads comes_back_after_restart from bindings.json on each tick
	FromManifest        bool // when true, target came from host-manifest.json and is retained when bindings.json flips off
	MaxRestartsInWindow int
	Window              time.Duration
	Cooldown            time.Duration
	BackoffInitial      time.Duration
	BackoffMax          time.Duration
	HealthyResetWindow  time.Duration
	ProbeTimeout        time.Duration
}

func (t Target) normalized() Target {
	if t.MaxRestartsInWindow <= 0 {
		t.MaxRestartsInWindow = DefaultMaxRestartsInWindow
	}
	if t.Window <= 0 {
		t.Window = DefaultBreakerWindow
	}
	if t.Cooldown <= 0 {
		t.Cooldown = DefaultBreakerCooldown
	}
	if t.BackoffInitial <= 0 {
		t.BackoffInitial = DefaultBackoffInitial
	}
	if t.BackoffMax <= 0 {
		t.BackoffMax = DefaultBackoffMax
	}
	if t.BackoffMax < t.BackoffInitial {
		t.BackoffMax = t.BackoffInitial
	}
	if t.HealthyResetWindow <= 0 {
		t.HealthyResetWindow = DefaultHealthyResetWindow
	}
	if t.ProbeTimeout <= 0 {
		t.ProbeTimeout = DefaultProbeTimeout
	}
	return t
}

// TargetStatus is a point-in-time snapshot of a managed target.
type TargetStatus struct {
	InstanceID             string      `json:"instance_id"`
	CellName               string      `json:"cell_name,omitempty"`
	Harness                string      `json:"harness,omitempty"`
	ProxyKind              string      `json:"proxy_kind,omitempty"`
	Autostart              bool        `json:"comes_back_after_restart"`
	State                  TargetState `json:"state"`
	StateLabel             string      `json:"state_label,omitempty"`
	WaitingForConversation bool        `json:"waiting_for_conversation,omitempty"`
	LocalHealthy           bool        `json:"local_healthy"`
	WANOnline              bool        `json:"wan_online"`
	PushReady              bool        `json:"push_ready,omitempty"`
	MeshState              string      `json:"mesh_state,omitempty"`
	CrashCount             int         `json:"crash_count"`
	TotalRestarts          int         `json:"total_restarts"`
	ConsecutiveFails       int         `json:"consecutive_fails"`
	LastError              string      `json:"last_error,omitempty"`
	LastProbeAt            time.Time   `json:"last_probe_at,omitempty"`
	HealthySince           time.Time   `json:"healthy_since,omitempty"`
	NextRetryAt            time.Time   `json:"next_retry_at,omitempty"`
	TrippedAt              time.Time   `json:"tripped_at,omitempty"`
}

// SupervisorSnapshot is a thread-safe copy of the supervisor's state.
type SupervisorSnapshot struct {
	UpdatedAt time.Time      `json:"updated_at"`
	Running   bool           `json:"running"`
	Draining  bool           `json:"draining"`
	Targets   []TargetStatus `json:"targets"`
}

// ProbeResult separates local proxy health from upstream WAN/relay connectivity.
// A local proxy answering /v1/status with mesh=="connecting" has LocalHealthy==true
// and WANOnline==false so transient internet drops never cause restarts or rollbacks.
type ProbeResult struct {
	LocalHealthy           bool
	WANOnline              bool
	TerminalRefusal        bool
	PushReady              bool
	WaitingForConversation bool
	MeshState              string
	MeshWhy                string
	Impl                   string
	ExeSHA                 string
	Err                    error
}

// HealthProbe checks whether a target's local proxy/harness is healthy.
type HealthProbe interface {
	Probe(ctx context.Context, target Target) ProbeResult
}

// ProbeFunc adapts a function to HealthProbe.
type ProbeFunc func(ctx context.Context, target Target) ProbeResult

// Probe implements HealthProbe.
func (f ProbeFunc) Probe(ctx context.Context, target Target) ProbeResult {
	return f(ctx, target)
}

// Starter launches or restarts a managed target.
type Starter interface {
	Start(ctx context.Context, target Target) error
}

// StartFunc adapts a function to Starter.
type StartFunc func(ctx context.Context, target Target) error

// Start implements Starter.
func (f StartFunc) Start(ctx context.Context, target Target) error {
	return f(ctx, target)
}

// Stopper gracefully stops a managed target during supervisor shutdown drain.
// Implementations must NOT write a user stop mark so cells resume after reboot.
type Stopper interface {
	Stop(ctx context.Context, target Target) error
}

// StopFunc adapts a function to Stopper.
type StopFunc func(ctx context.Context, target Target) error

// Stop implements Stopper.
func (f StopFunc) Stop(ctx context.Context, target Target) error {
	return f(ctx, target)
}

// DefaultStatusProbe queries the cell's local proxy /v1/status endpoint via ccattach.Status.
type DefaultStatusProbe struct {
	Timeout time.Duration
}

// Probe queries /v1/status on 127.0.0.1 for target and evaluates local vs WAN health.
func (p DefaultStatusProbe) Probe(ctx context.Context, target Target) ProbeResult {
	if ctx != nil && ctx.Err() != nil {
		return ProbeResult{LocalHealthy: false, Err: ctx.Err()}
	}
	st := loadProxyState(target)
	if st == nil {
		return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = target.ProbeTimeout
	}
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	r := ccattach.Status(st, nil, timeout)
	if r == nil {
		return ProbeResult{LocalHealthy: false, Err: ErrProbeUnreachable}
	}
	return EvaluateStatusObj(r)
}

// EvaluateStatusObj classifies a /v1/status JSON object into local health vs WAN state.
func EvaluateStatusObj(r cli.Obj) ProbeResult {
	if r == nil {
		return ProbeResult{LocalHealthy: false, Err: ErrProbeUnreachable}
	}
	impl := cli.GetStr(r, "impl")
	meshState := cli.GetStr(r, "mesh")
	meshWhy := ccattach.MeshWhy(r)
	exeSHA := cli.GetStr(r, "exe_sha")
	pushReady, _ := getBoolField(r, "push_ready")
	agyAttach, _ := getBoolField(r, "agy_attach")
	convBound, hasConvBound := getBoolField(r, "conversation_bound")

	res := ProbeResult{
		PushReady:              pushReady,
		WaitingForConversation: agyAttach && hasConvBound && !convBound,
		MeshState:              meshState,
		MeshWhy:                meshWhy,
		Impl:                   impl,
		ExeSHA:                 exeSHA,
	}
	if impl != "" && impl != "go" {
		res.LocalHealthy = false
		res.Err = ErrWrongImpl
		return res
	}
	if meshState == "stopped" {
		res.LocalHealthy = false
		res.WANOnline = false
		res.TerminalRefusal = true
		res.Err = ErrTerminalRefusal
		return res
	}
	res.LocalHealthy = true
	res.WANOnline = meshState == "up"
	return res
}

func loadProxyState(target Target) cli.Obj {
	if !ccattach.IIDRE.MatchString(target.InstanceID) {
		return nil
	}
	if target.AttachDir == "" {
		return ccattach.ProxyState(target.InstanceID)
	}
	st := ccattach.Read(filepath.Join(target.AttachDir, "cells", target.InstanceID+".json"))
	if st == nil || cli.GetStr(st, "instance_id") != target.InstanceID {
		return nil
	}
	port, okPort := getIntField(st, "port")
	tok := cli.GetStr(st, "token")
	pid, okPid := getIntField(st, "pid")
	start := cli.GetStr(st, "proc_start")
	if !okPort || port <= 0 || port >= 65536 || !proxyTokenRE.MatchString(tok) || !okPid || start == "" || !ccattach.Live(pid, start) {
		return nil
	}
	return st
}

func getIntField(o cli.Obj, key string) (int, bool) {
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
		if strings.ContainsAny(string(x), ".eE") {
			return 0, false
		}
		n, err := x.Int64()
		return int(n), err == nil
	}
	return 0, false
}

func getBoolField(o cli.Obj, key string) (bool, bool) {
	v, ok := o.Get(key)
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// IsTargetStopped reports whether the user stopped target via `mesh cell stop`.
func IsTargetStopped(target Target) bool {
	if target.InstanceID == "" {
		return false
	}
	if target.AttachDir != "" {
		_, err := os.Lstat(filepath.Join(ccattach.ProxyDirOf(target.AttachDir, target.InstanceID), attachStopFileName))
		return err == nil
	}
	return ccattach.Stopped(target.InstanceID)
}

// BackoffDelay computes the deterministic exponential backoff for failCount (1-indexed),
// doubling from initial up to maxDelay (for example: 2s -> 4s -> 8s -> 16s -> 30s).
func BackoffDelay(failCount int, initial, maxDelay time.Duration) time.Duration {
	if initial <= 0 {
		initial = DefaultBackoffInitial
	}
	if maxDelay <= 0 {
		maxDelay = DefaultBackoffMax
	}
	if maxDelay < initial {
		maxDelay = initial
	}
	if failCount <= 1 {
		return initial
	}
	d := initial
	for i := 1; i < failCount; i++ {
		if d >= maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	if d > maxDelay {
		return maxDelay
	}
	return d
}

// SupervisorConfig configures a Supervisor instance.
type SupervisorConfig struct {
	Targets       []Target
	Discover      func() []Target
	ReadOnly      bool
	Probe         HealthProbe
	Starter       Starter
	Stopper       Stopper
	StoppedCheck  func(Target) bool
	Now           func() time.Time
	ProbeInterval time.Duration
	DrainTimeout  time.Duration
	TickCh        <-chan time.Time

	// Optional post-update health journal integration.
	JournalPath      string
	JournalStore     *JournalStore
	RequiredSoak     time.Duration
	InstallDir       string
	V2JournalStore   *updatejournal.Store
	LocalHealthCheck LocalHealthCheckFunc
	ExitOnV2Rollback bool
	ExitOnV2Settled  bool
}

type targetRuntime struct {
	cfg        Target
	status     TargetStatus
	crashTimes []time.Time
	resetGen   uint64
}

// Supervisor manages a set of declared cell/harness targets with health probing,
// user-stop respect, exponential backoff, and a sliding-window circuit breaker.
type Supervisor struct {
	probe         HealthProbe
	discover      func() []Target
	readOnly      bool
	starter       Starter
	stopper       Stopper
	stoppedCheck  func(Target) bool
	nowFn         func() time.Time
	probeInterval time.Duration
	drainTimeout  time.Duration
	tickCh        <-chan time.Time

	journalPath      string
	journalStore     *JournalStore
	requiredSoak     time.Duration
	installDir       string
	v2Store          *updatejournal.Store
	localHealthCheck LocalHealthCheckFunc
	exitOnV2Rollback bool
	exitOnV2Settled  bool

	stepMu sync.Mutex

	mu               sync.RWMutex
	targets          []*targetRuntime
	byID             map[string]*targetRuntime
	running          bool
	draining         bool
	updatedAt        time.Time
	allHealthySince  time.Time
	lastV2Tick       time.Time
	v2ActiveSoak     time.Duration
	v2LastWasHealthy bool
	v2RolledBack     bool
	v2Settled        bool
	v2Err            error
}

// NewSupervisor constructs a Supervisor from cfg.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	probe := cfg.Probe
	if probe == nil {
		probe = DefaultStatusProbe{}
	}
	stoppedCheck := cfg.StoppedCheck
	if stoppedCheck == nil {
		stoppedCheck = IsTargetStopped
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	interval := cfg.ProbeInterval
	if interval <= 0 {
		interval = DefaultProbeInterval
	}
	drainTimeout := cfg.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = DefaultDrainTimeout
	}
	reqSoak := cfg.RequiredSoak
	if reqSoak <= 0 {
		reqSoak = DefaultSoakWindow
	}
	jStore := cfg.JournalStore
	if jStore == nil && cfg.JournalPath != "" {
		jStore = &JournalStore{Now: nowFn}
	}
	v2Store := cfg.V2JournalStore
	if v2Store == nil && cfg.JournalPath != "" {
		v2Store = &updatejournal.Store{Now: nowFn}
	}

	s := &Supervisor{
		probe:            probe,
		discover:         cfg.Discover,
		readOnly:         cfg.ReadOnly,
		starter:          cfg.Starter,
		stopper:          cfg.Stopper,
		stoppedCheck:     stoppedCheck,
		nowFn:            nowFn,
		probeInterval:    interval,
		drainTimeout:     drainTimeout,
		tickCh:           cfg.TickCh,
		journalPath:      cfg.JournalPath,
		journalStore:     jStore,
		requiredSoak:     reqSoak,
		installDir:       cfg.InstallDir,
		v2Store:          v2Store,
		localHealthCheck: cfg.LocalHealthCheck,
		exitOnV2Rollback: cfg.ExitOnV2Rollback,
		exitOnV2Settled:  cfg.ExitOnV2Settled,
		targets:          make([]*targetRuntime, 0, len(cfg.Targets)),
		byID:             make(map[string]*targetRuntime, len(cfg.Targets)),
	}
	for _, raw := range cfg.Targets {
		t := raw.normalized()
		rt := &targetRuntime{
			cfg: t,
			status: TargetStatus{
				InstanceID: t.InstanceID,
				CellName:   t.CellName,
				Harness:    t.Harness,
				ProxyKind:  t.ProxyKind,
				Autostart:  t.Autostart,
				State:      StatusIdle,
			},
		}
		s.targets = append(s.targets, rt)
		if t.InstanceID != "" {
			s.byID[t.InstanceID] = rt
		}
	}
	return s
}

func (s *Supervisor) now() time.Time {
	return s.nowFn().UTC()
}

// Snapshot returns a thread-safe copy of the supervisor and all targets' statuses.
func (s *Supervisor) Snapshot() SupervisorSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := SupervisorSnapshot{
		UpdatedAt: s.updatedAt,
		Running:   s.running,
		Draining:  s.draining,
		Targets:   make([]TargetStatus, len(s.targets)),
	}
	for i, rt := range s.targets {
		out.Targets[i] = rt.status
	}
	return out
}

// Reset manually clears a target's circuit breaker and backoff state so supervision resumes.
// Returns false if instanceID is not managed by this supervisor.
func (s *Supervisor) Reset(instanceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	rt, ok := s.byID[instanceID]
	if !ok {
		return false
	}
	rt.resetGen++
	rt.crashTimes = nil
	rt.status.CrashCount = 0
	rt.status.ConsecutiveFails = 0
	rt.status.LastError = ""
	rt.status.TrippedAt = time.Time{}
	rt.status.NextRetryAt = time.Time{}
	if rt.status.State == StatusTripped || rt.status.State == StatusHaltedRefusal || rt.status.State == StatusRestarting {
		rt.status.State = StatusIdle
	}
	s.updatedAt = s.now()
	return true
}

// Run executes the supervision loop until ctx is canceled, then performs a graceful drain.
func (s *Supervisor) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	s.running = true
	s.draining = false
	s.updatedAt = s.now()
	s.mu.Unlock()

	var ticker *time.Ticker
	tickC := s.tickCh
	if tickC == nil {
		ticker = time.NewTicker(s.probeInterval)
		tickC = ticker.C
		defer ticker.Stop()
	}

	if ctx.Err() == nil {
		s.Step(ctx)
		if err, stop, skipDrain := s.checkV2Stop(); stop {
			if skipDrain {
				s.mu.Lock()
				s.running = false
				s.draining = false
				s.updatedAt = s.now()
				s.mu.Unlock()
				return err
			}
			s.drain(ctx)
			return err
		}
	}

	for {
		select {
		case <-ctx.Done():
			s.drain(ctx)
			return nil
		case <-tickC:
			if ctx.Err() != nil {
				s.drain(ctx)
				return nil
			}
			s.Step(ctx)
			if err, stop, skipDrain := s.checkV2Stop(); stop {
				if skipDrain {
					s.mu.Lock()
					s.running = false
					s.draining = false
					s.updatedAt = s.now()
					s.mu.Unlock()
					return err
				}
				s.drain(ctx)
				return err
			}
		}
	}
}

func (s *Supervisor) drain(parentCtx context.Context) {
	s.stepMu.Lock()
	defer s.stepMu.Unlock()

	s.mu.Lock()
	s.draining = true
	s.updatedAt = s.now()
	var toStop []Target
	if s.stopper != nil {
		for _, rt := range s.targets {
			if rt.status.State == StatusHealthy || rt.status.State == StatusStarting {
				toStop = append(toStop, rt.cfg)
			}
		}
	}
	s.mu.Unlock()

	if s.stopper != nil && len(toStop) > 0 {
		drainCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), s.drainTimeout)
		defer cancel()
		for _, t := range toStop {
			_ = s.stopper.Stop(drainCtx, t)
		}
	}

	s.mu.Lock()
	s.running = false
	s.draining = false
	s.updatedAt = s.now()
	s.mu.Unlock()
}

// Step performs one synchronous supervision pass across all targets.
// Exposed for deterministic testing and clock-driven stepping.
func (s *Supervisor) Step(ctx context.Context) {
	s.stepMu.Lock()
	defer s.stepMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}

	if s.discover != nil {
		s.syncDiscoveredTargets(s.discover())
	}

	s.mu.RLock()
	targets := make([]*targetRuntime, len(s.targets))
	copy(targets, s.targets)
	s.mu.RUnlock()

	for _, rt := range targets {
		if ctx.Err() != nil {
			return
		}
		s.stepTarget(ctx, rt)
	}

	s.updateJournal(ctx)
}

func (s *Supervisor) stepTarget(ctx context.Context, rt *targetRuntime) {
	s.mu.Lock()
	cfg := rt.cfg
	state := rt.status.State
	nextRetry := rt.status.NextRetryAt
	trippedAt := rt.status.TrippedAt
	gen := rt.resetGen
	now := s.now()
	s.mu.Unlock()

	// Always respect user stop mark first, regardless of current state.
	if s.stoppedCheck(cfg) {
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.status.State = StatusStoppedByUser
			rt.status.StateLabel = ""
			rt.status.WaitingForConversation = false
			rt.status.LocalHealthy = false
			rt.status.WANOnline = false
			rt.status.HealthySince = time.Time{}
			rt.status.NextRetryAt = time.Time{}
			rt.status.LastError = ""
			rt.status.LastProbeAt = now
			s.updatedAt = now
		}
		s.mu.Unlock()
		return
	}

	// If user cleared the stop mark, return to idle so normal supervision resumes.
	if state == StatusStoppedByUser {
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.status.State = StatusIdle
			state = StatusIdle
			s.updatedAt = now
		}
		s.mu.Unlock()
	}

	// Terminal refusal halts automatic restarts until manual Reset.
	if state == StatusHaltedRefusal {
		return
	}

	// Circuit breaker open: stay tripped until cooldown expires (or manual Reset).
	if state == StatusTripped {
		if trippedAt.IsZero() {
			return
		}
		if now.Before(trippedAt) {
			// Clock stepped backwards: re-anchor cooldown to now so we enforce the
			// full cooldown without stalling indefinitely or restarting early.
			s.mu.Lock()
			if rt.resetGen == gen && rt.status.State == StatusTripped && now.Before(rt.status.TrippedAt) {
				rt.status.TrippedAt = now
				rt.status.NextRetryAt = now.Add(cfg.Cooldown)
				s.updatedAt = now
			}
			s.mu.Unlock()
			return
		}
		if now.Sub(trippedAt) < cfg.Cooldown {
			return
		}
		// Cooldown elapsed: reset breaker and allow a fresh probe/start attempt.
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.crashTimes = nil
			rt.status.CrashCount = 0
			rt.status.ConsecutiveFails = 0
			rt.status.TrippedAt = time.Time{}
			rt.status.NextRetryAt = time.Time{}
			rt.status.State = StatusRestarting
			state = StatusRestarting
			nextRetry = time.Time{}
			s.updatedAt = now
		}
		s.mu.Unlock()
	}

	// Backoff wait: do not thrash before NextRetryAt.
	if state == StatusRestarting && !nextRetry.IsZero() && now.Before(nextRetry) {
		if nextRetry.Sub(now) > cfg.BackoffMax {
			// Clock stepped backwards: clamp wait to a full BackoffMax rather than
			// stalling until the stale future wall-clock timestamp arrives.
			s.mu.Lock()
			if rt.resetGen == gen && rt.status.State == StatusRestarting && rt.status.NextRetryAt.Sub(now) > cfg.BackoffMax {
				rt.status.NextRetryAt = now.Add(cfg.BackoffMax)
				s.updatedAt = now
			}
			s.mu.Unlock()
		}
		return
	}

	// Probe target health outside s.mu.
	res := s.probe.Probe(ctx, cfg)
	if ctx.Err() != nil {
		// Shutdown/cancellation occurred mid-probe: do not record a fake crash,
		// alter healthy state (which drain() relies on), or invoke Starter.
		return
	}
	now = s.now()

	if res.LocalHealthy {
		s.mu.Lock()
		if rt.resetGen == gen {
			wasHealthy := rt.status.State == StatusHealthy
			rt.status.State = StatusHealthy
			rt.status.WaitingForConversation = res.WaitingForConversation
			if res.WaitingForConversation {
				rt.status.StateLabel = cli.AgyWaitingForConversationLabel
			} else {
				rt.status.StateLabel = ""
			}
			rt.status.LocalHealthy = true
			rt.status.WANOnline = res.WANOnline
			rt.status.PushReady = res.PushReady
			rt.status.MeshState = res.MeshState
			rt.status.LastError = ""
			rt.status.LastProbeAt = now
			rt.status.NextRetryAt = time.Time{}
			if !wasHealthy || rt.status.HealthySince.IsZero() || now.Before(rt.status.HealthySince) {
				rt.status.HealthySince = now
			}
			// Reset backoff after sustained continuous local health.
			if now.Sub(rt.status.HealthySince) >= cfg.HealthyResetWindow {
				rt.status.ConsecutiveFails = 0
				rt.crashTimes = pruneWindow(rt.crashTimes, now, cfg.Window)
				rt.status.CrashCount = len(rt.crashTimes)
			}
			s.updatedAt = now
		}
		s.mu.Unlock()
		return
	}

	if res.TerminalRefusal {
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.status.State = StatusHaltedRefusal
			rt.status.StateLabel = ""
			rt.status.WaitingForConversation = false
			rt.status.LocalHealthy = false
			rt.status.WANOnline = false
			rt.status.MeshState = res.MeshState
			rt.status.HealthySince = time.Time{}
			rt.status.NextRetryAt = time.Time{}
			rt.status.LastProbeAt = now
			if res.MeshWhy != "" {
				rt.status.LastError = res.MeshWhy
			} else if res.Err != nil {
				rt.status.LastError = res.Err.Error()
			}
			s.updatedAt = now
		}
		s.mu.Unlock()
		return
	}

	// Target is locally unhealthy.
	probeErr := ""
	if res.Err != nil {
		probeErr = res.Err.Error()
	}

	// If target was running (Healthy or Starting) and died, record a crash and enter backoff/tripped.
	if state == StatusHealthy || state == StatusStarting {
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.status.LocalHealthy = false
			rt.status.WaitingForConversation = false
			rt.status.StateLabel = ""
			rt.status.WANOnline = false
			rt.status.MeshState = res.MeshState
			rt.status.HealthySince = time.Time{}
			rt.status.LastProbeAt = now
			rt.status.LastError = probeErr
			recordCrashLocked(rt, now)
			s.updatedAt = now
		}
		s.mu.Unlock()
		return
	}

	// Idle or Restarting (with backoff elapsed): only start if not ReadOnly and Autostart is enabled.
	autostart := cfg.Autostart
	if cfg.FromBindings {
		curHarness, curProxyKind, ok := BoundTargetCurrentSpec(cfg)
		autostart = ok
		if ok {
			cfg.Harness = curHarness
			cfg.ProxyKind = curProxyKind
		}
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.cfg.Autostart = autostart
			rt.status.Autostart = autostart
			if ok {
				rt.cfg.Harness = curHarness
				rt.cfg.ProxyKind = curProxyKind
				rt.status.Harness = curHarness
				rt.status.ProxyKind = curProxyKind
			}
		}
		s.mu.Unlock()
	}
	if s.readOnly || !autostart {
		s.mu.Lock()
		if rt.resetGen == gen {
			rt.status.LocalHealthy = false
			rt.status.WaitingForConversation = false
			rt.status.StateLabel = ""
			rt.status.WANOnline = false
			rt.status.MeshState = res.MeshState
			rt.status.LastProbeAt = now
			rt.status.LastError = probeErr
			s.updatedAt = now
		}
		s.mu.Unlock()
		return
	}

	// Attempt to start target outside s.mu.
	var startErr error
	if s.starter == nil {
		startErr = ErrNoStarter
	} else {
		startErr = s.starter.Start(ctx, cfg)
	}
	now = s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	if rt.resetGen != gen {
		return
	}
	rt.status.LastProbeAt = now
	rt.status.LocalHealthy = false
	rt.status.WANOnline = false
	rt.status.HealthySince = time.Time{}
	if errors.Is(startErr, ErrStartSkipped) {
		rt.status.State = StatusIdle
		rt.status.LastError = ""
		rt.status.NextRetryAt = time.Time{}
		s.updatedAt = now
		return
	}
	if startErr != nil && ctx.Err() != nil {
		return
	}
	rt.status.TotalRestarts++
	if startErr != nil {
		rt.status.LastError = startErr.Error()
		recordCrashLocked(rt, now)
	} else {
		rt.status.State = StatusStarting
		rt.status.LastError = ""
		rt.status.NextRetryAt = time.Time{}
	}
	s.updatedAt = now
}

func (s *Supervisor) syncDiscoveredTargets(discovered []Target) {
	seen := make(map[string]bool, len(discovered))
	for _, raw := range discovered {
		if raw.InstanceID != "" {
			seen[raw.InstanceID] = true
		}
	}

	// Re-check bindings.json for manifest-backed targets not returned by Discover
	// (e.g. comes_back_after_restart toggled on/off or waiting for a live session)
	// outside s.mu so Snapshot() never blocks on disk I/O.
	type bindingSync struct {
		harness   string
		proxyKind string
		ok        bool
	}
	var manifestChecks []Target
	s.mu.RLock()
	for _, rt := range s.targets {
		if rt.cfg.FromManifest && rt.cfg.FromBindings && !seen[rt.cfg.InstanceID] {
			manifestChecks = append(manifestChecks, rt.cfg)
		}
	}
	s.mu.RUnlock()
	manifestSynced := make(map[string]bindingSync, len(manifestChecks))
	for _, cfg := range manifestChecks {
		h, pk, ok := BoundTargetCurrentSpec(cfg)
		manifestSynced[cfg.InstanceID] = bindingSync{harness: h, proxyKind: pk, ok: ok}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, raw := range discovered {
		t := raw.normalized()
		if t.InstanceID == "" {
			continue
		}
		if existing, ok := s.byID[t.InstanceID]; ok {
			existing.cfg.Harness = t.Harness
			existing.cfg.ProxyKind = t.ProxyKind
			existing.cfg.AttachDir = t.AttachDir
			existing.cfg.Autostart = t.Autostart
			existing.cfg.FromBindings = true
			existing.status.Harness = t.Harness
			existing.status.ProxyKind = t.ProxyKind
			existing.status.Autostart = t.Autostart
			if t.CellName != "" {
				existing.cfg.CellName = t.CellName
				existing.status.CellName = t.CellName
			}
			continue
		}
		rt := &targetRuntime{
			cfg: t,
			status: TargetStatus{
				InstanceID: t.InstanceID,
				CellName:   t.CellName,
				Harness:    t.Harness,
				ProxyKind:  t.ProxyKind,
				Autostart:  t.Autostart,
				State:      StatusIdle,
			},
		}
		s.targets = append(s.targets, rt)
		s.byID[t.InstanceID] = rt
	}
	kept := s.targets[:0]
	for _, rt := range s.targets {
		if !seen[rt.cfg.InstanceID] {
			if rt.cfg.FromManifest {
				if bs, ok := manifestSynced[rt.cfg.InstanceID]; ok {
					rt.cfg.Autostart = bs.ok
					rt.status.Autostart = bs.ok
					if bs.ok {
						rt.cfg.Harness = bs.harness
						rt.cfg.ProxyKind = bs.proxyKind
						rt.status.Harness = bs.harness
						rt.status.ProxyKind = bs.proxyKind
					}
				}
				kept = append(kept, rt)
				continue
			}
			if rt.cfg.FromBindings {
				delete(s.byID, rt.cfg.InstanceID)
				continue
			}
		}
		kept = append(kept, rt)
	}
	s.targets = kept
}

func recordCrashLocked(rt *targetRuntime, now time.Time) {
	rt.crashTimes = pruneWindow(rt.crashTimes, now, rt.cfg.Window)
	rt.crashTimes = append(rt.crashTimes, now)
	rt.status.CrashCount = len(rt.crashTimes)
	rt.status.ConsecutiveFails++

	if len(rt.crashTimes) >= rt.cfg.MaxRestartsInWindow {
		rt.status.State = StatusTripped
		rt.status.TrippedAt = now
		rt.status.NextRetryAt = now.Add(rt.cfg.Cooldown)
		return
	}
	rt.status.State = StatusRestarting
	delay := BackoffDelay(rt.status.ConsecutiveFails, rt.cfg.BackoffInitial, rt.cfg.BackoffMax)
	rt.status.NextRetryAt = now.Add(delay)
}

func pruneWindow(times []time.Time, now time.Time, window time.Duration) []time.Time {
	if len(times) == 0 {
		return nil
	}
	cutoff := now.Add(-window)
	keep := times[:0]
	for _, ts := range times {
		if !ts.Before(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	out := make([]time.Time, len(keep))
	copy(out, keep)
	return out
}

// AllLocalHealthy reports whether there is at least one active (autostart and non-user-stopped)
// target and every such target is currently locally healthy. Zero active targets returns false
// so an empty or all-paused config never silently commits a pending_verify update as healthy.
// Transient WAN outages do not affect local health.
func (s *Supervisor) AllLocalHealthy() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allLocalHealthyLocked()
}

func (s *Supervisor) allLocalHealthyLocked() bool {
	active := 0
	for _, rt := range s.targets {
		if !rt.cfg.Autostart || rt.status.State == StatusStoppedByUser {
			continue
		}
		active++
		if rt.status.State != StatusHealthy || !rt.status.LocalHealthy {
			return false
		}
	}
	return active > 0
}

// V2RolledBack reports whether a v2 rollback journal rollback completed during
// this supervisor run.
func (s *Supervisor) V2RolledBack() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.v2RolledBack
}

// V2Settled reports whether an active v2 rollback journal reached a terminal
// (non-pending) state during this supervisor run.
func (s *Supervisor) V2Settled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.v2Settled
}

func (s *Supervisor) checkV2Stop() (err error, stop bool, skipDrain bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.v2Err != nil {
		return s.v2Err, true, true
	}
	if s.exitOnV2Rollback && s.v2RolledBack {
		// Never stop or kill running working cell sessions during rollback.
		return nil, true, true
	}
	if s.exitOnV2Settled && s.v2Settled {
		return nil, true, s.v2RolledBack
	}
	return nil, false, false
}

func (s *Supervisor) updateJournal(ctx context.Context) {
	if s.journalPath == "" {
		return
	}
	if RollbackJournalEnabledForPath(s.journalPath) && s.v2Store != nil {
		j, exists, err := loadExistingV2Journal(s.v2Store, s.journalPath)
		if err != nil {
			s.journalFailed(err)
			return
		}
		if exists {
			s.stepV2Journal(ctx, j)
			return
		}
	}
	s.updateJournalSoak()
}

// journalFailed: reading or writing the journal went wrong in this round.
func (s *Supervisor) journalFailed(err error) {
	if s.goOnWithoutJournal(err) {
		return
	}
	s.mu.Lock()
	s.v2Err = err
	s.mu.Unlock()
}

// goOnWithoutJournal: a journal that can't be used is no reason to stop looking after the cells. A damaged one is set
// aside, and the next round starts with the new one; any other one is looked at again in the next round. Only a
// journal path that isn't a plain file of ours still stops the watchdog.
func (s *Supervisor) goOnWithoutJournal(err error) bool {
	for _, unsafe := range []error{updatejournal.ErrSymlinkRefused, updatejournal.ErrNotRegularFile, updatejournal.ErrUnsafeDir} {
		if errors.Is(err, unsafe) {
			return false
		}
	}
	if updatejournal.IsDamaged(err) {
		_, _ = s.v2Store.Prepare(s.journalPath)
	}
	return true
}

func (s *Supervisor) stepV2Journal(ctx context.Context, j *updatejournal.JournalV2) {
	if j == nil {
		return
	}
	if closed, _ := s.v2Store.CloseIfReplaced(s.journalPath); closed {
		s.mu.Lock()
		s.v2Settled = true
		s.mu.Unlock()
		return
	}
	if j.State == updatejournal.StateRollingBack {
		_, rolledBack, deferred, err := tryExecuteV2Rollback(s.v2Store, s.journalPath, s.installDir, "resuming interrupted rollback")
		if err != nil {
			s.mu.Lock()
			s.v2Err = err
			s.mu.Unlock()
			return
		}
		if deferred {
			return
		}
		if rolledBack {
			s.mu.Lock()
			s.v2RolledBack = true
			s.v2Settled = true
			s.mu.Unlock()
		}
		return
	}
	if j.State != updatejournal.StatePendingVerify {
		s.mu.Lock()
		s.v2Settled = true
		s.mu.Unlock()
		return
	}

	// Recover cleanly from crash-before-swap (live files still match PrevSHA256
	// and no .prev.* backups exist) without denylisting TargetVersion.
	if preJ, _, preErr := s.v2Store.RecordBootAttempt(s.journalPath, false); preErr == nil && preJ != nil {
		if preJ.State == updatejournal.StateIdle {
			s.mu.Lock()
			s.v2Settled = true
			s.mu.Unlock()
			return
		}
		j = preJ
	}

	now := s.now()
	s.mu.Lock()
	var delta time.Duration
	if !s.lastV2Tick.IsZero() {
		if d := now.Sub(s.lastV2Tick); d > 0 {
			delta = d
		}
	}
	s.lastV2Tick = now
	s.mu.Unlock()

	checkFn := s.localHealthCheck
	if checkFn == nil {
		checkFn = func(c context.Context, cur *updatejournal.JournalV2) LocalHealthStatus {
			return defaultLocalHealthCheck(c, s.journalPath, cur)
		}
	}
	outcome := checkFn(ctx, j)

	switch outcome {
	case LocalHealthOK:
		s.mu.Lock()
		if s.v2LastWasHealthy {
			s.v2ActiveSoak += clampPositiveDuration(delta, updatejournal.MaxActiveTickDelta)
		} else {
			s.v2LastWasHealthy = true
			s.v2ActiveSoak = 0
		}
		soak := s.v2ActiveSoak
		s.mu.Unlock()

		if soak >= s.requiredSoak {
			committed, cleanupPaths, err := s.v2Store.ConfirmHealthy(s.journalPath, soak, s.requiredSoak)
			if err != nil {
				s.journalFailed(err)
				return
			}
			if committed {
				cleanupDir := j.InstallDir
				if cleanupDir == "" {
					cleanupDir = s.installDir
				}
				cleanupV2Backups(cleanupDir, j.Kind, cleanupPaths)
				s.mu.Lock()
				s.v2Settled = true
				s.mu.Unlock()
				return
			}
		}
		if delta > 0 {
			_, _, _ = s.v2Store.AccumulateActiveVerify(s.journalPath, delta)
		}

	case LocalHealthFailed:
		s.mu.Lock()
		s.v2LastWasHealthy = false
		s.v2ActiveSoak = 0
		s.mu.Unlock()

		updated, shouldRollback, err := s.v2Store.RecordBootAttempt(s.journalPath, true)
		if err != nil {
			s.journalFailed(err)
			return
		}
		if updated != nil && updated.State == updatejournal.StateIdle {
			s.mu.Lock()
			s.v2Settled = true
			s.mu.Unlock()
			return
		}
		if shouldRollback {
			_, rolledBack, deferred, rbErr := tryExecuteV2Rollback(s.v2Store, s.journalPath, s.installDir, "max_attempts_exceeded")
			if rbErr != nil {
				s.mu.Lock()
				s.v2Err = rbErr
				s.mu.Unlock()
				return
			}
			if !deferred && rolledBack {
				s.mu.Lock()
				s.v2RolledBack = true
				s.v2Settled = true
				s.mu.Unlock()
			}
			return
		}
		if delta > 0 {
			_, timedOut, accErr := s.v2Store.AccumulateActiveVerify(s.journalPath, delta)
			if accErr != nil {
				s.journalFailed(accErr)
				return
			}
			if timedOut {
				_, rolledBack, deferred, rbErr := tryExecuteV2Rollback(s.v2Store, s.journalPath, s.installDir, "verify_window_timeout")
				if rbErr != nil {
					s.mu.Lock()
					s.v2Err = rbErr
					s.mu.Unlock()
					return
				}
				if !deferred && rolledBack {
					s.mu.Lock()
					s.v2RolledBack = true
					s.v2Settled = true
					s.mu.Unlock()
				}
			}
		}

	default:
		s.mu.Lock()
		s.v2LastWasHealthy = false
		s.v2ActiveSoak = 0
		s.mu.Unlock()

		// Parent context canceled (clean user close, sign-out, reboot): never advance timeout.
		if ctx != nil && ctx.Err() != nil {
			return
		}
		_, timedOut, accErr := s.v2Store.AccumulateActiveVerify(s.journalPath, delta)
		if accErr != nil {
			s.journalFailed(accErr)
			return
		}
		if timedOut {
			_, rolledBack, deferred, rbErr := tryExecuteV2Rollback(s.v2Store, s.journalPath, s.installDir, "verify_window_timeout")
			if rbErr != nil {
				s.mu.Lock()
				s.v2Err = rbErr
				s.mu.Unlock()
				return
			}
			if !deferred && rolledBack {
				s.mu.Lock()
				s.v2RolledBack = true
				s.v2Settled = true
				s.mu.Unlock()
			}
		}
	}
}

func (s *Supervisor) updateJournalSoak() {
	if s.journalPath == "" || s.journalStore == nil {
		return
	}
	now := s.now()
	s.mu.Lock()
	if !s.allLocalHealthyLocked() {
		s.allHealthySince = time.Time{}
		s.mu.Unlock()
		return
	}
	if s.allHealthySince.IsZero() || now.Before(s.allHealthySince) {
		s.allHealthySince = now
	}
	elapsed := now.Sub(s.allHealthySince)
	s.mu.Unlock()

	if elapsed >= s.requiredSoak {
		_, _ = s.journalStore.ConfirmHealthy(s.journalPath, elapsed, s.requiredSoak)
	}
}
