package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

type (
	orchestratorConfig    = orchestrator.HostManifest
	orchestratorTargetCfg = orchestrator.HostManifestTarget
)

type orchestratorTestHooks struct {
	baseCtx      context.Context
	now          func() time.Time
	tickCh       <-chan time.Time
	probe        orchestrator.HealthProbe
	starter      orchestrator.Starter
	stopper      orchestrator.Stopper
	stoppedCheck func(orchestrator.Target) bool
	journalStore *orchestrator.JournalStore
	lockPath     string
	journalPath  string
}

var (
	orchestratorHooks            orchestratorTestHooks
	machineAutostartCheckFunc    = defaultMachineAutostartEnabled
	orchestratorHasLiveSession   = orchestrator.HasLiveSessionForTarget
	orchestratorStartHarnessFunc = attachcmd.StartForHookHarness
	orchestratorProxyStateFunc   = func(attachDir, iid string) cli.Obj {
		if strings.TrimSpace(attachDir) != "" {
			return ccattach.ProxyStateInDir(attachDir, iid)
		}
		return ccattach.ProxyState(iid)
	}
)

func init() {
	// Orchestrator and host-status must never trigger legacy config migration or sign-in prompts.
	nothingFirst["orchestrate"] = true
	nothingFirst["host-status"] = true
	register("orchestrate", cmdOrchestrate)
	register("host-status", cmdHostStatus)
}

func currentHostRunOptions(cfgPath string, explicitCfg, once bool) orchestrator.HostRunOptions {
	return orchestrator.HostRunOptions{
		ConfigPath:            cfgPath,
		ExplicitConfig:        explicitCfg,
		Once:                  once,
		BaseCtx:               orchestratorHooks.baseCtx,
		Now:                   orchestratorHooks.now,
		TickCh:                orchestratorHooks.tickCh,
		Probe:                 orchestratorHooks.probe,
		Starter:               orchestratorHooks.starter,
		Stopper:               orchestratorHooks.stopper,
		StoppedCheck:          orchestratorHooks.stoppedCheck,
		JournalStore:          orchestratorHooks.journalStore,
		LockPath:              orchestratorHooks.lockPath,
		JournalPath:           orchestratorHooks.journalPath,
		MachineAutostartCheck: machineAutostartCheckFunc,
		HasLiveSessionFunc:    orchestratorHasLiveSession,
		StartHarnessFunc:      orchestratorStartHarnessFunc,
		ProxyStateFunc:        orchestratorProxyStateFunc,
		ProcLookupFunc:        procLookupFunc,
		SignalVerifiedFunc:    signalVerifiedFunc,
	}
}

func cmdOrchestrate(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " orchestrate",
		Bools: []string{"--no-tray", "--once", "--json"},
		Vals:  []string{"--config"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runOrchestrate(js, a, true)
		}), nil
	}
	return runOrchestrate(s, a, false)
}

func cmdHostStatus(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " host-status",
		Bools: []string{"--json"},
		Vals:  []string{"--config"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runHostStatus(js, a, true)
		}), nil
	}
	return runHostStatus(s, a, false)
}

func runOrchestrate(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	cfgPath := ""
	explicitCfg := false
	if v := a.Val("--config"); v != nil {
		cfgPath = strings.TrimSpace(*v)
		explicitCfg = true
	}
	noTray := a.Bool("--no-tray")
	once := a.Bool("--once")

	opts := currentHostRunOptions(cfgPath, explicitCfg, once)
	warn := ""
	opts.OnJournalWarning = func(code string) {
		warn = code
		if !asJSON {
			printJournalWarning(s, code)
		}
	}
	res, err := orchestrator.RunHost(opts)
	if err != nil {
		return 0, mapOrchestratorError(err, orchestrator.ErrorPath(err, cfgPath))
	}

	if res.AlreadyRunning {
		if asJSON {
			s.PrintJSON(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "once", V: once},
				{K: "no_tray", V: noTray},
				{K: "already_running", V: true},
				{K: "rolled_back", V: false},
				{K: "lock_path", V: res.LockPath},
			})
			return 0, nil
		}
		s.Println(cli.OrchestrateTextAlreadyRunning)
		return 0, nil
	}

	if res.AutostartDisabled {
		if asJSON {
			s.PrintJSON(withJournalWarning(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "once", V: once},
				{K: "no_tray", V: noTray},
				{K: "autostart_enabled", V: false},
				{K: "already_running", V: false},
				{K: "rolled_back", V: false},
				{K: "journal", V: journalToObj(res.Journal)},
				{K: "snapshot", V: snapshotToObj(orchestrator.SupervisorSnapshot{})},
			}, warn))
			return 0, nil
		}
		s.Println(cli.Format(cli.OrchestrateTextTurnedOff, "prog", cli.Prog))
		return 0, nil
	}

	if res.RolledBack {
		if asJSON {
			s.PrintJSON(withJournalWarning(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "once", V: false},
				{K: "no_tray", V: noTray},
				{K: "already_running", V: false},
				{K: "rolled_back", V: true},
				{K: "failed_path", V: res.FailedPath},
				{K: "journal", V: journalToObj(res.Journal)},
			}, warn))
			return 0, nil
		}
		s.Println(cli.OrchestrateTextRolledBack)
		return 0, nil
	}

	if asJSON {
		if once {
			s.PrintJSON(withJournalWarning(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "once", V: true},
				{K: "no_tray", V: noTray},
				{K: "autostart_enabled", V: true},
				{K: "already_running", V: false},
				{K: "rolled_back", V: false},
				{K: "journal", V: journalToObj(res.Journal)},
				{K: "snapshot", V: snapshotToObj(res.Snapshot)},
			}, warn))
			return 0, nil
		}
		s.PrintJSON(withJournalWarning(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "once", V: false},
			{K: "no_tray", V: noTray},
			{K: "already_running", V: false},
			{K: "rolled_back", V: false},
			{K: "journal", V: journalToObj(res.Journal)},
			{K: "snapshot", V: snapshotToObj(res.Snapshot)},
		}, warn))
		return 0, nil
	}
	s.Println(cli.Format(cli.OrchestrateTextSummary, "state", string(res.Journal.State), "targets", strconv.Itoa(len(res.Snapshot.Targets))))
	return 0, nil
}

func runHostStatus(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	cfgPath := ""
	explicitCfg := false
	if v := a.Val("--config"); v != nil {
		cfgPath = strings.TrimSpace(*v)
		explicitCfg = true
	}
	cfg, err := orchestrator.LoadHostConfig(cfgPath, explicitCfg)
	if err != nil {
		return 0, mapOrchestratorError(err, orchestrator.ErrorPath(err, cfgPath))
	}

	lockPath := orchestrator.ResolveLockPath(cfg, orchestratorHooks.lockPath)
	journalPath := orchestrator.ResolveJournalPath(cfg, orchestratorHooks.journalPath)

	running := orchestrator.ProbeLocked(lockPath)
	j, warn, err := orchestrator.ReadJournal(journalPath)
	if err != nil {
		return 0, mapOrchestratorError(err, journalPath)
	}

	opts := currentHostRunOptions(cfgPath, explicitCfg, true)
	sup := orchestrator.BuildSupervisor(cfg, "", nil, true, !explicitCfg, opts)
	baseCtx := orchestratorHooks.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	sup.Step(baseCtx)
	snap := sup.Snapshot()
	snap.Running = running

	if asJSON {
		s.PrintJSON(withJournalWarning(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "orchestrator_running", V: running},
			{K: "autostart_enabled", V: machineAutostartCheckFunc(orchestrator.ResolveInstallDir(cfg))},
			{K: "journal", V: journalToObj(j)},
			{K: "snapshot", V: snapshotToObj(snap)},
		}, warn))
		return 0, nil
	}
	printJournalWarning(s, warn)
	s.Println(cli.Format(cli.HostStatusTextSummary, "running", strconv.FormatBool(running), "state", string(j.State), "targets", strconv.Itoa(len(snap.Targets))))
	for _, t := range snap.Targets {
		if t.StateLabel != "" {
			label := t.CellName
			if label == "" {
				label = t.InstanceID
			}
			s.Println(fmt.Sprintf("  %s: %s", label, t.StateLabel))
		}
	}
	return 0, nil
}

func defaultMachineAutostartEnabled(installDir string) bool {
	if targetOSFunc() == "darwin" {
		laDir := installHooks.macLaunchAgentsDir
		p, err := install.LaunchAgentPlistPath(laDir, install.WatchdogLaunchAgentLabel)
		if err != nil || p == "" {
			return false
		}
		fi, err := os.Lstat(p)
		return err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0
	}
	if targetOSFunc() == "linux" {
		if install.WatchdogSystemdUnitInstalled(installHooks.linuxSystemdConfigHome) {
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

func mapOrchestratorError(err error, path string) error {
	if path == "" {
		path = "''"
	}
	switch {
	case errors.Is(err, orchestrator.ErrConfigMissing):
		return &cli.Refusal{
			Code:    "config_missing",
			Message: cli.Format(cli.OrchestrateTextConfigMissing, "prog", cli.Prog, "path", path),
		}
	case errors.Is(err, orchestrator.ErrConfigInvalid):
		return &cli.Refusal{
			Code:    "config_invalid",
			Message: cli.Format(cli.OrchestrateTextConfigInvalid, "prog", cli.Prog, "path", path),
		}
	case errors.Is(err, orchestrator.ErrLockFailed):
		return &cli.Refusal{
			Code:    "lock_failed",
			Message: cli.Format(cli.OrchestrateTextLockFailed, "prog", cli.Prog),
		}
	case errors.Is(err, orchestrator.ErrInvalidJournal), errors.Is(err, orchestrator.ErrInvalidState):
		return &cli.Refusal{
			Code:    "journal_invalid",
			Message: cli.Format(cli.OrchestrateTextJournalInvalid, "prog", cli.Prog),
		}
	case errors.Is(err, orchestrator.ErrSymlinkRefused), errors.Is(err, orchestrator.ErrPathEscape), errors.Is(err, orchestrator.ErrNotRegularFile):
		return &cli.Refusal{
			Code:    "unsafe_path",
			Message: cli.Format(cli.OrchestrateTextUnsafePath, "prog", cli.Prog, "path", path),
		}
	case errors.Is(err, orchestrator.ErrRollbackFailed):
		return &cli.Refusal{
			Code:    "rollback_failed",
			Message: cli.Format(cli.OrchestrateTextRollbackFailed, "prog", cli.Prog),
		}
	case errors.Is(err, orchestrator.ErrBadVersion):
		return &cli.Refusal{
			Code:    "bad_version",
			Message: cli.Format(cli.OrchestrateTextBadVersion, "prog", cli.Prog),
		}
	}
	return &cli.Refusal{
		Code:    "orchestrator_failed",
		Message: cli.Format(cli.OrchestrateTextFailed, "prog", cli.Prog, "code", "orchestrator_failed"),
	}
}

func buildJournalStore(installDir string) *orchestrator.JournalStore {
	return orchestrator.BuildJournalStore(installDir, currentHostRunOptions("", false, false))
}

func defaultOrchestratorStarter(ctx context.Context, target orchestrator.Target) error {
	return orchestrator.DefaultStarter(ctx, target, currentHostRunOptions("", false, false))
}

func defaultOrchestratorStopper(ctx context.Context, target orchestrator.Target) error {
	return orchestrator.DefaultStopper(ctx, target, currentHostRunOptions("", false, false))
}

func formatTimeRFC3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func journalToObj(j *orchestrator.Journal) cli.Obj {
	if j == nil {
		j = &orchestrator.Journal{
			V:           orchestrator.JournalVersion,
			State:       orchestrator.StateIdle,
			MaxAttempts: orchestrator.DefaultMaxAttempts,
		}
	}
	bads := make([]cli.Obj, 0, len(j.BadVersions))
	for _, b := range j.BadVersions {
		bads = append(bads, cli.Obj{
			{K: "version", V: b.Version},
			{K: "reason", V: b.Reason},
			{K: "marked_at", V: formatTimeRFC3339(b.MarkedAt)},
		})
	}
	return cli.Obj{
		{K: "v", V: j.V},
		{K: "state", V: string(j.State)},
		{K: "target_version", V: j.TargetVersion},
		{K: "prev_version", V: j.PrevVersion},
		{K: "attempts", V: j.Attempts},
		{K: "max_attempts", V: j.MaxAttempts},
		{K: "can_cleanup_prev", V: j.CanCleanupPrev()},
		{K: "last_reason", V: j.LastReason},
		{K: "updated_at", V: formatTimeRFC3339(j.UpdatedAt)},
		{K: "bad_versions", V: bads},
	}
}

func snapshotToObj(snap orchestrator.SupervisorSnapshot) cli.Obj {
	targets := make([]cli.Obj, 0, len(snap.Targets))
	for _, t := range snap.Targets {
		obj := cli.Obj{
			{K: "instance_id", V: t.InstanceID},
			{K: "cell_name", V: t.CellName},
			{K: "harness", V: t.Harness},
			{K: "comes_back_after_restart", V: t.Autostart},
			{K: "state", V: string(t.State)},
			{K: "local_healthy", V: t.LocalHealthy},
			{K: "wan_online", V: t.WANOnline},
			{K: "push_ready", V: t.PushReady},
			{K: "mesh_state", V: t.MeshState},
			{K: "crash_count", V: t.CrashCount},
			{K: "total_restarts", V: t.TotalRestarts},
			{K: "consecutive_fails", V: t.ConsecutiveFails},
			{K: "last_error", V: t.LastError},
			{K: "last_probe_at", V: formatTimeRFC3339(t.LastProbeAt)},
			{K: "healthy_since", V: formatTimeRFC3339(t.HealthySince)},
			{K: "next_retry_at", V: formatTimeRFC3339(t.NextRetryAt)},
			{K: "tripped_at", V: formatTimeRFC3339(t.TrippedAt)},
		}
		if t.WaitingForConversation {
			obj = obj.Set("waiting_for_conversation", true)
		}
		if t.StateLabel != "" {
			obj = obj.Set("state_label", t.StateLabel)
		}
		targets = append(targets, obj)
	}
	return cli.Obj{
		{K: "updated_at", V: formatTimeRFC3339(snap.UpdatedAt)},
		{K: "running", V: snap.Running},
		{K: "draining", V: snap.Draining},
		{K: "targets", V: targets},
	}
}
