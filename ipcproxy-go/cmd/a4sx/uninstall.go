package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

type uninstallTestHooks struct {
	startMenuDir           string
	reg                    install.RegBackend
	taskRunner             install.TaskRunner
	unregisterPlugin       install.UnregisterPluginFunc
	stopProxies            install.StopProxiesFunc
	stopWatchdog           func() error
	macAppsDir             string
	macCLISymlinkPath      string
	macLaunchAgentsDir     string
	launchAgentRunner      install.LaunchAgentRunner
	linuxSystemdConfigHome string
	systemdRunner          install.SystemdRunner
	agyPluginRoot          string
}

// Test seams for cmd/a4sx unit tests (production always uses real defaults).
var (
	uninstallRunFunc       = install.Uninstall
	macUninstallRunFunc    = install.UninstallMacOS
	uninstallHooks         uninstallTestHooks
	stdinIsTTYFunc         = defaultStdinIsTTY
	stdinReaderFunc        = func() io.Reader { return os.Stdin }
	runningCellsFunc       = cli.RunningCells
	procLookupFunc         = cli.Proc
	procExeFunc            = pf.ExePath
	signalVerifiedFunc     = cli.SignalVerified
	attachStopMarkFunc     = ccattach.StopMark
	queryWatchdogTaskXMLFn = install.QueryWatchdogTaskXML
	endWatchdogTaskFunc    func(taskName string) error
	watchdogPIDPathFunc    = func() string { return orchestrator.ResolvePIDPath("") }
	stopProxyWaitDuration  = 5 * time.Second
)

func init() {
	// Per-user uninstall must never trigger legacy config migration or sign-in prompts.
	nothingFirst["uninstall"] = true
	register("uninstall", cmdUninstall)
}

func defaultStdinIsTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func cmdUninstall(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog: cli.Prog + " uninstall",
		// --yes is accepted for CLI parity with Python `a4sx uninstall --yes`; it never bypasses --delete-keys confirmation.
		Bools: []string{"--keep-plugin", "--skip-stop-proxies", "--delete-keys", "--yes", "--json"},
		Vals:  []string{"--dir"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runUninstall(js, a, true)
		}), nil
	}
	return runUninstall(s, a, false)
}

func runUninstall(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	if targetOSFunc() == "darwin" {
		return runUninstallDarwin(s, a, asJSON)
	}

	installDir := ""
	if d := a.Val("--dir"); d != nil {
		installDir = strings.TrimSpace(*d)
	}
	resolvedDir := installDir
	if resolvedDir == "" {
		var err error
		resolvedDir, err = install.DefaultInstallDir()
		if err != nil {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "unsafe_path"),
			}
		}
	}

	deleteKeys := a.Bool("--delete-keys")
	keysDir := filepath.Join(cli.StateA4sx(), "keys")
	cellsFile := cli.CellsListPath()

	var confirmFn func() (bool, error)
	if deleteKeys {
		// NEVER silently delete keys: refuse --json or non-TTY input up front before any side effects.
		if asJSON || !stdinIsTTYFunc() {
			return 0, &cli.Refusal{
				Code:    "key_delete_denied",
				Message: cli.Format(cli.UninstallTextDeleteKeysNonInteractive, "prog", cli.Prog),
			}
		}
		confirmFn = func() (bool, error) {
			fmt.Fprint(s.Err, cli.Format(cli.UninstallTextDeleteKeysPrompt, "keys", keysDir, "cells", cellsFile))
			r := bufio.NewReader(stdinReaderFunc())
			line, readErr := r.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return false, readErr
			}
			return strings.TrimSpace(line) == "delete", nil
		}
	}

	skipStop := a.Bool("--skip-stop-proxies")
	var stopFn install.StopProxiesFunc
	if !skipStop {
		if uninstallHooks.stopProxies != nil {
			stopFn = uninstallHooks.stopProxies
		} else {
			stopFn = func() error {
				return stopHostProxiesForUninstall(resolvedDir)
			}
		}
	}

	unsurePID := 0
	var stopWDFn func() error
	if uninstallHooks.stopWatchdog != nil {
		stopWDFn = uninstallHooks.stopWatchdog
	} else {
		stopWDFn = func() (err error) {
			unsurePID, err = stopWatchdogForUninstall(resolvedDir)
			return err
		}
	}

	opts := install.UninstallOptions{
		InstallDir:        resolvedDir,
		StartMenuDir:      uninstallHooks.startMenuDir,
		StateDir:          cli.StateHome(),
		KeysDir:           keysDir,
		CellsFile:         cellsFile,
		DeleteKeys:        deleteKeys,
		ConfirmDeleteKeys: confirmFn,
		StopProxies:       stopFn,
		StopWatchdog:      stopWDFn,
		SkipStopProxies:   skipStop,
		KeepPlugin:        a.Bool("--keep-plugin"),
		UnregisterPlugin:  uninstallHooks.unregisterPlugin,
		Reg:               uninstallHooks.reg,
		TaskRunner:        uninstallHooks.taskRunner,
		SystemdConfigHome: uninstallHooks.linuxSystemdConfigHome,
		SystemdRunner:     uninstallHooks.systemdRunner,
		AgyPluginRoot:     uninstallHooks.agyPluginRoot,
	}

	res, err := uninstallRunFunc(opts)
	if err != nil {
		var restoreFailed *install.AgyHookRestoreFailedError
		if errors.As(err, &restoreFailed) {
			file := restoreFailed.File
			if file == "" {
				file = "Antigravity's hooks.json"
			}
			s.Eprintln(cli.Format(cli.UninstallTextAgyHookRestoreFailed, "file", file, "prog", cli.NativeCmd()))
			err = restoreFailed.Cause
		}
		var refusal *cli.Refusal
		if errors.As(err, &refusal) {
			return 0, refusal
		}
		return 0, mapUninstallError(err, resolvedDir)
	}

	removedFiles := res.RemovedFiles
	if removedFiles == nil {
		removedFiles = []string{}
	}
	keptInUse := res.KeptInUse
	if keptInUse == nil {
		keptInUse = []string{}
	}

	if asJSON {
		obj := cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "install_dir", V: resolvedDir},
			{K: "proxies_stopped", V: res.ProxiesStopped},
			{K: "plugin_unregistered", V: res.PluginUnregistered},
			{K: "plugin_kept", V: res.PluginKept},
			{K: "removed_files", V: removedFiles},
			{K: "removed_registry_count", V: len(res.RemovedReg)},
			{K: "keys_deleted", V: res.KeysDeleted},
			{K: "kept_in_use", V: keptInUse},
			{K: "manifest_kept", V: res.ManifestKept},
		}
		if res.RemovedTask != "" {
			obj = append(obj, cli.Obj{{K: "removed_task", V: res.RemovedTask}}...)
		}
		if len(res.RemovedSystemdUnits) > 0 {
			obj = append(obj, cli.Obj{{K: "removed_systemd_units", V: res.RemovedSystemdUnits}}...)
		}
		if res.AgyHookRemoved {
			obj = append(obj, cli.Obj{
				{K: "agy_hook_removed", V: true},
				{K: "agy_hooks_file", V: res.AgyHooksFile},
			}...)
		}
		if res.AgyPluginRemoved {
			obj = append(obj, cli.Obj{{K: "agy_plugin_removed", V: true}}...)
		}
		if res.AgyForeignGuardKept {
			obj = append(obj, cli.Obj{
				{K: "agy_foreign_guard_kept", V: true},
				{K: "agy_hooks_file", V: res.AgyHooksFile},
			}...)
		}
		obj = append(obj, keptEntriesJSON(res.KeptEntries)...)
		if unsurePID != 0 {
			obj = append(obj, cli.Obj{{K: "watchdog_left_running", V: unsurePID}}...)
		}
		s.PrintJSON(withJournalWarning(obj, res.JournalWarning))
		return 0, nil
	}

	countStr := strconv.Itoa(len(removedFiles))
	if res.KeysDeleted {
		s.Println(cli.Format(cli.UninstallTextDoneKeysDeleted, "prog", cli.Prog, "dir", resolvedDir, "count", countStr))
	} else {
		s.Println(cli.Format(cli.UninstallTextDone, "prog", cli.Prog, "dir", resolvedDir, "count", countStr))
	}
	if res.AgyHookRemoved {
		if !opts.KeepPlugin && res.AgyPluginRemoved {
			s.Println(cli.Format(cli.UninstallTextAgyHookAndPluginRemoved, "file", res.AgyHooksFile))
		} else {
			s.Println(cli.Format(cli.UninstallTextAgyHookKeptPlugin, "file", res.AgyHooksFile))
		}
	}
	if res.AgyForeignGuardKept {
		s.Eprintln(cli.Format(cli.UninstallTextAgyHookForeignKept, "file", res.AgyHooksFile))
	}
	if len(keptInUse) > 0 || res.ManifestKept {
		s.Eprintln(cli.Format(cli.UninstallTextKeptInUse, "prog", cli.Prog, "count", strconv.Itoa(len(keptInUse))))
	}
	printJournalWarning(s, res.JournalWarning)
	sayKeptEntries(s, res.KeptEntries)
	if unsurePID != 0 {
		s.Eprintln(cli.Format(cli.UninstallTextWatchdogUnknown, "pid", strconv.Itoa(unsurePID)))
	}
	return 0, nil
}

// stopHostProxiesForUninstall stops this host's verified running attached proxies before uninstall
// removes binaries (strictly by verified PID + process start time, never pattern kill), and
// refuses if a launched cell's proxy is actively running from installDir so a live session is
// never terminated unexpectedly.
func stopHostProxiesForUninstall(installDir string) error {
	wantExe := ""
	if absDir, err := filepath.Abs(installDir); err == nil {
		wantExe = filepath.Clean(filepath.Join(absDir, install.ExeName()))
	}

	running := runningCellsFunc()

	// Pass 1: Check launched cells BEFORE stopping or stop-marking any attached cells,
	// so refusing due to a launched cell truly leaves all cells and files untouched.
	for _, r := range running {
		if r.Why != "" || isUninstallAttached(r) {
			continue
		}
		p := procLookupFunc(r.ProxyPid)
		if p == nil || !p.Mine || p.Start != r.ProxyStart {
			continue
		}
		label := r.Name
		if label == "" {
			label = r.InstanceID
		}
		if wantExe != "" && len(p.Argv) > 0 && sameExePath(p.Argv[0], wantExe) {
			return &cli.Refusal{
				Code:    "launched_proxy_running",
				Message: cli.Format(cli.UninstallTextLaunchedProxyRunning, "prog", cli.Prog, "cell", label, "dir", installDir),
			}
		}
	}

	// Pass 2: Stop attached proxies by verified PID + process start time.
	for _, r := range running {
		if r.Why != "" || !isUninstallAttached(r) {
			continue
		}
		p := procLookupFunc(r.ProxyPid)
		if p == nil || !p.Mine || p.Start != r.ProxyStart {
			continue
		}
		label := r.Name
		if label == "" {
			label = r.InstanceID
		}
		attachStopMarkFunc(r.InstanceID, true)
		if sigErr := signalVerifiedFunc(r.ProxyPid, r.ProxyStart); sigErr != "" {
			attachStopMarkFunc(r.InstanceID, false)
			return &cli.Refusal{
				Code:    "stop_proxies_failed",
				Message: cli.Format(cli.UninstallTextStopProxiesFailed, "prog", cli.Prog, "cell", label),
			}
		}
		deadline := time.Now().Add(stopProxyWaitDuration)
		stillUp := true
		for time.Now().Before(deadline) {
			cur := procLookupFunc(r.ProxyPid)
			if cur == nil || cur.Start != r.ProxyStart {
				stillUp = false
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if stillUp {
			return &cli.Refusal{
				Code:    "stop_proxies_failed",
				Message: cli.Format(cli.UninstallTextStopProxiesFailed, "prog", cli.Prog, "cell", label),
			}
		}
	}
	return nil
}

func isUninstallAttached(r cli.RunningCell) bool {
	return r.Attached || ((r.HarnessKind == cli.AgyAttachHarness || r.HarnessKind == cli.MCPAttachHarness) && r.Why == "")
}

func sameExePath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func exeInDir(exePath, dir string) bool {
	if exePath == "" || dir == "" {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return false
	}
	return relWithinOS(runtime.GOOS, absDir, absExe, false)
}

// stopWatchdogForUninstall stops any running per-user watchdog Scheduled Task
// and terminates any running watchdog/orchestrator process strictly by verified
// PID + process start time (never pattern-killing) before uninstall removes files.
// Both only when they run a program in installDir. unsure is the PID of a process
// that keeps running because its program couldn't be told.
func stopWatchdogForUninstall(installDir string) (unsure int, err error) {
	// Step 1: Best-effort stop any running Scheduled Task instance.
	// When install-manifest.json does NOT record a scheduled_task (e.g. uninstalling an
	// isolated or second copy), only end the per-user task if its XML <Command> points
	// into installDir so we never disturb an unrelated running watchdog.
	taskName := ""
	recordedInManifest := false
	if installDir != "" {
		if m, err := install.ReadManifest(filepath.Join(installDir, install.ManifestFileName)); err == nil && m != nil && m.ScheduledTask != "" {
			taskName = m.ScheduledTask
			recordedInManifest = true
		}
	}
	shouldStopPID := recordedInManifest
	if taskName == "" && targetOSFunc() == "windows" {
		if n, err := install.WatchdogTaskNameForUser(""); err == nil {
			if queryWatchdogTaskXMLFn != nil {
				if rawXML, exists, qerr := queryWatchdogTaskXMLFn(n); qerr == nil && exists {
					if cmdPath, ok := install.ExtractTaskXMLCommand(rawXML); ok && exeInDir(cmdPath, installDir) {
						taskName = n
						shouldStopPID = true
					}
				}
			}
		}
	}
	taskRunner := uninstallHooks.taskRunner
	if taskRunner == nil && queryWatchdogTaskXMLFn != nil {
		taskRunner = queryOnlyTaskRunner{fn: queryWatchdogTaskXMLFn}
	}
	if taskName != "" && install.ValidateTaskName(taskName) == nil &&
		!install.WatchdogTaskStays(taskName, installDir, taskRunner) {
		if endWatchdogTaskFunc != nil {
			_ = endWatchdogTaskFunc(taskName)
		} else if uninstallHooks.taskRunner == nil {
			_ = install.EndWatchdogTask(taskName)
		}
	}

	// Step 2: Stop running watchdog/orchestrator process by verified PID + start time.
	pidPath := ""
	if watchdogPIDPathFunc != nil {
		pidPath = watchdogPIDPathFunc()
	}
	if pidPath == "" {
		return 0, nil
	}
	rec, err := orchestrator.ReadHostPIDRecord(pidPath)
	if err != nil || rec == nil || rec.PID <= 0 || rec.Start == "" || rec.PID == os.Getpid() {
		return 0, nil
	}
	p := procLookupFunc(rec.PID)
	if p == nil || !p.Mine || p.Start != rec.Start {
		return 0, nil
	}
	in, ok := install.PointsInto(installDir, watchdogProgram(rec.PID, p))
	if !ok {
		return rec.PID, nil
	}
	if !in {
		return 0, nil // another copy's
	}
	if !shouldStopPID && installDir != "" {
		if len(p.Argv) == 0 || !exeInDir(p.Argv[0], installDir) {
			return 0, nil
		}
	}
	if sigErr := signalVerifiedFunc(rec.PID, rec.Start); sigErr != "" {
		if cur := procLookupFunc(rec.PID); cur != nil && cur.Start == rec.Start {
			return 0, &cli.Refusal{
				Code:    "stop_watchdog_failed",
				Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "stop_watchdog_failed"),
			}
		}
		return 0, nil
	}
	deadline := time.Now().Add(stopProxyWaitDuration)
	for time.Now().Before(deadline) {
		cur := procLookupFunc(rec.PID)
		if cur == nil || cur.Start != rec.Start {
			return 0, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, &cli.Refusal{
		Code:    "stop_watchdog_failed",
		Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "stop_watchdog_failed"),
	}
}

// watchdogProgram is the program pid runs: its image, else the first word of its command line.
func watchdogProgram(pid int, p *cli.ProcFacts) string {
	if exe, err := procExeFunc(pid); err == nil && exe != "" {
		return exe
	}
	if len(p.Argv) > 0 {
		return p.Argv[0]
	}
	return ""
}

func runUninstallDarwin(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	// Refuse root fail-closed BEFORE any key-delete prompt or disk access.
	if err := macRefuseRootFunc(); err != nil {
		return 0, mapUninstallError(err, "")
	}

	appsDir := uninstallHooks.macAppsDir
	if d := a.Val("--dir"); d != nil && strings.TrimSpace(*d) != "" {
		appsDir = strings.TrimSpace(*d)
	}
	bundlePath, err := install.MacAppBundlePath(appsDir)
	if err != nil {
		return 0, mapUninstallError(err, appsDir)
	}

	deleteKeys := a.Bool("--delete-keys")
	keysDir := filepath.Join(cli.StateA4sx(), "keys")
	cellsFile := cli.CellsListPath()

	var confirmFn func() (bool, error)
	if deleteKeys {
		if asJSON || !stdinIsTTYFunc() {
			return 0, &cli.Refusal{
				Code:    "key_delete_denied",
				Message: cli.Format(cli.UninstallTextDeleteKeysNonInteractive, "prog", cli.Prog),
			}
		}
		confirmFn = func() (bool, error) {
			fmt.Fprint(s.Err, cli.Format(cli.UninstallTextDeleteKeysPrompt, "keys", keysDir, "cells", cellsFile))
			r := bufio.NewReader(stdinReaderFunc())
			line, readErr := r.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return false, readErr
			}
			return strings.TrimSpace(line) == "delete", nil
		}
	}

	skipStop := a.Bool("--skip-stop-proxies")
	var stopFn install.StopProxiesFunc
	if !skipStop {
		if uninstallHooks.stopProxies != nil {
			stopFn = uninstallHooks.stopProxies
		} else {
			binDir := filepath.Dir(install.MacAppBundleCLIBinary(bundlePath))
			stopFn = func() error {
				return stopHostProxiesForUninstall(binDir)
			}
		}
	}

	res, err := macUninstallRunFunc(install.MacUninstallOptions{
		AppsDir:           appsDir,
		CLISymlinkPath:    uninstallHooks.macCLISymlinkPath,
		LaunchAgentsDir:   uninstallHooks.macLaunchAgentsDir,
		LaunchAgentRunner: uninstallHooks.launchAgentRunner,
		StopProxies:       stopFn,
		SkipStopProxies:   skipStop,
		StateDir:          cli.StateHome(),
		KeysDir:           keysDir,
		CellsFile:         cellsFile,
		DeleteKeys:        deleteKeys,
		ConfirmDeleteKeys: confirmFn,
		KeepPlugin:        a.Bool("--keep-plugin"),
		AgyPluginRoot:     uninstallHooks.agyPluginRoot,
	})
	if err != nil {
		var restoreFailed *install.AgyHookRestoreFailedError
		if errors.As(err, &restoreFailed) {
			file := restoreFailed.File
			if file == "" {
				file = "Antigravity's hooks.json"
			}
			s.Eprintln(cli.Format(cli.UninstallTextAgyHookRestoreFailed, "file", file, "prog", cli.NativeCmd()))
			err = restoreFailed.Cause
		}
		var refusal *cli.Refusal
		if errors.As(err, &refusal) {
			return 0, refusal
		}
		return 0, mapUninstallError(err, bundlePath)
	}

	removedFiles := res.RemovedFiles
	if removedFiles == nil {
		removedFiles = []string{}
	}

	if asJSON {
		obj := cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "bundle_path", V: res.BundlePath},
			{K: "bundle_removed", V: res.BundleRemoved},
			{K: "cli_symlink_path", V: res.CLISymlinkPath},
			{K: "cli_symlink_removed", V: res.CLISymlinkRemoved},
			{K: "launch_agent_label", V: res.LaunchAgentLabel},
			{K: "launch_agent_removed", V: res.LaunchAgentRemoved},
			{K: "proxies_stopped", V: res.ProxiesStopped},
			{K: "removed_files", V: removedFiles},
			{K: "keys_deleted", V: res.KeysDeleted},
		}
		if res.AgyHookRemoved {
			obj = append(obj, cli.Obj{
				{K: "agy_hook_removed", V: true},
				{K: "agy_hooks_file", V: res.AgyHooksFile},
			}...)
		}
		if res.AgyPluginRemoved {
			obj = append(obj, cli.Obj{{K: "agy_plugin_removed", V: true}}...)
		}
		if res.AgyForeignGuardKept {
			obj = append(obj, cli.Obj{
				{K: "agy_foreign_guard_kept", V: true},
				{K: "agy_hooks_file", V: res.AgyHooksFile},
			}...)
		}
		if res.CLISymlinkKept {
			obj = append(obj, cli.Obj{{K: "cli_symlink_kept", V: true}}...)
		}
		if res.BundleKept {
			obj = append(obj, cli.Obj{{K: "bundle_kept", V: true}}...)
		}
		obj = append(obj, keptEntriesJSON(res.KeptEntries)...)
		s.PrintJSON(obj)
		return 0, nil
	}

	countStr := strconv.Itoa(len(removedFiles))
	if res.BundleKept {
		text := cli.UninstallTextMacBundleKept
		if res.KeysDeleted {
			text = cli.UninstallTextMacBundleKeptKeysDeleted
		}
		s.Println(cli.Format(text, "prog", cli.Prog, "bundle", res.BundlePath, "count", countStr))
	} else if res.KeysDeleted {
		s.Println(cli.Format(cli.UninstallTextDoneKeysDeleted, "prog", cli.Prog, "dir", res.BundlePath, "count", countStr))
	} else {
		s.Println(cli.Format(cli.UninstallTextDone, "prog", cli.Prog, "dir", res.BundlePath, "count", countStr))
	}
	if res.AgyHookRemoved {
		switch {
		case !a.Bool("--keep-plugin") && res.AgyPluginRemoved:
			s.Println(cli.Format(cli.UninstallTextAgyHookAndPluginRemoved, "file", res.AgyHooksFile))
		case res.DesktopAppKept:
			s.Println(cli.Format(cli.UninstallTextMacAgyHookOutPluginKept, "file", res.AgyHooksFile))
		default:
			s.Println(cli.Format(cli.UninstallTextAgyHookKeptPlugin, "file", res.AgyHooksFile))
		}
	}
	if res.CLISymlinkKept {
		s.Println(cli.Format(cli.UninstallTextMacLinkNotOurs, "link", res.CLISymlinkPath))
	}
	if res.DesktopAppKept && res.AgyPluginRemoved {
		s.Println(cli.UninstallTextMacAppWithoutAgy)
	}
	if res.AgyForeignGuardKept {
		s.Eprintln(cli.Format(cli.UninstallTextAgyHookForeignKept, "file", res.AgyHooksFile))
	}
	sayKeptEntries(s, res.KeptEntries)
	return 0, nil
}

func mapUninstallError(err error, dir string) error {
	var junctionBlocked *agyplugin.HookJunctionBlockedError
	if errors.As(err, &junctionBlocked) {
		if junctionBlocked.Uncheckable {
			return &cli.Refusal{
				Code:    "agy_hooks_link_uncheckable",
				Message: cli.Format(cli.UninstallTextAgyHookLinkUncheckable, "prog", cli.Prog, "dir", junctionBlocked.Dir),
			}
		}
		return &cli.Refusal{
			Code:    "agy_hooks_junction_blocked",
			Message: cli.Format(cli.UninstallTextAgyHookJunctionBlocked, "prog", cli.Prog, "dir", junctionBlocked.Dir, "file", junctionBlocked.File),
		}
	}
	var stillRuns *agyplugin.HookEntryStillRunsError
	if errors.As(err, &stillRuns) {
		return &cli.Refusal{
			Code:    "agy_hooks_entry_still_runs",
			Message: cli.Format(cli.UninstallTextAgyHookEntryStillRuns, "prog", cli.Prog, "name", stillRuns.EntryName, "file", stillRuns.File),
		}
	}
	var hookBlocked *agyplugin.HookUpdateBlockedError
	if errors.As(err, &hookBlocked) {
		if errors.Is(hookBlocked, agyplugin.ErrInvalidJSON) {
			return &cli.Refusal{
				Code:    "agy_hooks_update_blocked",
				Message: cli.Format(cli.UninstallTextAgyHookInvalidJSON, "prog", cli.Prog, "file", hookBlocked.File),
			}
		}
		tmpl := cli.UninstallTextAgyHookBlocked
		if !hookBlocked.EntryConfirmed {
			tmpl = cli.UninstallTextAgyHookBlockedUnconfirmed
		}
		return &cli.Refusal{
			Code:    "agy_hooks_update_blocked",
			Message: cli.Format(tmpl, "prog", cli.Prog, "file", hookBlocked.File),
		}
	}
	switch {
	case errors.Is(err, install.ErrLaunchAgentRefusedAsRoot):
		return &cli.Refusal{
			Code:    "refused_as_root",
			Message: cli.Format(cli.UninstallTextMacRefusedAsRoot, "prog", cli.Prog),
		}
	case errors.Is(err, install.ErrUnsafeLaunchAgent):
		return &cli.Refusal{
			Code:    "unsafe_launchagent",
			Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "unsafe_launchagent"),
		}
	case errors.Is(err, install.ErrLaunchAgentLabelDenied):
		return &cli.Refusal{
			Code:    "launchagent_label_denied",
			Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "launchagent_label_denied"),
		}
	case errors.Is(err, install.ErrKeyDeleteDenied):
		return &cli.Refusal{
			Code:    "key_delete_denied",
			Message: cli.Format(cli.UninstallTextDeleteKeysDenied, "prog", cli.Prog),
		}
	case errors.Is(err, install.ErrManifestMissing):
		return &cli.Refusal{
			Code:    "manifest_missing",
			Message: cli.Format(cli.UninstallTextManifestMissing, "prog", cli.Prog, "dir", dir),
		}
	case errors.Is(err, install.ErrManifestInvalid):
		return &cli.Refusal{
			Code:    "manifest_invalid",
			Message: cli.Format(cli.UninstallTextManifestInvalid, "prog", cli.Prog, "dir", dir),
		}
	case errors.Is(err, install.ErrLinkedLaunchAgentsDirWithPlist):
		plistPath := dir
		var linkedLA *install.LinkedLaunchAgentsDirError
		if errors.As(err, &linkedLA) && linkedLA.PlistPath != "" {
			plistPath = linkedLA.PlistPath
		}
		return &cli.Refusal{
			Code:    "linked_launchagents_dir",
			Message: cli.Format(cli.UninstallTextMacLinkedLaunchAgentsDir, "path", plistPath),
		}
	case errors.Is(err, install.ErrUnsafePath):
		return &cli.Refusal{
			Code:    "unsafe_path",
			Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "unsafe_path"),
		}
	case errors.Is(err, install.ErrStopProxiesReq):
		return &cli.Refusal{
			Code:    "stop_proxies_required",
			Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "stop_proxies_required"),
		}
	}
	return &cli.Refusal{
		Code:    "uninstall_failed",
		Message: cli.Format(cli.UninstallTextFailed, "prog", cli.Prog, "code", "uninstall_failed"),
	}
}

type queryOnlyTaskRunner struct {
	fn func(taskName string) ([]byte, bool, error)
}

func (q queryOnlyTaskRunner) CreateFromXML(string, []byte) error { return nil }
func (q queryOnlyTaskRunner) Delete(string) error                { return nil }
func (q queryOnlyTaskRunner) QueryXML(taskName string) ([]byte, bool, error) {
	return q.fn(taskName)
}
