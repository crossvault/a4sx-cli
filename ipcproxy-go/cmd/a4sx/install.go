package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

type installTestHooks struct {
	sourceExe                string
	sourceAppVersion         string
	probeInstalledCLIVersion func(ctx context.Context, exePath string) (string, error)
	startMenuDir             string
	skipStartMenu            bool
	reg                      install.RegBackend
	taskRunner               install.TaskRunner
	taskUserID               string
	createShortcut           install.CreateShortcutFunc
	registerPlugin           install.RegisterPluginFunc
	macAppsDir               string
	macCLISymlinkPath        string
	macLaunchAgentsDir       string
	macLogsDir               string
	macSkipCLISymlink        bool
	launchAgentRunner        install.LaunchAgentRunner
	agyPluginRoot            string
	linuxSystemdConfigHome   string
	linuxSystemdUsername     string
	systemdRunner            install.SystemdRunner
}

// Test seams for cmd/a4sx unit tests (production always uses real defaults).
var (
	// sourceAppVersion may be stamped at build time for bundled desktop CLI builds via -ldflags.
	sourceAppVersion        = ""
	targetOSFunc            = func() string { return runtime.GOOS }
	installRunFunc          = install.Install
	winDisableAutostartFunc = install.DisableAutostart
	macInstallRunFunc       = install.InstallMacOS
	macDisableAutostartFunc = install.DisableMacOSAutostart
	macRefuseRootFunc       = install.RefuseRootEUID
	installHooks            installTestHooks
)

func init() {
	// Per-user native install must never trigger legacy config migration or sign-in prompts.
	nothingFirst["install"] = true
	register("install", cmdInstall)
}

func cmdInstall(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " install",
		Bools: []string{"--autostart", "--no-autostart", "--yes", "--no-launch-agent", "--json"},
		Vals:  []string{"--dir", "--plugin"},
	}, argv)
	if err != nil {
		return 0, err
	}

	pluginChoice := "none"
	if p := a.Val("--plugin"); p != nil {
		pluginChoice = strings.TrimSpace(*p)
		switch pluginChoice {
		case "claude-code", "antigravity", "none":
		default:
			return 0, &cli.UsageError{
				Prog: cli.Prog + " install",
				Msg: fmt.Sprintf(cli.ArgPrefixText, "--plugin",
					fmt.Sprintf(cli.ArgInvalidChoiceText, "'"+pluginChoice+"'", "'claude-code', 'antigravity', 'none'")),
			}
		}
	}

	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runInstall(js, a, pluginChoice, true)
		}), nil
	}
	return runInstall(s, a, pluginChoice, false)
}

func runInstall(s cli.Streams, a *cli.Args, pluginChoice string, asJSON bool) (int, error) {
	if pluginChoice == "antigravity" {
		return 0, &cli.Refusal{
			Code:    "plugin_unsupported",
			Message: cli.Format(cli.InstallTextPluginUnsupported, "prog", cli.Prog, "plugin", pluginChoice),
		}
	}

	if targetOSFunc() == "darwin" {
		return runInstallDarwin(s, a, asJSON)
	}

	installDir := ""
	if d := a.Val("--dir"); d != nil {
		installDir = strings.TrimSpace(*d)
	}

	// On Linux (when not running a Windows-mock test with Reg/TaskRunner), --no-autostart
	// disables and removes the per-user systemd watchdog unit idempotently.
	if targetOSFunc() == "linux" && a.Bool("--no-autostart") && installHooks.reg == nil && installHooks.taskRunner == nil {
		lres, err := install.UninstallLinuxWatchdogUnit(install.LinuxWatchdogOptions{
			ConfigHome: installHooks.linuxSystemdConfigHome,
			Runner:     installHooks.systemdRunner,
		})
		if err != nil {
			return 0, mapInstallError(err)
		}
		if asJSON {
			s.PrintJSON(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "autostart", V: false},
				{K: "systemd_unit", V: lres.UnitName},
				{K: "systemd_unit_removed", V: lres.Removed},
				{K: "path_modified", V: false},
			})
			return 0, nil
		}
		s.Println(cli.Format(cli.InstallTextMacAutostartHint, "prog", cli.Prog))
		return 0, nil
	}

	// On Windows/non-darwin, --no-autostart removes BOTH HKCU\Run\a4sx AND the
	// \a4sx\host-watchdog-* scheduled task (matching macOS #3486-Y), keeping binaries intact.
	if a.Bool("--no-autostart") {
		res, err := winDisableAutostartFunc(install.DisableAutostartOptions{
			InstallDir:   installDir,
			StartMenuDir: installHooks.startMenuDir,
			StateDir:     cli.StateHome(),
			TaskUserID:   installHooks.taskUserID,
			Reg:          installHooks.reg,
			TaskRunner:   installHooks.taskRunner,
		})
		if err != nil {
			return 0, mapInstallError(err)
		}
		if asJSON {
			obj := cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "install_dir", V: res.InstallDir},
				{K: "autostart", V: false},
				{K: "registry_removed", V: res.RegistryRemoved},
				{K: "scheduled_task_removed", V: res.ScheduledTaskRemoved},
				{K: "path_modified", V: false},
			}
			if res.ScheduledTask != "" {
				obj = append(obj, cli.Obj{{K: "scheduled_task", V: res.ScheduledTask}}...)
			}
			obj = append(obj, keptEntriesJSON(res.KeptEntries)...)
			s.PrintJSON(obj)
			return 0, nil
		}
		s.Println(cli.Format(cli.InstallTextMacAutostartHint, "prog", cli.Prog))
		sayKeptEntries(s, res.KeptEntries)
		return 0, nil
	}

	sourceExe := installHooks.sourceExe
	if sourceExe == "" {
		exe, err := executablePathFunc()
		if err != nil {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.InstallTextFailed, "prog", cli.Prog, "code", "unsafe_path"),
			}
		}
		sourceExe = exe
	}

	// Plain --yes NEVER enables autostart or the watchdog scheduled task; only explicit --autostart does.
	enableAutostart := a.Bool("--autostart")
	linuxSystemdAutostart := enableAutostart && targetOSFunc() == "linux" && installHooks.reg == nil && installHooks.taskRunner == nil
	srcAppVer := installHooks.sourceAppVersion
	if srcAppVer == "" {
		srcAppVer = sourceAppVersion
	}
	opts := install.InstallOptions{
		InstallDir:               installDir,
		SourceExe:                sourceExe,
		StateDir:                 cli.StateHome(),
		StartMenuDir:             installHooks.startMenuDir,
		SkipStartMenu:            installHooks.skipStartMenu,
		InstallPlugin:            pluginChoice == "claude-code",
		EnableAutostart:          enableAutostart && !linuxSystemdAutostart,
		EnableWatchdogTask:       enableAutostart && (targetOSFunc() == "windows" || installHooks.taskRunner != nil),
		SourceCLIVersion:         cli.Version,
		SourceAppVersion:         srcAppVer,
		ProbeInstalledCLIVersion: installHooks.probeInstalledCLIVersion,
		TaskUserID:               installHooks.taskUserID,
		Reg:                      installHooks.reg,
		TaskRunner:               installHooks.taskRunner,
		CreateShortcut:           installHooks.createShortcut,
		RegisterPlugin:           installHooks.registerPlugin,
		AgyPluginRoot:            installHooks.agyPluginRoot,
	}

	res, err := installRunFunc(opts)
	if r := journalInUse(err, asJSON); r != nil {
		return 0, r
	}
	if err != nil {
		return 0, mapInstallError(err)
	}

	var linuxRes *install.LinuxWatchdogResult
	if linuxSystemdAutostart {
		wdExe := filepath.Join(res.InstallDir, install.WatchdogExeName())
		var wdArgs []string
		if fi, serr := os.Lstat(wdExe); serr != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			wdExe = res.ExePath
			wdArgs = []string{"orchestrate"}
		}
		lres, lerr := install.InstallLinuxWatchdogUnit(install.LinuxWatchdogOptions{
			ExePath:    wdExe,
			Args:       wdArgs,
			ConfigHome: installHooks.linuxSystemdConfigHome,
			Username:   installHooks.linuxSystemdUsername,
			Runner:     installHooks.systemdRunner,
		})
		if lerr != nil {
			return 0, mapInstallError(lerr)
		}
		linuxRes = lres
	}

	if asJSON {
		obj := cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "install_dir", V: res.InstallDir},
			{K: "exe_path", V: res.ExePath},
			{K: "manifest_path", V: res.ManifestPath},
			{K: "autostart", V: enableAutostart},
			{K: "plugin", V: pluginChoice},
			{K: "plugin_registered", V: res.PluginRegistered},
			{K: "path_modified", V: false},
		}
		if linuxRes != nil {
			obj = append(obj, cli.Obj{
				{K: "systemd_unit", V: linuxRes.UnitName},
				{K: "systemd_unit_path", V: linuxRes.UnitPath},
			}...)
			if linuxRes.LingerKnown {
				obj = append(obj, cli.Obj{{K: "linger_enabled", V: linuxRes.LingerEnabled}}...)
			}
			if linuxRes.LingerHint != "" {
				obj = append(obj, cli.Obj{{K: "linger_hint", V: linuxRes.LingerHint}}...)
			}
		}
		if msg := formatAgyGuardNotice(res.AgyGuardNoticeKind, res.AgyGuardNoticeFile); msg != "" {
			obj = append(obj, cli.Obj{{K: "agy_guard_notice", V: msg}}...)
		}
		obj = withJournalWarning(obj, res.JournalWarning)
		if res.Manifest != nil {
			if res.Manifest.ShortcutPath != "" {
				obj = append(obj, cli.Obj{{K: "shortcut_path", V: res.Manifest.ShortcutPath}}...)
			}
			if res.Manifest.PluginDir != "" {
				obj = append(obj, cli.Obj{{K: "plugin_dir", V: res.Manifest.PluginDir}}...)
			}
			if res.Manifest.MarketplaceDir != "" {
				obj = append(obj, cli.Obj{{K: "marketplace_dir", V: res.Manifest.MarketplaceDir}}...)
			}
			if res.Manifest.ScheduledTask != "" {
				obj = append(obj, cli.Obj{{K: "scheduled_task", V: res.Manifest.ScheduledTask}}...)
			}
		}
		s.PrintJSON(obj)
		return 0, nil
	}

	s.Println(cli.Format(cli.InstallTextDone, "prog", cli.Prog, "exe", res.ExePath, "manifest", res.ManifestPath))
	if enableAutostart {
		s.Println(cli.Format(cli.InstallTextAutostartOn, "prog", cli.Prog))
	}
	if linuxRes != nil && linuxRes.LingerHint != "" {
		s.Eprintln(linuxRes.LingerHint)
	}
	if opts.InstallPlugin {
		s.Println(cli.Format(cli.InstallTextPluginInstalled, "prog", cli.Prog, "exe", res.ExePath))
		if !res.PluginRegistered {
			s.Eprintln(cli.Format(cli.InstallTextPluginNotRegistered, "prog", cli.Prog))
		}
	}
	if msg := formatAgyGuardNotice(res.AgyGuardNoticeKind, res.AgyGuardNoticeFile); msg != "" {
		s.Eprintln(msg)
	}
	printJournalWarning(s, res.JournalWarning)
	return 0, nil
}

// macExecutable is the running program itself. macOS names it by the path it was started with, which can be the command's
// link, and install and update refuse links.
func macExecutable() (string, error) {
	exe, err := executablePathFunc()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func runInstallDarwin(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	// Refuse root fail-closed BEFORE any prompt or disk write.
	if err := macRefuseRootFunc(); err != nil {
		return 0, mapInstallError(err)
	}

	// --no-autostart unloads and removes ONLY the LaunchAgent (idempotent), keeping the .app intact.
	if a.Bool("--no-autostart") {
		appsDir := installHooks.macAppsDir
		if d := a.Val("--dir"); d != nil && strings.TrimSpace(*d) != "" {
			appsDir = strings.TrimSpace(*d)
		}
		res, err := macDisableAutostartFunc(install.MacDisableAutostartOptions{
			AppsDir:           appsDir,
			LaunchAgentsDir:   installHooks.macLaunchAgentsDir,
			LaunchAgentRunner: installHooks.launchAgentRunner,
		})
		if err != nil {
			return 0, mapInstallError(err)
		}
		if asJSON {
			s.PrintJSON(append(cli.Obj{
				{K: "v", V: cli.JSONVersion},
				{K: "ok", V: true},
				{K: "launch_agent_installed", V: false},
				{K: "launch_agent_removed", V: res.LaunchAgentRemoved},
				{K: "launch_agent_label", V: res.LaunchAgentLabel},
				{K: "launch_agent_plist_path", V: res.LaunchAgentPlistPath},
				{K: "path_modified", V: false},
			}, keptEntriesJSON(res.KeptEntries)...))
			return 0, nil
		}
		s.Println(cli.Format(cli.InstallTextMacAutostartHint, "prog", cli.Prog))
		sayKeptEntries(s, res.KeptEntries)
		return 0, nil
	}

	appsDir := installHooks.macAppsDir
	if d := a.Val("--dir"); d != nil && strings.TrimSpace(*d) != "" {
		appsDir = strings.TrimSpace(*d)
	}

	sourceExe := installHooks.sourceExe
	if sourceExe == "" {
		exe, err := macExecutable()
		if err != nil {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.InstallTextFailed, "prog", cli.Prog, "code", "unsafe_path"),
			}
		}
		sourceExe = exe
	}

	installLA := false
	consent := false
	switch {
	case a.Bool("--no-launch-agent"):
		installLA = false
		consent = false
	case a.Bool("--autostart"):
		// Explicit --autostart opts in to LaunchAgent autostart (DECISION #3486-Y (A)).
		installLA = true
		consent = true
	case a.Bool("--yes"), asJSON, !stdinIsTTYFunc():
		// DECISION #3486-Y (A): plain --yes covers installing the app ONLY and NEVER grants
		// LaunchAgent autostart consent; non-TTY runs without --autostart install without autostart.
		installLA = false
		consent = false
	default:
		fmt.Fprint(s.Err, install.PromptLaunchAgentConsent+" ")
		r := bufio.NewReader(stdinReaderFunc())
		line, readErr := r.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return 0, mapInstallError(readErr)
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "y" || ans == "yes" {
			installLA = true
			consent = true
		}
	}

	res, err := macInstallRunFunc(install.MacInstallOptions{
		AppsDir:            appsDir,
		CLISymlinkPath:     installHooks.macCLISymlinkPath,
		LaunchAgentsDir:    installHooks.macLaunchAgentsDir,
		LogsDir:            installHooks.macLogsDir,
		SourceExe:          sourceExe,
		Version:            cli.Version,
		InstallLaunchAgent: installLA,
		LaunchAgentConsent: consent,
		LaunchAgentRunner:  installHooks.launchAgentRunner,
		SkipCLISymlink:     installHooks.macSkipCLISymlink,
		AgyPluginRoot:      installHooks.agyPluginRoot,
	})
	if err != nil {
		return 0, mapInstallError(err)
	}

	if asJSON {
		obj := cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "bundle_path", V: res.BundlePath},
			{K: "exe_path", V: res.BinaryPath},
			{K: "info_plist_path", V: res.InfoPlistPath},
			{K: "cli_symlink_path", V: res.CLISymlinkPath},
			{K: "launch_agent_installed", V: res.LaunchAgentInstalled},
			{K: "launch_agent_label", V: res.LaunchAgentLabel},
			{K: "launch_agent_plist_path", V: res.LaunchAgentPlistPath},
			{K: "path_modified", V: false},
		}
		if msg := formatAgyGuardNotice(res.AgyGuardNoticeKind, res.AgyGuardNoticeFile); msg != "" {
			obj = append(obj, cli.Obj{{K: "agy_guard_notice", V: msg}}...)
		}
		if res.DesktopAppKept {
			obj = append(obj, cli.Obj{{K: "desktop_app_kept", V: true}}...)
		}
		s.PrintJSON(obj)
		return 0, nil
	}

	if res.DesktopAppKept {
		s.Println(cli.Format(cli.InstallTextMacAppKept, "prog", cli.Prog, "bundle", res.BundlePath))
	} else {
		s.Println(cli.Format(cli.InstallTextMacDone, "prog", cli.Prog, "bundle", res.BundlePath, "exe", res.BinaryPath))
	}
	if res.CLISymlinkPath != "" {
		s.Println(cli.Format(cli.InstallTextMacCLILinked, "prog", cli.Prog, "link", res.CLISymlinkPath))
	}
	if res.LaunchAgentInstalled {
		s.Println(cli.Format(cli.InstallTextMacLaunchAgentOn, "prog", cli.Prog, "label", res.LaunchAgentLabel, "plist", res.LaunchAgentPlistPath))
	} else {
		s.Println(cli.Format(cli.InstallTextMacAutostartHint, "prog", cli.Prog))
	}
	if msg := formatAgyGuardNotice(res.AgyGuardNoticeKind, res.AgyGuardNoticeFile); msg != "" {
		s.Eprintln(msg)
	}
	return 0, nil
}

func formatAgyGuardNotice(kind, path string) string {
	if path == "" {
		return ""
	}
	switch kind {
	case "behind_link":
		return cli.Format(cli.InstallTextAgyGuardBehindLinkNotice, "prog", cli.Prog, "path", path)
	case "read_only":
		return cli.Format(cli.InstallTextAgyGuardReadOnlyNotice, "prog", cli.Prog, "path", path)
	default:
		return ""
	}
}

func mapInstallError(err error) error {
	var notOurs *install.MacBundleNotOursError
	var de *install.DowngradeError
	if errors.As(err, &de) {
		return &cli.Refusal{
			Code: "downgrade_refused",
			Message: cli.Format(install.InstallTextDowngradeRefused,
				"prog", cli.Prog,
				"installed", de.Installed,
				"dir", de.InstallDir,
				"source", de.Source,
			),
		}
	}
	switch {
	case errors.As(err, &notOurs):
		return &cli.Refusal{
			Code:    "unsafe_path",
			Message: cli.Format(cli.InstallTextMacNotOurs, "prog", cli.Prog, "bundle", notOurs.BundlePath),
		}
	case errors.Is(err, install.ErrLaunchAgentRefusedAsRoot):
		return &cli.Refusal{
			Code:    "refused_as_root",
			Message: cli.Format(cli.InstallTextMacRefusedAsRoot, "prog", cli.Prog),
		}
	case errors.Is(err, install.ErrLaunchAgentConsentRequired):
		return &cli.Refusal{
			Code:    "consent_required",
			Message: install.MsgLaunchAgentConsentRequired,
		}
	}
	details := installErrorDetails(err)
	var re *install.ReplaceError
	var undo *install.RestoreError
	var rolled *install.InstallRollbackError
	if errors.As(err, &re) && re.OldRuns && !errors.As(err, &undo) && !errors.As(err, &rolled) { // its text says that all is as before
		return &cli.Refusal{Code: "old_version_running", Details: details,
			Message: cli.Format(cli.InstallTextOldRuns, "prog", cli.Prog)}
	}
	code := "install_failed"
	switch {
	case errors.Is(err, install.ErrUnsafePath):
		code = "unsafe_path"
	case errors.Is(err, install.ErrManifestInvalid):
		code = "manifest_invalid"
	case errors.Is(err, install.ErrUnsupportedOS):
		code = "unsupported_os"
	case errors.Is(err, install.ErrUnsafeLaunchAgent):
		code = "unsafe_launchagent"
	case errors.Is(err, install.ErrLaunchAgentLabelDenied):
		code = "launchagent_label_denied"
	case errors.Is(err, install.ErrInvalidBundleSpec):
		code = "invalid_bundle_spec"
	case errors.Is(err, install.ErrUnsafeTask):
		code = "unsafe_task"
	case errors.Is(err, install.ErrTaskNameDenied):
		code = "task_name_denied"
	case errors.Is(err, install.ErrDowngradeRefused):
		code = "downgrade_refused"
	case errors.Is(err, install.ErrVersionUnknown):
		code = "version_unknown"
	case errors.Is(err, install.ErrBundleIncomplete):
		code = "bundle_incomplete"
	case errors.Is(err, install.ErrChecksumMismatch):
		code = "checksum_mismatch"
	case errors.Is(err, install.ErrSourceUntrusted):
		code = "source_untrusted"
	}
	return &cli.Refusal{
		Code:    code,
		Message: cli.Format(cli.InstallTextFailed, "prog", cli.Prog, "code", code),
		Details: details,
	}
}

// installErrorDetails is what the system said, for --json: the step, a4sx's own file names without their folder and the
// error number. nil when it isn't a failed file operation.
func installErrorDetails(err error) cli.Obj {
	var d cli.Obj
	add := func(k string, v any) { d = append(d, cli.Obj{{K: k, V: v}}...) }
	name := func(k, p string) {
		if b := filepath.Base(p); strings.HasPrefix(b, "a4sx") || b == install.ManifestFileName {
			add(k, b)
		}
	}
	var le *os.LinkError
	var pe *os.PathError
	switch {
	case errors.As(err, &le):
		add("step", le.Op)
		name("file", le.Old)
		name("to", le.New)
	case errors.As(err, &pe):
		add("step", pe.Op)
		name("file", pe.Path)
	default:
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		add("errno", int(errno))
	}
	var re *install.ReplaceError
	if errors.As(err, &re) {
		add("prev_write_errno", re.Prev.Write)
		add("prev_alone_errno", re.Prev.Alone)
		add("prev_runs", re.OldRuns)
	}
	var undo *install.RestoreError
	if errors.As(err, &undo) {
		n := -1
		if errors.As(undo.Undo, &errno) {
			n = int(errno)
		}
		add("restored", false)
		add("restore_errno", n)
	}
	return d
}
