package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

type updateTestHooks struct {
	macAppsDir             string
	macCLISymlinkPath      string
	macLaunchAgentsDir     string
	macSkipCLISymlink      bool
	launchAgentRunner      install.LaunchAgentRunner
	agyPluginRoot          string
	journalPath            string
	linuxSystemdConfigHome string
	linuxSystemdStateHome  string
	linuxOwnUnit           string
	linuxCellBusyCheck     func(cellName, stateHome string) bool
	systemdRunner          install.SystemdRunner
}

// Test seams for cmd/a4sx unit tests (production always uses the real defaults).
var (
	updateRunFunc      = update.Run
	macUpdateApplyFunc = install.ApplyMacOSUpdate
	updateHooks        updateTestHooks
	executablePathFunc = os.Executable
)

func init() {
	// Self-update must never trigger legacy config migration or rewrite amdx.json.
	nothingFirst["update"] = true
	register("update", cmdUpdate)
}

func cmdUpdate(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " update",
		Bools: []string{"--allow-downgrade", "--json"},
		Vals:  []string{"--version", "--base"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runUpdate(js, a, true)
		}), nil
	}
	return runUpdate(s, a, false)
}

func resolveUpdateBase(flagVal *string) (string, error) {
	raw := ""
	if flagVal != nil {
		raw = strings.TrimSpace(*flagVal)
		if raw == "" {
			return "", &cli.Refusal{
				Code:    "invalid_base_url",
				Message: cli.Format(cli.UpdateTextInvalidBase, "prog", cli.Prog, "base", "''"),
			}
		}
	} else if envVal := cli.Env("BASE"); envVal != "" {
		raw = envVal
	} else {
		raw = cli.DefaultBase
	}

	candidate := raw
	if !strings.Contains(candidate, "://") {
		host, why := cli.BaseHost(candidate)
		if why != "" {
			return "", &cli.Refusal{
				Code:    "invalid_base_url",
				Message: cli.Format(cli.UpdateTextInvalidBase, "prog", cli.Prog, "base", raw),
			}
		}
		candidate = "https://" + host
	}

	u, err := update.ValidateBaseURL(candidate, false)
	if err != nil {
		if errors.Is(err, update.ErrInsecureURL) {
			return "", &cli.Refusal{
				Code:    "insecure_url",
				Message: cli.Format(cli.UpdateTextInsecureURL, "prog", cli.Prog, "base", raw),
			}
		}
		return "", &cli.Refusal{
			Code:    "invalid_base_url",
			Message: cli.Format(cli.UpdateTextInvalidBase, "prog", cli.Prog, "base", raw),
		}
	}
	return u.String(), nil
}

// effectiveUpdateVersion resolves the unstamped Go dev placeholder ("0.0.0-go") to the
// mirrored amdx release version (matching `a4sx --version`), while preserving explicit
// stamped versions and empty/non-semver test fixtures verbatim.
func effectiveUpdateVersion() string {
	if cli.Version == "0.0.0-go" {
		return cli.AmdxVersion
	}
	return cli.Version
}

func runUpdate(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	curVer := effectiveUpdateVersion()
	if targetOSFunc() == "darwin" {
		if err := macRefuseRootFunc(); err != nil {
			return 0, mapUpdateError(err, "", curVer, "")
		}
	}
	allowDowngrade := a.Bool("--allow-downgrade")

	targetVer := ""
	if v := a.Val("--version"); v != nil {
		targetVer = strings.TrimSpace(*v)
		if _, err := release.ParseSemver(targetVer); err != nil {
			return 0, &cli.Refusal{
				Code:    "invalid_version",
				Message: cli.Format(cli.UpdateTextBadVersion, "prog", cli.Prog, "given", targetVer),
			}
		}
		if err := precheckTargetVersion(curVer, targetVer, allowDowngrade); err != nil {
			return 0, mapUpdateError(err, "", curVer, targetVer)
		}
	}

	baseURL, err := resolveUpdateBase(a.Val("--base"))
	if err != nil {
		return 0, err
	}

	program := executablePathFunc
	if targetOSFunc() == "darwin" {
		program = macExecutable
	}
	exePath, err := program()
	if err != nil {
		return 0, &cli.Refusal{
			Code:    "unsafe_path",
			Message: cli.Format(cli.UpdateTextUnsafePath, "prog", cli.Prog),
		}
	}

	var beforeStart func() error
	if targetOSFunc() == "darwin" {
		beforeStart = func() error { return install.CheckMacUpdate(updateHooks.macAppsDir, exePath) }
	}

	// Never override GOOS/GOARCH from CLI flags; always use runtime platform and pinned keys only.
	// Default `a4sx update` (no explicit --version) runs in automatic/non-override mode so a
	// rolled-back version listed in bad_versions is not silently re-installed; explicit
	// `a4sx update --version <v>` sets Automatic=false (AllowBadVersion=true) for manual retry.
	res, err := updateRunFunc(context.Background(), update.Options{
		BaseURL:           baseURL,
		ExePath:           exePath,
		CurrentVersion:    curVer,
		TargetVersion:     targetVer,
		AllowDowngrade:    allowDowngrade,
		AllowInsecureHTTP: false,
		TrustKeys:         nil,
		UserAgent:         cli.Prog + "/" + curVer,
		AgyPluginRoot:     updateHooks.agyPluginRoot,
		BeforeStart:       beforeStart,
		JournalPath:       updateHooks.journalPath,
		Automatic:         targetVer == "",
	})
	if r := journalInUse(err, asJSON); r != nil {
		return 0, r
	}
	if err != nil {
		if targetOSFunc() == "windows" && errors.Is(err, update.ErrPlatformNotServed) {
			// Nothing was updated and the person has to do something: exit status 1 and "ok": false, with or
			// without --version. 0 stays for "up to date" and "really updated".
			msg, byApp := winDesktopUpdateMessage(exePath)
			return 0, &cli.Refusal{
				Code:    "platform_not_served",
				Message: msg,
				JSONFields: cli.Obj{
					{K: "ok", V: false},
					{K: "managed_by", V: "desktop_app"},
					{K: "installed_by_app", V: byApp},
				},
			}
		}
		return 0, mapUpdateError(err, baseURL, curVer, targetVer)
	}

	var macRes *install.MacUpdateResult
	if targetOSFunc() == "darwin" {
		macRes, err = macUpdateApplyFunc(install.MacUpdateOptions{
			AppsDir:           updateHooks.macAppsDir,
			CLISymlinkPath:    updateHooks.macCLISymlinkPath,
			LaunchAgentsDir:   updateHooks.macLaunchAgentsDir,
			SourceExe:         res.ExePath,
			Version:           res.Version,
			LaunchAgentRunner: updateHooks.launchAgentRunner,
			SkipCLISymlink:    updateHooks.macSkipCLISymlink,
			AgyPluginRoot:     updateHooks.agyPluginRoot,
		})
		if err != nil {
			return 0, mapUpdateError(err, baseURL, curVer, targetVer)
		}
	}
	noticeKind, noticeFile := res.AgyGuardNoticeKind, res.AgyGuardNoticeFile
	if macRes != nil && macRes.AgyGuardNoticeKind != "" {
		noticeKind, noticeFile = macRes.AgyGuardNoticeKind, macRes.AgyGuardNoticeFile
	} else if macRes == nil && noticeKind == "" && res.ExePath != "" {
		refRes, _ := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{
			PluginRoot:   updateHooks.agyPluginRoot,
			ExePath:      res.ExePath,
			ReplacedExes: []string{exePath, res.PrevPath},
		})
		switch {
		case refRes.LegacyGuardBehindLink:
			noticeKind, noticeFile = "behind_link", refRes.HooksFile
		case refRes.LegacyGuardReadOnly:
			noticeKind, noticeFile = "read_only", refRes.HooksFile
		}
	}

	var linuxWatchdogRestarted bool
	var linuxCellsRestarted []string
	var linuxCellsDeferred []string
	var linuxSelfUnit string
	linuxCellOpts := install.LinuxCellRestartOptions{
		ConfigHome: updateHooks.linuxSystemdConfigHome,
		StateHome:  updateHooks.linuxSystemdStateHome,
		OwnUnit:    updateHooks.linuxOwnUnit,
		BusyCheck:  updateHooks.linuxCellBusyCheck,
		Runner:     updateHooks.systemdRunner,
	}
	if targetOSFunc() == "linux" && res.ExePath != "" {
		if restarted, _ := install.RestartLinuxWatchdogIfActive(install.LinuxWatchdogOptions{
			ConfigHome: updateHooks.linuxSystemdConfigHome,
			Runner:     updateHooks.systemdRunner,
		}); restarted {
			linuxWatchdogRestarted = true
		}
		if cellRes, _ := install.RestartLinuxCellUnits(linuxCellOpts); cellRes != nil {
			linuxCellsRestarted = cellRes.Restarted
			linuxCellsDeferred = cellRes.Deferred
			linuxSelfUnit = cellRes.OwnUnit
		}
	}

	keyID := ""
	if res.Manifest != nil {
		keyID = res.Manifest.KeyID
	}
	if asJSON {
		obj := cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "version", V: res.Version},
			{K: "previous_version", V: curVer},
			{K: "exe_path", V: res.ExePath},
			{K: "prev_path", V: res.PrevPath},
			{K: "key_id", V: keyID},
			{K: "sha256", V: res.Artifact.SHA256},
			{K: "restart_required", V: !linuxWatchdogRestarted && len(linuxCellsRestarted) == 0 && len(linuxCellsDeferred) == 0 && linuxSelfUnit == ""},
		}
		if linuxWatchdogRestarted {
			obj = append(obj, cli.Obj{{K: "systemd_watchdog_restarted", V: true}}...)
		}
		if len(linuxCellsRestarted) > 0 {
			obj = append(obj, cli.Obj{{K: "systemd_cells_restarted", V: linuxCellsRestarted}}...)
		}
		if len(linuxCellsDeferred) > 0 {
			obj = append(obj, cli.Obj{{K: "systemd_cells_deferred", V: linuxCellsDeferred}}...)
		}
		if linuxSelfUnit != "" {
			obj = append(obj, cli.Obj{{K: "systemd_self_restart_scheduled", V: linuxSelfUnit}}...)
		}
		if macRes != nil {
			obj = append(obj, cli.Obj{
				{K: "bundle_path", V: macRes.BundlePath},
				{K: "launch_agent_restarted", V: macRes.LaunchAgentRestarted},
			}...)
		}
		if msg := formatAgyGuardNotice(noticeKind, noticeFile); msg != "" {
			obj = append(obj, cli.Obj{{K: "agy_guard_notice", V: msg}}...)
		}
		s.PrintJSON(withJournalWarning(obj, res.JournalWarning))
		if linuxSelfUnit != "" {
			_ = install.ScheduleLinuxCellSelfRestart(linuxSelfUnit, linuxCellOpts)
		}
		return 0, nil
	}

	if keyID != "" {
		s.Println(cli.Format(cli.UpdateTextSigVerified, "prog", cli.Prog, "version", res.Version, "key_id", keyID))
	}
	s.Println(cli.Format(cli.UpdateTextDone, "prog", cli.Prog, "version", res.Version, "exe", res.ExePath))
	if shouldPrintGoBackHint(curVer, res.Version, updateHooks.journalPath) {
		s.Println(cli.Format(cli.UpdateTextGoBackHint, "prev", strings.TrimSpace(curVer)))
	}
	if macRes != nil && macRes.LaunchAgentRestarted {
		s.Println(cli.Format(cli.UpdateTextMacLaunchAgentRestarted, "prog", cli.Prog, "label", install.WatchdogLaunchAgentLabel))
	}
	if msg := formatAgyGuardNotice(noticeKind, noticeFile); msg != "" {
		s.Eprintln(msg)
	}
	printJournalWarning(s, res.JournalWarning)
	if linuxSelfUnit != "" {
		_ = install.ScheduleLinuxCellSelfRestart(linuxSelfUnit, linuxCellOpts)
	}
	return 0, nil
}

func shouldPrintGoBackHint(prevVer, newVer, journalPath string) bool {
	prev := strings.TrimSpace(prevVer)
	next := strings.TrimSpace(newVer)
	if prev == "" || prev == next {
		return false
	}
	if _, err := release.ParseSemver(prev); err != nil {
		return false
	}
	if cmp, err := release.CompareSemver(prev, release.ReleaseFloor); err == nil && cmp < 0 {
		return false
	}
	jPath := strings.TrimSpace(journalPath)
	if jPath == "" {
		jPath = install.ResolveDesktopJournalPath()
	}
	bad, err := updatejournal.IsBadVersion(jPath, prev)
	if err == nil && bad {
		return false
	}
	return true
}

func precheckTargetVersion(curVer, targetVer string, allowDowngrade bool) error {
	tgt, err := release.ParseSemver(targetVer)
	if err != nil {
		return err
	}
	floor, err := release.ParseSemver(release.ReleaseFloor)
	if err != nil {
		return err
	}
	if tgt.Compare(floor) < 0 {
		return release.ErrBelowFloor
	}
	if _, err := release.ParseSemver(curVer); err == nil {
		return release.CheckVersionPolicy(curVer, targetVer, allowDowngrade)
	}
	return nil
}

// winDesktopExe is the desktop app's program (install.TrayExeName on Windows).
const winDesktopExe = "a4sx-mesh.exe"

// isDesktopAppInstall says whether the desktop app belongs to the a4sx.exe at exePath: its program is in the same
// folder, or the folder's install record lists it. The record alone proves nothing: `a4sx install` writes one too.
func isDesktopAppInstall(exePath string) bool {
	if exePath == "" {
		return false
	}
	dir := filepath.Dir(exePath)
	if fi, err := os.Stat(filepath.Join(dir, winDesktopExe)); err == nil && !fi.IsDir() {
		return true
	}
	m, err := install.ReadManifest(filepath.Join(dir, install.ManifestFileName))
	if err != nil {
		return false
	}
	for _, f := range m.Files {
		if strings.EqualFold(f[strings.LastIndexAny(f, `\/`)+1:], winDesktopExe) {
			return true
		}
	}
	return false
}

func winDesktopUpdateMessage(exePath string) (string, bool) {
	if isDesktopAppInstall(exePath) {
		return cli.Format(cli.UpdateTextWinDesktopApp, "prog", cli.Prog), true
	}
	return cli.Format(cli.UpdateTextWinDesktopAppDownload, "prog", cli.Prog), false
}

func mapUpdateError(err error, baseURL, curVer, targetVer string) error {
	if re, ok := update.IsRollbackError(err); ok {
		if re.RestoreErr != nil {
			return &cli.Refusal{
				Code: "rollback_failed",
				Message: cli.Format(cli.UpdateTextRollbackFailed,
					"prog", cli.Prog, "prev", re.PrevPath, "failed", re.FailedPath),
			}
		}
		return &cli.Refusal{
			Code: "self_check_failed",
			Message: cli.Format(cli.UpdateTextRollbackRestored,
				"prog", cli.Prog, "failed", re.FailedPath),
		}
	}

	platform := runtime.GOOS + "/" + runtime.GOARCH
	if pk, pkErr := release.PlatformKey(runtime.GOOS, runtime.GOARCH); pkErr == nil {
		platform = pk
	}

	switch {
	case errors.Is(err, update.ErrPlatformNotServed):
		return &cli.Refusal{
			Code:    "platform_not_served",
			Message: cli.Format(cli.UpdateTextPlatformNotServed, "prog", cli.Prog, "platform", platform),
		}
	case errors.Is(err, release.ErrInvalidVersion):
		return &cli.Refusal{
			Code:    "invalid_version",
			Message: cli.Format(cli.UpdateTextBadVersion, "prog", cli.Prog, "given", targetVer),
		}
	case errors.Is(err, release.ErrBelowFloor):
		return &cli.Refusal{
			Code: "below_floor",
			Message: cli.Format(cli.UpdateTextBelowFloor,
				"prog", cli.Prog, "new", targetVer, "floor", release.ReleaseFloor, "cur", curVer),
		}
	case errors.Is(err, release.ErrDowngrade):
		return &cli.Refusal{
			Code: "downgrade",
			Message: cli.Format(cli.UpdateTextDowngrade,
				"prog", cli.Prog, "new", targetVer, "cur", curVer),
		}
	case errors.Is(err, update.ErrInsecureURL):
		return &cli.Refusal{
			Code:    "insecure_url",
			Message: cli.Format(cli.UpdateTextInsecureURL, "prog", cli.Prog, "base", baseURL),
		}
	case errors.Is(err, update.ErrInvalidBaseURL):
		return &cli.Refusal{
			Code:    "invalid_base_url",
			Message: cli.Format(cli.UpdateTextInvalidBase, "prog", cli.Prog, "base", baseURL),
		}
	case errors.Is(err, update.ErrRedirectRefused):
		return &cli.Refusal{
			Code:    "redirect_refused",
			Message: cli.Format(cli.UpdateTextRedirect, "base", baseURL, "st", "3xx", "prog", cli.Prog, "hint", ""),
		}
	case errors.Is(err, update.ErrUpdateLocked):
		return &cli.Refusal{
			Code:    "update_locked",
			Message: cli.Format(cli.UpdateTextLocked, "prog", cli.Prog),
		}
	case errors.Is(err, install.ErrLaunchAgentRefusedAsRoot):
		return &cli.Refusal{
			Code:    "refused_as_root",
			Message: cli.Format(cli.UpdateTextMacRefusedAsRoot, "prog", cli.Prog),
		}
	case errors.Is(err, install.ErrMacUpdateInApp):
		return &cli.Refusal{
			Code:    "update_in_app",
			Message: cli.Format(cli.UpdateTextMacInApp, "prog", cli.Prog),
		}
	case errors.Is(err, install.ErrUnsafeLaunchAgent):
		return &cli.Refusal{
			Code:    "unsafe_launchagent",
			Message: cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", "unsafe_launchagent"),
		}
	case errors.Is(err, install.ErrInvalidBundleSpec):
		return &cli.Refusal{
			Code:    "invalid_bundle_spec",
			Message: cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", "invalid_bundle_spec"),
		}
	case errors.Is(err, update.ErrUnsafePath), errors.Is(err, install.ErrUnsafePath):
		return &cli.Refusal{
			Code:    "unsafe_path",
			Message: cli.Format(cli.UpdateTextUnsafePath, "prog", cli.Prog),
		}
	case errors.Is(err, update.ErrBinaryTooLarge):
		return &cli.Refusal{
			Code:    "binary_too_large",
			Message: cli.Format(cli.UpdateTextBinaryTooLarge, "prog", cli.Prog),
		}
	case errors.Is(err, update.ErrInvalidArchive):
		return &cli.Refusal{
			Code:    "invalid_archive",
			Message: cli.Format(cli.UpdateTextInvalidArchive, "prog", cli.Prog),
		}
	case errors.Is(err, update.ErrHTTPStatus):
		return &cli.Refusal{
			Code:    "http_status",
			Message: cli.Format(cli.UpdateTextOther, "st", "error", "base", baseURL),
		}
	case errors.Is(err, release.ErrBadSignature),
		errors.Is(err, release.ErrInvalidSig),
		errors.Is(err, release.ErrUnknownKey),
		errors.Is(err, release.ErrTestKeyRefused),
		errors.Is(err, release.ErrInvalidManifest),
		errors.Is(err, release.ErrStaleManifest),
		errors.Is(err, release.ErrVersionMismatch),
		errors.Is(err, release.ErrManifestHashMismatch),
		errors.Is(err, release.ErrArtifactMismatch),
		errors.Is(err, release.ErrMissingInput),
		errors.Is(err, release.ErrOversized),
		errors.Is(err, release.ErrTargetNotFound):
		code := releaseErrCode(err)
		why := cli.Format(cli.UpdateTextSigWhyBad, "code", code, "prog", cli.Prog)
		return &cli.Refusal{
			Code:    code,
			Message: cli.Format(cli.UpdateTextSigRefused, "prog", cli.Prog, "why", why, "cur", curVer),
		}
	case errors.Is(err, updatejournal.ErrBadVersion):
		return &cli.Refusal{
			Code:    "bad_version",
			Message: cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", "bad_version"),
		}
	case errors.Is(err, updatejournal.ErrPendingUpdate):
		return &cli.Refusal{
			Code:    "pending_update",
			Message: cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", "pending_update"),
		}
	case errors.Is(err, update.ErrSelfCheckFailed):
		return &cli.Refusal{
			Code:    "self_check_failed",
			Message: cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", "self_check_failed"),
		}
	}

	var uerr *url.Error
	if errors.As(err, &uerr) {
		return &cli.Refusal{
			Code:    "unreachable",
			Message: cli.Format(cli.UpdateTextUnreachable, "base", baseURL),
		}
	}

	return &cli.Refusal{
		Code:    "update_failed",
		Message: cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", "update_failed"),
	}
}

func releaseErrCode(err error) string {
	switch {
	case errors.Is(err, release.ErrBadSignature):
		return "bad_signature"
	case errors.Is(err, release.ErrInvalidSig):
		return "invalid_signature"
	case errors.Is(err, release.ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, release.ErrTestKeyRefused):
		return "test_key_refused"
	case errors.Is(err, release.ErrInvalidManifest):
		return "invalid_manifest"
	case errors.Is(err, release.ErrStaleManifest):
		return "stale_manifest"
	case errors.Is(err, release.ErrVersionMismatch):
		return "version_mismatch"
	case errors.Is(err, release.ErrManifestHashMismatch):
		return "manifest_hash_mismatch"
	case errors.Is(err, release.ErrArtifactMismatch):
		return "artifact_mismatch"
	case errors.Is(err, release.ErrMissingInput):
		return "missing_input"
	case errors.Is(err, release.ErrOversized):
		return "oversized_manifest"
	case errors.Is(err, release.ErrTargetNotFound):
		return "target_not_found"
	default:
		return "verification_failed"
	}
}
