package status

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

const (
	webView2OfficialDownloadURL = "https://developer.microsoft.com/en-us/microsoft-edge/webview2/"
	openCodeDocsURL             = "https://opencode.ai/docs/"
	maxCellsJSONBytes           = 16 << 20
)

// RepairMode classifies how a fault is handled (auto, one_click, or guidance).
type RepairMode string

const (
	RepairModeAuto     RepairMode = "auto"
	RepairModeOneClick RepairMode = "one_click"
	RepairModeGuidance RepairMode = "guidance"
)

// RepairAction describes a single typed, allowlisted action rendered on a RepairCard.
type RepairAction struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Kind          string `json:"kind"` // "rpc", "copy", "url", "settings", "modal"
	Target        string `json:"target,omitempty"`
	NeedsConfirm  bool   `json:"needs_confirm,omitempty"`
	ConfirmTitle  string `json:"confirm_title,omitempty"`
	ConfirmBody   string `json:"confirm_body,omitempty"`
	ConfirmLabel  string `json:"confirm_label,omitempty"`
	ConfirmDanger bool   `json:"confirm_danger,omitempty"`
}

// RepairCard is a strictly typed, privacy-safe repair or guidance entry for one fault.
// It never carries raw error strings, paths, tokens, usernames, or SIDs.
type RepairCard struct {
	FaultID int            `json:"fault_id"`
	Code    string         `json:"code"`
	Mode    RepairMode     `json:"mode"`
	Title   string         `json:"title"`
	Message string         `json:"message"`
	Actions []RepairAction `json:"actions,omitempty"`
}

// FaultContext supplies non-summary signals needed to classify all 20 H7 faults.
type FaultContext struct {
	PluginMutatorsEnabled      bool
	HelpMeBundleEnabled        bool
	OpenCodeOutdated           bool
	OpenCodePluginMissing      bool
	AuthExpired                bool
	AutostartOtherOrOff        bool
	WatchdogOff                bool
	CrashLoop                  bool
	CorruptCellsJSON           bool
	CorruptManifest            bool
	FolderPermissionsBroken    bool
	WakeBrakeActive            bool
	MissingCLINotice           *MissingCLINotice
	RollbackNotice             *RollbackNotice
	SpaceOrNonASCIIWindowsUser bool
	PushEnvMissingCell         string
}

var (
	repairNowFn         = func() time.Time { return time.Now().UTC() }
	openOSSettingsURLFn = openURLOS
	repairGOOSFn        = func() string { return runtime.GOOS }
)

func summaryHasError(s *supportbundle.Summary, code supportbundle.ErrorClass) bool {
	if s == nil {
		return false
	}
	if s.ErrorsSummary.LastInternalErrorClass == code {
		return true
	}
	if s.ConnectivityProbes.PublicEndpoint.ErrorClass == code {
		return true
	}
	if s.ErrorsSummary.RecentErrorCodes[code] > 0 {
		return true
	}
	for _, c := range s.ErrorsSummary.SnapshotErrorSources {
		if c == code {
			return true
		}
	}
	return false
}

// ClassifyFaults maps a redacted supportbundle.Summary and FaultContext to typed RepairCards
// covering all 20 H7 fault scenarios (3 auto, 7 one_click, 10 guidance) with zero security bypasses.
func ClassifyFaults(summary *supportbundle.Summary, ctx FaultContext) []RepairCard {
	var cards []RepairCard
	add := func(c RepairCard) { cards = append(cards, c) }
	helpMeAction := func() []RepairAction {
		if !ctx.HelpMeBundleEnabled {
			return nil
		}
		return []RepairAction{{ID: "help-me", Label: "Help me…", Kind: "modal", Target: "modal-help-me"}}
	}

	// ---- Auto-repair (3): #9, #15, #19
	if summary != nil && summary.ErrorsSummary.PortConflictDetected {
		add(RepairCard{
			FaultID: 9,
			Code:    "port_in_use",
			Mode:    RepairModeAuto,
			Title:   "Local port conflict",
			Message: "A local port was briefly busy, so a4sx retries automatically on loopback without touching other apps.",
			Actions: []RepairAction{{ID: "retry-attach", Label: "Retry", Kind: "rpc", Target: "AttachCell"}},
		})
	}
	if ctx.SpaceOrNonASCIIWindowsUser {
		add(RepairCard{
			FaultID: 15,
			Code:    "space_non_ascii_username",
			Mode:    RepairModeAuto,
			Title:   "Special characters in user folder",
			Message: "Your user folder path contains spaces or non-ASCII characters, so a4sx quotes it automatically.",
		})
	}
	if ctx.RollbackNotice != nil || (summary != nil && summary.HostServices.RollbackNoticePresent) {
		msg := "The latest update didn't start properly, so a4sx switched back to the previous version automatically."
		if ctx.RollbackNotice != nil && strings.TrimSpace(ctx.RollbackNotice.Message) != "" {
			msg = strings.TrimSpace(ctx.RollbackNotice.Message)
		}
		add(RepairCard{
			FaultID: 19,
			Code:    "rollback_notice_active",
			Mode:    RepairModeAuto,
			Title:   "Returned to the previous version",
			Message: msg,
			Actions: []RepairAction{{ID: "dismiss-rollback", Label: "Dismiss", Kind: "rpc", Target: "DismissRollbackNotice"}},
		})
	}

	// ---- 1-Click repair (7): #1, #7, #8, #11, #16, #17, #18
	if ctx.AuthExpired || summaryHasError(summary, supportbundle.ErrAuthExpired) {
		add(RepairCard{
			FaultID: 1,
			Code:    "auth_expired",
			Mode:    RepairModeOneClick,
			Title:   "Sign in again",
			Message: "Your session expired or was revoked, so sign in through your browser to reconnect.",
			Actions: []RepairAction{{ID: "sign-in-again", Label: "Sign in again", Kind: "rpc", Target: "StartLogin"}},
		})
	}
	if ctx.MissingCLINotice != nil || (summary != nil && summary.HostServices.MissingCLINoticePresent) {
		canSelf := (ctx.MissingCLINotice != nil && ctx.MissingCLINotice.CanInstallFromSelf) ||
			(summary != nil && summary.HostServices.MissingCLICanSelfReinstall)
		if canSelf {
			add(RepairCard{
				FaultID: 7,
				Code:    "missing_cli",
				Mode:    RepairModeOneClick,
				Title:   "a4sx command is missing",
				Message: "The installed a4sx helper is missing (antivirus may have quarantined it). Reinstall the verified copy.",
				Actions: []RepairAction{{ID: "install-again", Label: "Install again", Kind: "rpc", Target: "InstallAndEnableAutostart"}},
			})
		} else {
			add(RepairCard{
				FaultID: 7,
				Code:    "missing_cli",
				Mode:    RepairModeOneClick,
				Title:   "a4sx command is missing",
				Message: "The installed a4sx helper is missing. Download a fresh copy from the official page.",
				Actions: []RepairAction{{ID: "open-download", Label: TextMissingA4sxExeOpenDownloadButton, Kind: "url", Target: DefaultDownloadPageURL}},
			})
		}
	}
	if ctx.CorruptCellsJSON || (summary != nil && summary.CellsSummary.CellsJSONStatus == "corrupt") {
		add(RepairCard{
			FaultID: 8,
			Code:    "corrupt_cells_json",
			Mode:    RepairModeOneClick,
			Title:   "Damaged cell list",
			Message: "Your local cell list can't be read, and resetting keeps a backup copy before creating a clean empty list.",
			Actions: []RepairAction{
				{
					ID:            "reset-cells-json",
					Label:         "Reset damaged list…",
					Kind:          "rpc",
					Target:        "ResetCorruptCellsJSON",
					NeedsConfirm:  true,
					ConfirmTitle:  "Reset damaged cell list?",
					ConfirmBody:   "a4sx will keep a backup copy of the damaged cells.json file and replace it with an empty list. Nothing is deleted.",
					ConfirmLabel:  "Reset damaged list",
					ConfirmDanger: true,
				},
				{ID: "open-state-folder", Label: "Open state folder", Kind: "rpc", Target: "OpenStateFolder"},
			},
		})
	}
	if CellWakingUIEnabled && (ctx.WakeBrakeActive || (summary != nil && summary.CellsSummary.WakeBrakeActivePairs > 0)) {
		add(RepairCard{
			FaultID: 11,
			Code:    "wake_brake_active",
			Mode:    RepairModeOneClick,
			Title:   "Automatic wakes slowed down",
			Message: "The anti-loop brake paused rapid automatic wakes, and you can wait for it to recover or deliver now.",
			Actions: []RepairAction{{ID: "deliver-now", Label: "Deliver now", Kind: "rpc", Target: "DeliverWakeNow"}},
		})
	}
	folderBad := ctx.FolderPermissionsBroken || (summary != nil && (!summary.HostServices.FolderPrivacy.StateDirOK ||
		!summary.HostServices.FolderPrivacy.ConfigDirOK ||
		len(summary.HostServices.FolderPrivacy.IssueCodes) > 0))
	if folderBad {
		add(RepairCard{
			FaultID: 16,
			Code:    "folder_permissions_broken",
			Mode:    RepairModeOneClick,
			Title:   "Folder permissions are too open",
			Message: "Your a4sx state or config folders allow other accounts access and can be tightened to your account without admin rights.",
			Actions: []RepairAction{{
				ID:            "fix-folder-permissions",
				Label:         "Fix folder privacy…",
				Kind:          "rpc",
				Target:        "FixFolderPermissions",
				NeedsConfirm:  true,
				ConfirmTitle:  "Tighten folder privacy?",
				ConfirmBody:   "a4sx will tighten permissions on your own state and config folders so only your account can access them. It refuses links and folders owned by someone else.",
				ConfirmLabel:  "Fix folder privacy",
				ConfirmDanger: false,
			}},
		})
	}
	watchdogOff := ctx.WatchdogOff || (summary != nil && summary.HostServices.Watchdog.Supported && !summary.HostServices.Watchdog.Enabled)
	if ctx.AutostartOtherOrOff || watchdogOff {
		var acts []RepairAction
		if ctx.AutostartOtherOrOff {
			acts = append(acts, RepairAction{
				ID:            "use-this-copy",
				Label:         "Use this copy…",
				Kind:          "rpc",
				Target:        "SetLoginAutostart",
				NeedsConfirm:  true,
				ConfirmTitle:  "Start this copy when you sign in?",
				ConfirmBody:   "a4sx will update its own sign-in entry to launch this copy. Other apps are never changed.",
				ConfirmLabel:  "Use this copy",
				ConfirmDanger: false,
			})
		}
		if watchdogOff {
			acts = append(acts, RepairAction{ID: "turn-on-watchdog", Label: "Turn on watchdog", Kind: "rpc", Target: "SetWatchdog"})
		}
		add(RepairCard{
			FaultID: 17,
			Code:    "autostart_or_watchdog_off",
			Mode:    RepairModeOneClick,
			Title:   "Startup helper is off or points elsewhere",
			Message: "Turn on the watchdog or point sign-in startup to this copy so your cells stay healthy.",
			Actions: acts,
		})
	}
	if ctx.CrashLoop {
		acts := []RepairAction{
			{ID: "restart-cell", Label: "Restart cell", Kind: "rpc", Target: "AttachCell"},
			{ID: "stop-cell", Label: "Stop cell", Kind: "rpc", Target: "StopCellInMesh"},
		}
		acts = append(acts, helpMeAction()...)
		add(RepairCard{
			FaultID: 18,
			Code:    "crash_loop",
			Mode:    RepairModeOneClick,
			Title:   "A cell keeps restarting",
			Message: "A cell keeps restarting, so restart or stop it below or create a redacted support report.",
			Actions: acts,
		})
	}

	// ---- Guidance only (10): #2, #3, #4, #5, #6, #10, #12, #13, #14, #20
	if summary != nil && summary.Versions.WebView2Status == "missing" {
		add(RepairCard{
			FaultID: 2,
			Code:    "webview2_missing",
			Mode:    RepairModeGuidance,
			Title:   "WebView2 Runtime required",
			Message: "Install Microsoft Edge WebView2 Runtime from the official Microsoft page, then open a4sx Mesh again.",
			Actions: []RepairAction{{ID: "webview2-download", Label: "Open download page", Kind: "url", Target: webView2OfficialDownloadURL}},
		})
	}
	if summary != nil && summary.Versions.WebView2Status == "unsupported" {
		add(RepairCard{
			FaultID: 3,
			Code:    "webview2_unsupported",
			Mode:    RepairModeGuidance,
			Title:   "WebView2 Runtime is too old",
			Message: "Update Microsoft Edge WebView2 Runtime from the official Microsoft page, then open a4sx Mesh again.",
			Actions: []RepairAction{{ID: "webview2-update", Label: "Open download page", Kind: "url", Target: webView2OfficialDownloadURL}},
		})
	}
	if summaryHasError(summary, supportbundle.ErrTimeout) ||
		summaryHasError(summary, supportbundle.ErrNetworkUnreachable) ||
		summaryHasError(summary, supportbundle.ErrDNSFailed) {
		acts := []RepairAction{{ID: "check-again-net", Label: "Check again", Kind: "rpc", Target: "BuildSupportBundle"}}
		acts = append(acts, helpMeAction()...)
		add(RepairCard{
			FaultID: 4,
			Code:    "firewall_timeout",
			Mode:    RepairModeGuidance,
			Title:   "Couldn't reach session-exchange.com",
			Message: "A firewall or network filter may be blocking outbound connections to session-exchange.com.",
			Actions: acts,
		})
	}
	if summaryHasError(summary, supportbundle.ErrProxyAuthRequired) {
		add(RepairCard{
			FaultID: 5,
			Code:    "proxy_auth_required",
			Mode:    RepairModeGuidance,
			Title:   "Proxy sign-in required",
			Message: "Your network proxy asked for authentication, so check your system network proxy settings.",
			Actions: []RepairAction{
				{ID: "open-proxy-settings", Label: "Open network settings", Kind: "settings", Target: "network-proxy"},
				{ID: "check-again-proxy", Label: "Check again", Kind: "rpc", Target: "BuildSupportBundle"},
			},
		})
	}
	if summaryHasError(summary, supportbundle.ErrTLSError) {
		acts := helpMeAction()
		acts = append(acts, RepairAction{ID: "check-again-tls", Label: "Check again", Kind: "rpc", Target: "BuildSupportBundle"})
		add(RepairCard{
			FaultID: 6,
			Code:    "tls_error",
			Mode:    RepairModeGuidance,
			Title:   "Secure connection failed",
			Message: "a4sx stopped connecting because the certificate for session-exchange.com could not be verified.",
			Actions: acts,
		})
	}
	if ctx.OpenCodeOutdated || ctx.OpenCodePluginMissing {
		acts := []RepairAction{{ID: "opencode-guide", Label: "Open OpenCode guide", Kind: "url", Target: openCodeDocsURL}}
		if ctx.OpenCodePluginMissing {
			if ctx.PluginMutatorsEnabled {
				acts = append(acts, RepairAction{ID: "install-opencode-plugin", Label: "Install plugin", Kind: "rpc", Target: "InstallPlugin"})
			} else {
				acts = append(acts, RepairAction{ID: "copy-opencode-plugin", Label: "Copy install command", Kind: "copy", Target: "a4sx plugin install opencode"})
			}
		}
		add(RepairCard{
			FaultID: 10,
			Code:    "opencode_outdated_or_no_plugin",
			Mode:    RepairModeGuidance,
			Title:   "OpenCode needs an update or plugin",
			Message: "Update OpenCode using its official guide because a4sx never modifies third-party app binaries.",
			Actions: acts,
		})
	}
	if (summary != nil && summary.Environment.DiskLow) || summaryHasError(summary, supportbundle.ErrDiskFull) {
		add(RepairCard{
			FaultID: 12,
			Code:    "disk_full",
			Mode:    RepairModeGuidance,
			Title:   "Disk is almost full",
			Message: "a4sx paused risky writes because disk space is low, so free up space and check again.",
			Actions: []RepairAction{
				{ID: "open-storage-settings", Label: "Open storage settings", Kind: "settings", Target: "storage"},
				{ID: "open-state-disk", Label: "Open state folder", Kind: "rpc", Target: "OpenStateFolder"},
				{ID: "check-again-disk", Label: "Check again", Kind: "rpc", Target: "BuildSupportBundle"},
			},
		})
	}
	if ctx.CorruptManifest || (summary != nil && summary.CellsSummary.ManifestStatus == "corrupt") {
		acts := []RepairAction{{ID: "manifest-download", Label: TextMissingA4sxExeOpenDownloadButton, Kind: "url", Target: DefaultDownloadPageURL}}
		acts = append(acts, helpMeAction()...)
		add(RepairCard{
			FaultID: 13,
			Code:    "corrupt_manifest",
			Mode:    RepairModeGuidance,
			Title:   "Install record can't be verified",
			Message: "a4sx refused to overwrite an unreadable install-manifest.json, so download a fresh copy from the official page.",
			Actions: acts,
		})
	}
	if (summary != nil && summary.ErrorsSummary.ClockSkewDetected) || summaryHasError(summary, supportbundle.ErrClockSkew) {
		add(RepairCard{
			FaultID: 14,
			Code:    "clock_skew",
			Mode:    RepairModeGuidance,
			Title:   "System clock is out of sync",
			Message: "Your computer's date or time looks out of sync, which breaks sign-in and messages until automatic time is enabled.",
			Actions: []RepairAction{
				{ID: "open-time-settings", Label: "Open Date & Time settings", Kind: "settings", Target: "date-time"},
				{ID: "check-again-clock", Label: "Check again", Kind: "rpc", Target: "BuildSupportBundle"},
			},
		})
	}
	if ctx.PushEnvMissingCell != "" || (summary != nil && summary.CellsSummary.PushEnvMissingCount > 0) {
		var acts []RepairAction
		msg := "This Antigravity chat is running without the push environment variable, so re-attach it with a4sx cell attach --as <cell>."
		if name := strings.TrimSpace(ctx.PushEnvMissingCell); name != "" && ValidateCellName(name) == nil {
			acts = append(acts, RepairAction{
				ID:     "copy-attach-cmd",
				Label:  "Copy command",
				Kind:   "copy",
				Target: "a4sx cell attach --as " + name,
			})
			msg = "This Antigravity chat is running without the push environment variable, so re-attach it with the command below."
		}
		add(RepairCard{
			FaultID: 20,
			Code:    "push_env_missing",
			Mode:    RepairModeGuidance,
			Title:   "Restart cell command to enable push",
			Message: msg,
			Actions: acts,
		})
	}

	return cards
}

// DetectCellsJSONStatus inspects stateDir/cells.json without modifying it or following
// symlinks/reparse points, returning "ok", "corrupt", "missing", or "unknown".
func DetectCellsJSONStatus(stateDir string) string {
	cleanDir := strings.TrimSpace(stateDir)
	if cleanDir == "" {
		return "unknown"
	}
	cellsPath := filepath.Join(cleanDir, "cells.json")
	fi, err := os.Lstat(cellsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "missing"
		}
		return "unknown"
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(cellsPath) {
		return "unknown"
	}
	if fi.Size() > maxCellsJSONBytes {
		return "unknown"
	}
	raw, err := os.ReadFile(cellsPath)
	if err != nil {
		return "unknown"
	}
	if !json.Valid(raw) {
		return "corrupt"
	}
	return "ok"
}

// DetectManifestStatus checks install-manifest.json in installDir without modifying it
// or following symlinks/reparse points. It distinguishes "corrupt" from "missing" so
// Fault #13 stays fail-closed in both RepairCards and the Help-me support bundle.
func DetectManifestStatus(installDir string) (string, string) {
	cleanDir := strings.TrimSpace(installDir)
	if cleanDir == "" {
		return "", "unknown"
	}
	exePath, ok, missing := CheckInstalledNativeCLI(cleanDir)
	switch {
	case ok:
		return exePath, "ok"
	case missing:
		return exePath, "exe_missing"
	default:
		manifestPath := filepath.Join(cleanDir, "install-manifest.json")
		if fi, err := os.Lstat(manifestPath); err == nil &&
			fi.Mode().IsRegular() &&
			fi.Mode()&os.ModeSymlink == 0 &&
			!pf.IsReparsePoint(manifestPath) {
			return exePath, "corrupt"
		}
		return exePath, "missing"
	}
}

// ResetCorruptCellsJSON safely backs up a corrupt cells.json inside stateDir and replaces it
// with an empty private JSON object ("{}\n"). It refuses missing files, valid JSON, symlinks,
// junctions/reparse points, and non-regular files, and holds the cells.json lock throughout.
func ResetCorruptCellsJSON(stateDir string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "reset-corrupt-cells"}
	done := func(status, summary, errMsg string) ActionResult {
		res.Status = status
		res.Summary = summary
		res.Error = errMsg
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	cleanDir := strings.TrimSpace(stateDir)
	if cleanDir == "" || !filepath.IsAbs(cleanDir) {
		return done(ActionStatusError, "Couldn't reset the cell list.", "invalid_state_dir")
	}
	absState, err := filepath.Abs(cleanDir)
	if err != nil {
		return done(ActionStatusError, "Couldn't reset the cell list.", "invalid_state_dir")
	}
	dirFI, err := os.Lstat(absState)
	if err != nil || !dirFI.IsDir() || dirFI.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(absState) {
		return done(ActionStatusError, "Refused to touch an unexpected state folder.", "unsafe_state_dir")
	}

	cellsPath := filepath.Join(absState, "cells.json")
	var lock *cli.FileLock
	if cliAbs, err := filepath.Abs(cli.StateA4sx()); err == nil && filepath.Clean(absState) == filepath.Clean(cliAbs) {
		lock, err = cli.CellsLock()
		if err != nil {
			return done(ActionStatusError, "Couldn't lock the cell list.", string(supportbundle.MapErrorClass(err.Error())))
		}
	} else {
		lock, err = cli.Lock(cellsPath + ".lock")
		if err != nil {
			return done(ActionStatusError, "Couldn't lock the cell list.", string(supportbundle.MapErrorClass(err.Error())))
		}
	}
	defer lock.Unlock()

	fi, err := os.Lstat(cellsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return done(ActionStatusError, "No cell list found to reset.", "not_found")
		}
		return done(ActionStatusError, "Couldn't read the cell list.", string(supportbundle.MapErrorClass(err.Error())))
	}
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(cellsPath) {
		return done(ActionStatusError, "Refused to reset a non-regular file or link.", "unsafe_file")
	}
	if fi.Size() > maxCellsJSONBytes {
		return done(ActionStatusError, "The cell list file is unexpectedly large; nothing was changed.", "file_too_large")
	}

	raw, err := os.ReadFile(cellsPath)
	if err != nil {
		return done(ActionStatusError, "Couldn't read the cell list.", string(supportbundle.MapErrorClass(err.Error())))
	}
	if json.Valid(raw) {
		return done(ActionStatusError, "Your cell list is valid JSON and doesn't need to be reset.", "valid_json")
	}

	backupPath, err := pickCorruptBackupPath(absState, repairNowFn().UTC())
	if err != nil {
		return done(ActionStatusError, "Couldn't pick a safe backup name.", "backup_name_exhausted")
	}
	if err := os.Rename(cellsPath, backupPath); err != nil {
		return done(ActionStatusError, "Couldn't back up the damaged cell list.", string(supportbundle.MapErrorClass(err.Error())))
	}
	if err := cli.WritePrivate(cellsPath, []byte("{}\n")); err != nil {
		_ = os.Rename(backupPath, cellsPath)
		return done(ActionStatusError, "Couldn't write a clean cell list; original file restored.", string(supportbundle.MapErrorClass(err.Error())))
	}

	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = "Saved a backup and reset the damaged cell list."
	res.Data = map[string]any{"backup_name": filepath.Base(backupPath)}
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func pickCorruptBackupPath(stateDir string, now time.Time) (string, error) {
	base := "cells.json.corrupt-" + now.Format("20060102-150405")
	for i := 0; i < 1000; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i+1)
		}
		p := filepath.Join(stateDir, name)
		_, err := os.Lstat(p)
		if os.IsNotExist(err) {
			return p, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", os.ErrExist
}

// checkOneDirPrivacy performs a strictly read-only privacy check on a single directory.
// Missing directories return (true, "") because there is nothing exposed to tighten.
// Non-directories, symlinks/reparse points, and folders failing pf.OwnedPrivateDir return
// (false, issueCode) without modifying any file or ACL.
func checkOneDirPrivacy(dir string) (bool, string) {
	d := strings.TrimSpace(dir)
	if d == "" {
		return true, ""
	}
	if !filepath.IsAbs(d) {
		return false, "invalid_dir"
	}
	fi, err := os.Lstat(d)
	if err != nil {
		if os.IsNotExist(err) {
			return true, ""
		}
		return false, "unreadable"
	}
	if fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(d) {
		return false, "symlink_found"
	}
	if !fi.IsDir() {
		return false, "not_a_dir"
	}
	if !pf.OwnedPrivateDir(d, fi, 0o077) {
		return false, "too_open"
	}
	return true, ""
}

// CheckFolderPrivacy performs a read-only privacy check on stateDir and configDir.
// Issue codes are privacy-safe constants (no paths, usernames, or SIDs).
func CheckFolderPrivacy(stateDir, configDir string) supportbundle.FolderPrivacySummary {
	stateOK, stateIssue := checkOneDirPrivacy(stateDir)
	cfgOK, cfgIssue := checkOneDirPrivacy(configDir)
	res := supportbundle.FolderPrivacySummary{
		StateDirOK:  stateOK,
		ConfigDirOK: cfgOK,
	}
	var codes []string
	if stateIssue != "" {
		codes = append(codes, "state_"+stateIssue)
	}
	if cfgIssue != "" {
		codes = append(codes, "config_"+cfgIssue)
	}
	res.IssueCodes = codes
	return res
}

// FixFolderPermissions tightens privacy permissions (no-follow, owner-checked, zero elevation)
// on the user's owned stateDir and configDir trees using pf.TightenPrivateTree.
func FixFolderPermissions(stateDir, configDir string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "fix-folder-permissions"}
	done := func(status, summary, errMsg string) ActionResult {
		res.Status = status
		res.Summary = summary
		res.Error = errMsg
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	var dirs []string
	for _, raw := range []string{stateDir, configDir} {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if !filepath.IsAbs(d) {
			return done(ActionStatusError, "Refused to change a non-absolute folder path.", "invalid_dir")
		}
		dirs = append(dirs, d)
	}
	if len(dirs) == 0 {
		return done(ActionStatusError, "No folders were provided to check.", "missing_dir")
	}

	// First inspect/close standard folders via the unified fd-based close-and-notify path with
	// AppSurface: false so findings are persisted as shown: false; we then mark ONLY the
	// specific folder whose sentence is actually displayed in res.Summary as shown: true.
	stTrim := strings.TrimSpace(stateDir)
	cfgTrim := strings.TrimSpace(configDir)
	permResults := pf.EnsureStandardFolderPermsWithOptions(
		stTrim,
		cfgTrim,
		"",
		nil,
		pf.FolderPermOptions{
			FallbackNoteDirs: []string{cfgTrim},
			AppSurface:       false,
		},
	)
	var writablePaths []string
	var readablePaths []string
	seenWritable := map[string]bool{}
	seenReadable := map[string]bool{}
	var singleWritableNotice string
	var singleReadableNotice string
	addPaths := func(dst *[]string, seen map[string]bool, pr pf.FolderPermResult) {
		ps := pr.NoticePaths
		if len(ps) == 0 && pr.Path != "" {
			ps = []string{pr.Path}
		}
		for _, p := range ps {
			if p != "" && !seen[p] {
				seen[p] = true
				*dst = append(*dst, p)
			}
		}
	}
	for _, pr := range permResults {
		if pr.Err != nil && !pr.Suppressed {
			summary := pr.Notice
			if summary == "" {
				summary = pr.RawNotice
			}
			if summary == "" {
				summary = "Couldn't safely tighten folder permissions."
			} else if pr.Path != "" {
				pf.MarkFolderPermFindingShown(pr.Path, pr.Finding, stTrim, []string{cfgTrim})
			}
			errCode := classifyPermissionRepairErr(pr.Err)
			switch pr.Finding {
			case pf.FindingFailedSymlink:
				errCode = "symlink_found"
			case pf.FindingFailedOwner:
				errCode = "wrong_owner"
			}
			return done(ActionStatusError, summary, errCode)
		}
		candidate := pr.Notice
		if candidate == "" && !pr.Suppressed {
			candidate = pr.RawNotice
		}
		if candidate != "" {
			switch pr.Finding {
			case pf.FindingWritable:
				addPaths(&writablePaths, seenWritable, pr)
				if singleWritableNotice == "" {
					singleWritableNotice = candidate
				}
			case pf.FindingReadable:
				addPaths(&readablePaths, seenReadable, pr)
				if singleReadableNotice == "" {
					singleReadableNotice = candidate
				}
			}
		}
	}

	tightened := 0
	for _, d := range dirs {
		if _, err := os.Lstat(d); os.IsNotExist(err) {
			continue
		}
		if err := pf.TightenPrivateTree(d); err != nil {
			return done(ActionStatusError, "Couldn't safely tighten folder permissions.", classifyPermissionRepairErr(err))
		}
		tightened++
	}
	if tightened == 0 {
		return done(ActionStatusError, "No existing state or config folder was found.", "not_found")
	}

	res.OK = true
	res.Status = ActionStatusOK
	switch {
	case len(writablePaths) > 0:
		if len(writablePaths) == 1 && singleWritableNotice != "" {
			res.Summary = singleWritableNotice
		} else {
			res.Summary = pf.FormatWritableNoticeMulti(writablePaths, 0o700)
		}
		for _, p := range writablePaths {
			pf.MarkFolderPermNoticeShown(p, stTrim, []string{cfgTrim})
		}
	case len(readablePaths) > 0:
		if len(readablePaths) == 1 && singleReadableNotice != "" {
			res.Summary = singleReadableNotice
		} else {
			res.Summary = pf.FormatReadableNoticeMulti(readablePaths, 0o700)
		}
		for _, p := range readablePaths {
			pf.MarkFolderPermNoticeShown(p, stTrim, []string{cfgTrim})
		}
	default:
		res.Summary = "Folder permissions are now private to your account."
	}
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func classifyPermissionRepairErr(err error) string {
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "foreign_owner") || strings.Contains(s, "owned"):
		return "wrong_owner"
	case strings.Contains(s, "reparse") || strings.Contains(s, "symlink") || strings.Contains(s, "not a real directory"):
		return "symlink_found"
	default:
		return string(supportbundle.MapErrorClass(err.Error()))
	}
}

var osSettingsTargets = map[string]struct {
	winURI     string
	macURI     string
	linuxGuide string
}{
	"network-proxy": {
		winURI:     "ms-settings:network-proxy",
		macURI:     "x-apple.systempreferences:com.apple.Network-Settings.extension",
		linuxGuide: "Open your system's Network Proxy settings manually.",
	},
	"storage": {
		winURI:     "ms-settings:storagesense",
		macURI:     "x-apple.systempreferences:com.apple.settings.Storage",
		linuxGuide: "Open your system's Disk / Storage settings manually.",
	},
	"date-time": {
		winURI:     "ms-settings:dateandtime",
		macURI:     "x-apple.systempreferences:com.apple.Date-Time-Settings.extension",
		linuxGuide: "Open your system's Date & Time settings manually.",
	},
}

// CrashLoopStartThreshold is the number of recent proxy starts within <1h
// that triggers Fault #18 (crash loop) from the bounded proxy.log histogram.
const CrashLoopStartThreshold = 4

// DetectCrashLoopFromHistogram reports whether the bounded proxy.log histogram
// shows repeated proxy starts within the last hour (<5m or <1h).
func DetectCrashLoopFromHistogram(hist supportbundle.ProxyLogHistogram) bool {
	isRecent := func(bucket string) bool {
		return bucket == "<5m" || bucket == "<1h"
	}
	starts := 0
	for _, evName := range []string{"a4sx-proxy-start", "start"} {
		if b, ok := hist.Events[evName]; ok && isRecent(b.LastSeenBucket) {
			starts += b.Count
		}
	}
	return starts >= CrashLoopStartThreshold
}

// IsOpenCodeVersionOutdated reports whether an installed OpenCode version string is
// older than the minimum major version supported by a4sx wake integration (v2).
// Empty or unparseable versions return false to avoid false positives.
func IsOpenCodeVersionOutdated(ver string) bool {
	s := strings.TrimSpace(ver)
	if len(s) >= 9 && strings.EqualFold(s[:9], "opencode ") {
		s = strings.TrimSpace(s[9:])
	}
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return false
	}
	majorStr, _, _ := strings.Cut(s, ".")
	if majorStr == "" {
		return false
	}
	major := 0
	for i := 0; i < len(majorStr); i++ {
		c := majorStr[i]
		if c < '0' || c > '9' {
			return false
		}
		major = major*10 + int(c-'0')
		if major > 100000 {
			return false
		}
	}
	return major < 2
}

// OpenOSSettings opens one of the 3 strictly allowlisted OS settings panels
// ("network-proxy", "storage", "date-time"), reusing openURLOS so tests remain blocked
// and Windows never spawns cmd.exe.
func OpenOSSettings(target string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "open-os-settings"}
	key := strings.TrimSpace(target)
	spec, ok := osSettingsTargets[key]
	if !ok {
		res.Status = ActionStatusError
		res.Summary = "That settings page isn't allowed."
		res.Error = "invalid_settings_target"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	var uri string
	switch repairGOOSFn() {
	case "windows":
		uri = spec.winURI
	case "darwin":
		uri = spec.macURI
	default:
		res.Status = ActionStatusUnavailable
		res.Unavailable = true
		res.Summary = spec.linuxGuide
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	if err := openOSSettingsURLFn(uri); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't open system settings."
		res.Error = string(supportbundle.MapErrorClass(err.Error()))
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = "Opened system settings."
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}
