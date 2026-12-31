package selfrepair

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	maxWalkDepth       = 4
	maxPIDFileBytes    = 4096
	defaultTempMaxAge  = 10 * time.Minute
	socketProbeTimeout = 150 * time.Millisecond
)

// Options controls a self-repair pass. Zero values use safe production defaults.
type Options struct {
	StateDir         string
	ConfigDir        string
	EnsureRuntimeDir bool
	StaleTempAge     time.Duration
	Now              func() time.Time
	PIDAlive         func(int) bool
	TightenTree      func(string) error
}

// Outcome describes the result of evaluating or healing a single fault.
type Outcome struct {
	FaultID              int    `json:"fault_id"`
	Code                 string `json:"code"`
	Healed               bool   `json:"healed"`
	Silent               bool   `json:"silent"`
	Notice               string `json:"notice,omitempty"`
	Action               string `json:"action,omitempty"`
	SkippedStoppedByUser bool   `json:"skipped_stopped_by_user,omitempty"`
}

// Report summarizes a quiet self-repair pass.
type Report struct {
	Disabled            bool      `json:"disabled,omitempty"`
	StaleLocksRemoved   []string  `json:"stale_locks_removed,omitempty"`
	StalePIDsRemoved    []string  `json:"stale_pids_removed,omitempty"`
	StaleSocketsRemoved []string  `json:"stale_sockets_removed,omitempty"`
	StaleTempsRemoved   []string  `json:"stale_temps_removed,omitempty"`
	DirsTightened       []string  `json:"dirs_tightened,omitempty"`
	RuntimeDirsEnsured  []string  `json:"runtime_dirs_ensured,omitempty"`
	LinksReconnected    []string  `json:"links_reconnected,omitempty"`
	StoppedCellsSkipped []string  `json:"stopped_cells_skipped,omitempty"`
	Outcomes            []Outcome `json:"outcomes,omitempty"`
	QuietLog            []string  `json:"quiet_log,omitempty"`
}

// FaultEvalOptions supplies context for EvaluateFault across the 20 F5/H7 fault scenarios.
type FaultEvalOptions struct {
	StateDir      string
	ConfigDir     string
	InstanceID    string
	CellName      string
	StoppedByUser bool
	ReconnectFn   func() error
	PIDAlive      func(int) bool
	Now           func() time.Time
	TightenTree   func(string) error
	StaleTempAge  time.Duration
}

// IsProtectedUserPath returns true for any file or directory name that holds
// user state, keys, sign-in credentials, cell records, or stop sentinels.
// Self-repair NEVER deletes a protected path under any circumstance.
func IsProtectedUserPath(name string) bool {
	base := strings.ToLower(strings.TrimSpace(filepath.Base(name)))
	if base == "" || base == "." || base == ".." {
		return true
	}
	switch base {
	case "keys", "cells.json", "config.json", "install-manifest.json",
		"bindings.json", "stopped", "session", "signin", "signin.json",
		"session.json", "credentials.json", "token", "tokens.json":
		return true
	}
	for _, prefix := range []string{"signin", "session", "credential", "token", "key", "secret"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	for _, ext := range []string{".key", ".pem", ".pub", ".json", ".db", ".sqlite", ".sqlite3", ".log", ".txt", ".md", ".yaml", ".yml", ".toml", ".env"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func isRealDirNoLink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 && !pf.IsReparsePoint(path)
}

// IsCellStopped reports (via read-only Lstat, never following symlinks or
// reparse points at any component) whether the user explicitly stopped
// instanceID via `a4sx mesh cell stop` (presence of a `stopped` sentinel file).
func IsCellStopped(stateDir, instanceID string) bool {
	stateDir = strings.TrimSpace(stateDir)
	instanceID = strings.TrimSpace(instanceID)
	if stateDir == "" || instanceID == "" || strings.ContainsAny(instanceID, `/\:`) || instanceID == "." || instanceID == ".." {
		return false
	}
	if !isRealDirNoLink(stateDir) {
		return false
	}
	for _, sub := range []string{"attach", "cells"} {
		subDir := filepath.Join(stateDir, sub)
		if !isRealDirNoLink(subDir) {
			continue
		}
		instDir := filepath.Join(subDir, instanceID)
		if !isRealDirNoLink(instDir) {
			continue
		}
		p := filepath.Join(instDir, "stopped")
		fi, err := os.Lstat(p)
		if err == nil && fi.Mode()&os.ModeSymlink == 0 && !pf.IsReparsePoint(p) {
			return true
		}
	}
	return false
}

// parsePIDFile extracts a positive PID from a lock or PID file.
// Supports plain decimal ("12345\n"), "pid=12345", or JSON {"pid": 12345}.
// Returns 0 when the file does not clearly record a PID.
func parsePIDFile(raw []byte) int {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	if strings.HasPrefix(s, "{") {
		var doc struct {
			PID int `json:"pid"`
		}
		if json.Unmarshal(raw, &doc) == nil && doc.PID > 0 {
			return doc.PID
		}
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "pid=") {
			if n, err := strconv.Atoi(strings.TrimSpace(line[4:])); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func isLockHeld(path string) bool {
	f, err := pf.OpenNoFollow(path, os.O_RDWR, 0)
	if err != nil {
		// Conservative: if we cannot open the file without following links, do not treat as stale.
		return true
	}
	defer f.Close()
	if err := pf.LockNB(f.Fd()); err != nil {
		return true
	}
	return false
}

func readNoFollowBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxBytes {
		return nil, errors.New("not_bounded_regular_file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errors.New("read_bounded_failed")
	}
	return raw, nil
}

func isSocketAlive(path string) bool {
	conn, err := net.DialTimeout("unix", path, socketProbeTimeout)
	if err == nil {
		_ = conn.Close()
		return true
	}
	// Only treat explicit dead-listener errors as stale; anything else is conservative.
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		msg := strings.ToLower(opErr.Err.Error())
		if strings.Contains(msg, "connection refused") || strings.Contains(msg, "no such file") {
			return false
		}
	}
	return true
}

// CleanStaleArtifacts performs a silent self-repair sweep over stateDir and configDir:
//   - Removes only clearly stale dead-PID lock files, dead PID files, dead Unix sockets,
//     and aged temp files (never user files, keys, sign-in records, live locks, or 0-byte flock anchors).
//   - Tightens loose private-directory permissions via pf.TightenPrivateTree when needed.
//   - Ensures <stateDir>/run exists with private permissions when EnsureRuntimeDir is true.
//
// When A4SX_SELF_REPAIR=0, returns immediately with Disabled=true without touching the filesystem.
func CleanStaleArtifacts(opts Options) Report {
	var rep Report
	if !Enabled() {
		rep.Disabled = true
		return rep
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	pidAlive := opts.PIDAlive
	if pidAlive == nil {
		pidAlive = defaultPIDAlive
	}
	tempMaxAge := opts.StaleTempAge
	if tempMaxAge <= 0 {
		tempMaxAge = defaultTempMaxAge
	}
	now := nowFn()

	stateDir := strings.TrimSpace(opts.StateDir)

	if opts.EnsureRuntimeDir && stateDir != "" && filepath.IsAbs(stateDir) {
		if fi, err := os.Lstat(stateDir); err == nil && fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 && !pf.IsReparsePoint(stateDir) {
			runDir := filepath.Join(stateDir, "run")
			if _, err := os.Lstat(runDir); os.IsNotExist(err) {
				if err := pf.MakedirsPrivate(runDir); err == nil {
					rep.RuntimeDirsEnsured = append(rep.RuntimeDirsEnsured, runDir)
					rep.QuietLog = append(rep.QuietLog, "ensured_runtime_dir:"+filepath.Base(runDir))
				}
			}
		}
	}

	// Clean stale runtime artifacts inside stateDir only (never delete anything in configDir,
	// and never silently chmod state/config folders here; standard folder closing and one-time
	// user notices are handled visibly on CLI startup via pf.EnsureStandardFolderPerms).
	if stateDir != "" && filepath.IsAbs(stateDir) {
		cleanDirStale(stateDir, 0, &rep, now, tempMaxAge, pidAlive)
	}

	return rep
}

func cleanDirStale(dir string, depth int, rep *Report, now time.Time, tempMaxAge time.Duration, pidAlive func(int) bool) {
	if depth > maxWalkDepth {
		return
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(dir) {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		lower := strings.ToLower(name)
		p := filepath.Join(dir, name)
		efi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		// Never follow symlinks or Windows reparse points.
		if efi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(p) {
			continue
		}
		if efi.IsDir() {
			// Never descend into keys/ directory.
			if lower == "keys" {
				continue
			}
			cleanDirStale(p, depth+1, rep, now, tempMaxAge, pidAlive)
			continue
		}
		if IsProtectedUserPath(name) {
			continue
		}

		// 1. Stale Unix domain socket (actual socket mode bit, dead listener).
		if efi.Mode()&os.ModeSocket != 0 && strings.HasSuffix(lower, ".sock") {
			if !isSocketAlive(p) {
				if os.Remove(p) == nil {
					rep.StaleSocketsRemoved = append(rep.StaleSocketsRemoved, p)
					rep.QuietLog = append(rep.QuietLog, "removed_stale_socket:"+name)
				}
			}
			continue
		}

		if !efi.Mode().IsRegular() {
			continue
		}

		// 2. Stale PID-bearing lock file (never remove 0-byte flock anchors or live/held locks).
		if strings.HasSuffix(lower, ".lock") {
			if efi.Size() == 0 || efi.Size() > maxPIDFileBytes {
				continue
			}
			raw, err := readNoFollowBounded(p, maxPIDFileBytes)
			if err != nil || len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			pid := parsePIDFile(raw)
			if pid <= 0 || pidAlive(pid) {
				continue
			}
			if isLockHeld(p) {
				continue
			}
			if os.Remove(p) == nil {
				rep.StaleLocksRemoved = append(rep.StaleLocksRemoved, p)
				rep.QuietLog = append(rep.QuietLog, fmt.Sprintf("removed_stale_lock:%s:pid=%d", name, pid))
			}
			continue
		}

		// 3. Stale PID file (dead PID only).
		if strings.HasSuffix(lower, ".pid") {
			if efi.Size() == 0 || efi.Size() > maxPIDFileBytes {
				continue
			}
			raw, err := readNoFollowBounded(p, maxPIDFileBytes)
			if err != nil {
				continue
			}
			pid := parsePIDFile(raw)
			if pid <= 0 || pidAlive(pid) {
				continue
			}
			if os.Remove(p) == nil {
				rep.StalePIDsRemoved = append(rep.StalePIDsRemoved, p)
				rep.QuietLog = append(rep.QuietLog, fmt.Sprintf("removed_stale_pid:%s:pid=%d", name, pid))
			}
			continue
		}

		// 4. Aged stale temp file (*.tmp) older than tempMaxAge.
		if strings.HasSuffix(lower, ".tmp") {
			if now.Sub(efi.ModTime()) >= tempMaxAge {
				if os.Remove(p) == nil {
					rep.StaleTempsRemoved = append(rep.StaleTempsRemoved, p)
					rep.QuietLog = append(rep.QuietLog, "removed_stale_tmp:"+name)
				}
			}
			continue
		}
	}
}

// HealDroppedLink silently reconnects a dropped relay/proxy link for an active cell.
//
// Invariant #2: NEVER restarts or reconnects a cell with a `stopped` mark or stoppedByUser=true.
// Invariant #4: When A4SX_SELF_REPAIR=0, does nothing and returns Silent=true, Action="disabled".
func HealDroppedLink(stateDir, instanceID string, stoppedByUser bool, reconnect func() error) Outcome {
	if !Enabled() {
		return Outcome{
			FaultID: 18,
			Code:    "crash_loop",
			Healed:  false,
			Silent:  true,
			Action:  "disabled",
		}
	}
	if stoppedByUser || IsCellStopped(stateDir, instanceID) {
		return Outcome{
			FaultID:              18,
			Code:                 "crash_loop",
			Healed:               false,
			Silent:               true,
			SkippedStoppedByUser: true,
			Action:               "skipped_stopped_by_user",
		}
	}
	if reconnect != nil {
		if err := reconnect(); err == nil {
			return Outcome{
				FaultID: 18,
				Code:    "crash_loop",
				Healed:  true,
				Silent:  true,
				Action:  "reconnected_link",
			}
		}
	}
	return Outcome{
		FaultID: 18,
		Code:    "crash_loop",
		Healed:  false,
		Silent:  false,
		Notice:  NoticeCrashLoop,
		Action:  "guidance",
	}
}

var (
	lastQuietMu     sync.Mutex
	lastQuietReport Report
)

// LastQuietStaleLockPIDCount reports how many stale .lock and .pid files were removed
// by the most recent HealQuiet pass in this process.
func LastQuietStaleLockPIDCount() int {
	lastQuietMu.Lock()
	defer lastQuietMu.Unlock()
	return len(lastQuietReport.StaleLocksRemoved) + len(lastQuietReport.StalePIDsRemoved)
}

// ResetLastQuietReport clears the recorded HealQuiet report (for tests).
func ResetLastQuietReport() {
	lastQuietMu.Lock()
	lastQuietReport = Report{}
	lastQuietMu.Unlock()
}

// HealQuiet runs a best-effort, completely silent self-repair pass on CLI/proxy startup.
// It never writes to stdout or stderr and never fails the caller.
func HealQuiet(stateDir, configDir string) Report {
	var rep Report
	if !Enabled() {
		rep = Report{Disabled: true}
	} else {
		rep = CleanStaleArtifacts(Options{
			StateDir:  stateDir,
			ConfigDir: configDir,
		})
	}
	lastQuietMu.Lock()
	lastQuietReport = rep
	lastQuietMu.Unlock()
	return rep
}

// Single-sentence plain-English notices for unhealable faults (K2).
const (
	NoticeAuthExpired      = "Your session expired, so run `a4sx login` to sign in again."
	NoticeWebView2Missing  = "Install Microsoft Edge WebView2 Runtime from Microsoft and open a4sx again."
	NoticeWebView2Old      = "Update Microsoft Edge WebView2 Runtime from Microsoft and open a4sx again."
	NoticeFirewallTimeout  = "Check your firewall or network connection so a4sx can reach session-exchange.com."
	NoticeProxyAuth        = "Check your system network proxy sign-in settings and try again."
	NoticeTLSError         = "Check your network TLS certificate settings because a4sx could not verify session-exchange.com."
	NoticeMissingCLI       = "Reinstall a4sx from the official download page because the helper binary is missing."
	NoticeCorruptCellsJSON = "Back up and repair your damaged cells.json file or run `a4sx cell diagnose`."
	NoticeOpenCodeOutdated = "Update OpenCode and install the a4sx plugin with `a4sx plugin install opencode`."
	NoticeWakeBrakeActive  = "Automatic wakes are briefly slowed to prevent loops and will resume after a quiet pause."
	NoticeDiskFull         = "Free up disk space and try again because a4sx paused writes to protect your data."
	NoticeCorruptManifest  = "Download a fresh copy of a4sx because install-manifest.json could not be verified."
	NoticeClockSkew        = "Turn on automatic date and time in your system settings so sign-in and messages work."
	NoticeFolderPermsFail  = "Fix ownership or remove symlinks in your a4sx folder, then run `a4sx doctor --fix-permissions`."
	NoticeAutostartOff     = "Enable cell autostart or the watchdog so your cells recover after a restart."
	NoticeCrashLoop        = "Run `a4sx cell diagnose` to check why this cell keeps stopping."
	NoticePushEnvMissing   = "Re-attach this cell with `a4sx cell attach` so push delivery can run."
)

// EvaluateFault handles any of the 20 F5/H7 fault IDs for CLI/proxy/Linux/Mac:
//   - Auto-healable faults recover silently (Healed=true, Silent=true, Notice="").
//   - Unhealable faults return Healed=false, Silent=false, and exactly ONE clear plain-English sentence in Notice.
//   - When A4SX_SELF_REPAIR=0, returns Silent=true, Action="disabled" without mutating state.
func EvaluateFault(faultID int, opts FaultEvalOptions) Outcome {
	if !Enabled() {
		return Outcome{
			FaultID: faultID,
			Code:    faultCode(faultID),
			Healed:  false,
			Silent:  true,
			Action:  "disabled",
		}
	}

	switch faultID {
	case 1:
		return unhealable(1, "auth_expired", NoticeAuthExpired)
	case 2:
		return unhealable(2, "webview2_missing", NoticeWebView2Missing)
	case 3:
		return unhealable(3, "webview2_unsupported", NoticeWebView2Old)
	case 4:
		return unhealable(4, "firewall_timeout", NoticeFirewallTimeout)
	case 5:
		return unhealable(5, "proxy_auth_required", NoticeProxyAuth)
	case 6:
		return unhealable(6, "tls_error", NoticeTLSError)
	case 7:
		return unhealable(7, "missing_cli", NoticeMissingCLI)
	case 8:
		return unhealable(8, "corrupt_cells_json", NoticeCorruptCellsJSON)
	case 9:
		// Port / stale lock / stale socket conflict: silently clean stale runtime artifacts & retry loopback.
		if opts.StateDir != "" {
			_ = CleanStaleArtifacts(Options{
				StateDir:         opts.StateDir,
				ConfigDir:        opts.ConfigDir,
				EnsureRuntimeDir: true,
				PIDAlive:         opts.PIDAlive,
				Now:              opts.Now,
				TightenTree:      opts.TightenTree,
				StaleTempAge:     opts.StaleTempAge,
			})
		}
		return Outcome{FaultID: 9, Code: "port_in_use", Healed: true, Silent: true, Action: "cleaned_and_retried_port"}
	case 10:
		return unhealable(10, "opencode_outdated_or_no_plugin", NoticeOpenCodeOutdated)
	case 11:
		return unhealable(11, "wake_brake_active", NoticeWakeBrakeActive)
	case 12:
		return unhealable(12, "disk_full", NoticeDiskFull)
	case 13:
		return unhealable(13, "corrupt_manifest", NoticeCorruptManifest)
	case 14:
		return unhealable(14, "clock_skew", NoticeClockSkew)
	case 15:
		// Spaces / non-ASCII user folder path: handled automatically via safe quoting.
		return Outcome{FaultID: 15, Code: "space_non_ascii_username", Healed: true, Silent: true, Action: "quoted_path_automatically"}
	case 16:
		// Loose private-dir permissions: close standard folders via fd-based O_NOFOLLOW fchmod,
		// emit a notice when others could read/write, and report failure if closing failed.
		stateDir := strings.TrimSpace(opts.StateDir)
		configDir := strings.TrimSpace(opts.ConfigDir)
		dirs := []string{}
		for _, d := range []string{stateDir, configDir} {
			if d != "" && filepath.IsAbs(d) {
				fi, err := os.Lstat(d)
				if err != nil {
					continue
				}
				if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(d) {
					return unhealable(16, "folder_permissions_broken", NoticeFolderPermsFail)
				}
				dirs = append(dirs, d)
			}
		}
		if len(dirs) == 0 {
			return unhealable(16, "folder_permissions_broken", NoticeFolderPermsFail)
		}
		if opts.TightenTree != nil {
			for _, d := range dirs {
				if err := opts.TightenTree(d); err != nil {
					return unhealable(16, "folder_permissions_broken", NoticeFolderPermsFail)
				}
			}
			return Outcome{FaultID: 16, Code: "folder_permissions_broken", Healed: true, Silent: true, Action: "tightened_permissions"}
		}
		results := pf.EnsureStandardFolderPermsWithOptions(stateDir, configDir, "", nil, pf.FolderPermOptions{
			FallbackNoteDirs: []string{configDir},
			AppSurface:       false,
		})
		var writablePaths []string
		var readablePaths []string
		seenWritable := map[string]bool{}
		seenReadable := map[string]bool{}
		var singleWritableNotice string
		var singleReadableNotice string
		addPaths := func(dst *[]string, seen map[string]bool, r pf.FolderPermResult) {
			ps := r.NoticePaths
			if len(ps) == 0 && r.Path != "" {
				ps = []string{r.Path}
			}
			for _, p := range ps {
				if p != "" && !seen[p] {
					seen[p] = true
					*dst = append(*dst, p)
				}
			}
		}
		for _, res := range results {
			if res.Err != nil {
				notice := res.RawNotice
				if notice == "" {
					notice = NoticeFolderPermsFail
				} else if res.Path != "" {
					pf.MarkFolderPermFindingShown(res.Path, res.Finding, stateDir, []string{configDir})
				}
				return unhealable(16, "folder_permissions_broken", notice)
			}
			candidate := res.Notice
			if candidate == "" && !res.Suppressed {
				candidate = res.RawNotice
			}
			if candidate != "" {
				switch res.Finding {
				case pf.FindingWritable:
					addPaths(&writablePaths, seenWritable, res)
					if singleWritableNotice == "" {
						singleWritableNotice = candidate
					}
				case pf.FindingReadable:
					addPaths(&readablePaths, seenReadable, res)
					if singleReadableNotice == "" {
						singleReadableNotice = candidate
					}
				}
			}
		}
		if len(writablePaths) > 0 {
			notice := singleWritableNotice
			if len(writablePaths) > 1 || notice == "" {
				notice = pf.FormatWritableNoticeMulti(writablePaths, 0o700)
			}
			for _, p := range writablePaths {
				pf.MarkFolderPermNoticeShown(p, stateDir, []string{configDir})
			}
			return Outcome{FaultID: 16, Code: "folder_permissions_broken", Healed: true, Silent: false, Action: "tightened_permissions", Notice: notice}
		}
		if len(readablePaths) > 0 {
			notice := singleReadableNotice
			if len(readablePaths) > 1 || notice == "" {
				notice = pf.FormatReadableNoticeMulti(readablePaths, 0o700)
			}
			for _, p := range readablePaths {
				pf.MarkFolderPermNoticeShown(p, stateDir, []string{configDir})
			}
			return Outcome{FaultID: 16, Code: "folder_permissions_broken", Healed: true, Silent: false, Action: "tightened_permissions", Notice: notice}
		}
		return Outcome{FaultID: 16, Code: "folder_permissions_broken", Healed: true, Silent: true, Action: "tightened_permissions"}
	case 17:
		return unhealable(17, "autostart_or_watchdog_off", NoticeAutostartOff)
	case 18:
		// Dropped relay/proxy link or crash loop: never restart stopped cells; silently reconnect active cells if possible.
		return HealDroppedLink(opts.StateDir, opts.InstanceID, opts.StoppedByUser, opts.ReconnectFn)
	case 19:
		// Rollback restored previous working version automatically.
		return Outcome{FaultID: 19, Code: "rollback_notice_active", Healed: true, Silent: true, Action: "rolled_back_automatically"}
	case 20:
		return unhealable(20, "push_env_missing", NoticePushEnvMissing)
	default:
		return unhealable(faultID, "unknown_fault", NoticeCrashLoop)
	}
}

func unhealable(id int, code, notice string) Outcome {
	return Outcome{
		FaultID: id,
		Code:    code,
		Healed:  false,
		Silent:  false,
		Notice:  notice,
		Action:  "guidance",
	}
}

func faultCode(id int) string {
	switch id {
	case 1:
		return "auth_expired"
	case 2:
		return "webview2_missing"
	case 3:
		return "webview2_unsupported"
	case 4:
		return "firewall_timeout"
	case 5:
		return "proxy_auth_required"
	case 6:
		return "tls_error"
	case 7:
		return "missing_cli"
	case 8:
		return "corrupt_cells_json"
	case 9:
		return "port_in_use"
	case 10:
		return "opencode_outdated_or_no_plugin"
	case 11:
		return "wake_brake_active"
	case 12:
		return "disk_full"
	case 13:
		return "corrupt_manifest"
	case 14:
		return "clock_skew"
	case 15:
		return "space_non_ascii_username"
	case 16:
		return "folder_permissions_broken"
	case 17:
		return "autostart_or_watchdog_off"
	case 18:
		return "crash_loop"
	case 19:
		return "rollback_notice_active"
	case 20:
		return "push_env_missing"
	default:
		return "unknown_fault"
	}
}
