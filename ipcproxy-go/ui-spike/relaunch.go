package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	relaunchWaitFlag         = "--relaunch-wait-pid"
	relaunchWaitTimeout      = 60 * time.Second
	shuttingDownMarkerMaxAge = 2 * time.Minute
	shuttingDownMarkerMaxLen = 4096
)

// ErrRestartInProgress is returned when a second Restart() is attempted while a restart is already underway.
var ErrRestartInProgress = errors.New("restart already in progress")

func restartTimeoutAlertText(goos string) (string, string) {
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		return restartTimeoutAlertTitle, restartTimeoutAlertBodyWindows
	case "darwin":
		return restartTimeoutAlertTitle, restartTimeoutAlertBodyDarwin
	default:
		return restartTimeoutAlertTitle, restartTimeoutAlertBodyOther
	}
}

const (
	darwinOsascriptPath        = "/usr/bin/osascript"
	darwinRestartTimeoutScript = "on run argv\n\tdisplay alert (item 1 of argv) message (item 2 of argv) as warning buttons {\"OK\"} default button \"OK\"\nend run"
)

// buildDarwinRestartTimeoutAlertCommand returns `/usr/bin/osascript` with a fixed constant
// AppleScript and title/body passed strictly as positional argv after `--` (zero interpolation).
func buildDarwinRestartTimeoutAlertCommand(title, body string) (string, []string) {
	return darwinOsascriptPath, []string{
		"-e", darwinRestartTimeoutScript,
		"--",
		title,
		body,
	}
}

// buildLinuxRestartTimeoutAlertCommand returns a safe direct-exec dialog command (`zenity` or
// `kdialog`, never via a shell) when available in PATH.
func buildLinuxRestartTimeoutAlertCommand(title, body string, lookPath func(string) (string, error)) (string, []string, bool) {
	if lookPath == nil {
		return "", nil, false
	}
	if zenity, err := lookPath("zenity"); err == nil && strings.TrimSpace(zenity) != "" {
		return zenity, []string{
			"--warning",
			"--no-markup",
			"--title=" + title,
			"--text=" + body,
		}, true
	}
	if kdialog, err := lookPath("kdialog"); err == nil && strings.TrimSpace(kdialog) != "" {
		return kdialog, []string{
			"--title", title,
			"--sorry", body,
		}, true
	}
	return "", nil, false
}

// RelaunchFlags lists the startup flags preserved across an in-app Restart or Update and restart.
type RelaunchFlags struct {
	A4SXBin        string
	ReleaseWebView bool
}

// Relauncher cleanly starts a fresh copy of the current executable and exits the current instance.
// All side-effecting hooks are injectable so unit tests never spawn or terminate real host processes.
type Relauncher struct {
	ExecPath        func() (string, error)
	ExecSelf        func(exe string, args []string) error
	ExitFunc        func()
	ShowUI          func()
	IsVisible       func() bool
	OnBeforeSpawn   func(pid int)
	OnSpawnFailed   func(pid int)
	GetPID          func() int
	ExitDelay       time.Duration
	Flags           RelaunchFlags
	InitialExecPath string // canonical .app/Contents/MacOS/<bin> captured at startup before atomic swaps
	GOOS            string // optional override for tests; defaults to runtime.GOOS
	restarting      atomic.Bool
}

func captureInitialBundleExecPath(exeFn func() (string, error)) string {
	if exeFn == nil {
		return ""
	}
	exe, err := exeFn()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	if _, _, ok := status.AppBundleRoot(exe); ok {
		return filepath.Clean(exe)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != exe {
		if _, _, ok := status.AppBundleRoot(resolved); ok {
			return filepath.Clean(resolved)
		}
	}
	return ""
}

func captureInitialExecPath(exeFn func() (string, error), goos string) string {
	if exeFn == nil {
		return ""
	}
	exe, err := exeFn()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "darwin" {
		if b := captureInitialBundleExecPath(func() (string, error) { return exe, nil }); b != "" {
			return b
		}
	}
	if abs, err := filepath.Abs(exe); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(exe)
}

func newRelauncher(flags RelaunchFlags, exitFn, showFn func()) *Relauncher {
	return &Relauncher{
		ExecPath:        os.Executable,
		ExecSelf:        startDetachedSelf,
		ExitFunc:        exitFn,
		ShowUI:          showFn,
		GetPID:          os.Getpid,
		ExitDelay:       150 * time.Millisecond,
		Flags:           flags,
		InitialExecPath: captureInitialExecPath(install.DesktopLaunchExecPath, runtime.GOOS),
	}
}

// buildRelaunchCommand constructs the executable and argv for starting the relaunched instance.
// On macOS, when exe is inside a validated "<Name>.app/Contents/MacOS/<bin>" bundle, it launches
// via `/usr/bin/open -n <bundlePath> [--args <args...>]` so LaunchServices opens the newly-swapped
// .app bundle cleanly with its Dock icon and native menu bar. On Windows, Linux, and non-bundle
// macOS binaries, it launches exe directly with args.
func buildRelaunchCommand(exe string, args []string, goos string) (string, []string) {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "darwin" {
		if bundlePath, err := install.ResolveMacAppBundleFromExec(exe); err == nil {
			openArgs := make([]string, 0, len(args)+3)
			openArgs = append(openArgs, "-n", bundlePath)
			if len(args) > 0 {
				openArgs = append(openArgs, "--args")
				openArgs = append(openArgs, args...)
			}
			return "/usr/bin/open", openArgs
		}
	}
	return exe, append([]string(nil), args...)
}

// cleanupOldDesktopFiles performs best-effort startup crash-recovery and strict 16-hex cleanup
// of leftover desktop updater backups plus stale partial staging directories.
func cleanupOldDesktopFiles(execPathFn func() (string, error), cleanupFn func(execPath, goos string) error) string {
	if execPathFn == nil {
		execPathFn = install.InitialDesktopExecPath
	}
	if cleanupFn == nil {
		cleanupFn = status.RecoverAndCleanupDesktopOldFiles
	}
	execPath, err := execPathFn()
	if err != nil || strings.TrimSpace(execPath) == "" {
		return "old-file cleanup skipped (exec path unavailable)"
	}
	var errs []string
	if cerr := cleanupFn(execPath, runtime.GOOS); cerr != nil {
		errs = append(errs, cerr.Error())
	}
	if serr := status.CleanupStaleDesktopStageDir(status.A4SX()); serr != nil {
		errs = append(errs, serr.Error())
	}
	if len(errs) > 0 {
		return fmt.Sprintf("old-file cleanup best-effort error (%s)", strings.Join(errs, "; "))
	}
	return "old-file cleanup done"
}

// healDesktopAutostart checks our own autostart registration once at startup and rewrites it
// to the current executable path ONLY if it is ours, switched on, and the old executable no
// longer exists on disk. Errors are non-fatal.
func healDesktopAutostart(execPathFn func() (string, error), healFn func(currentExe string) (bool, error)) string {
	if execPathFn == nil {
		execPathFn = install.InitialDesktopExecPath
	}
	if healFn == nil {
		healFn = status.SelfHealDesktopAutostart
	}
	execPath, err := execPathFn()
	if err != nil || strings.TrimSpace(execPath) == "" {
		return "autostart self-heal skipped (exec path unavailable)"
	}
	healed, err := healFn(execPath)
	if err != nil {
		return fmt.Sprintf("autostart self-heal best-effort error (%v)", err)
	}
	if healed {
		return "autostart self-heal updated"
	}
	return "autostart self-heal unchanged"
}

var relaunchBackupSuffixRE = regexp.MustCompile(`\.(?:old|prev)\.[0-9a-f]{8,16}$`)

func isDesktopBackupSuffix(path string) bool {
	return relaunchBackupSuffixRE.MatchString(strings.ToLower(filepath.Base(strings.TrimSpace(path))))
}

func isRegularNonSymlinkFile(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparsePointPath(path) {
		return false
	}
	return fi.Mode().IsRegular()
}

func validateExistingRegularNonSymlink(path, goos string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New(status.InternalError("could not determine executable path"))
	}
	if isDesktopBackupSuffix(path) {
		return errors.New(status.InternalError("relaunch_backup_path"))
	}
	if !isRegularNonSymlinkFile(path) {
		return errors.New(status.InternalError("relaunch_exe_unsafe"))
	}
	if goos == "windows" && !strings.EqualFold(filepath.Ext(path), ".exe") {
		return errors.New(status.InternalError("relaunch_exe_ext"))
	}
	return nil
}

// resolveRelaunchExe resolves and validates the executable path to re-exec.
//
// On macOS, when UpdateAndRestart swaps `a4sx Mesh.app` atomically on disk, the running process's
// original inode is unlinked/moved while the canonical bundle path `.../a4sx Mesh.app/Contents/MacOS/a4sx-mesh`
// now points to the NEW binary. When inside a `.app/Contents/MacOS/` bundle, this prefers the
// canonical bundle path captured at startup (re-statting it fresh on disk so an unlinked old inode
// never causes a failure) and refuses any symlink escaping the enclosing `.app` bundle.
//
// On Windows and Linux, after an in-place rename-aside swap (`a4sx-mesh.exe` -> `a4sx-mesh.exe.old.<hex>`
// + new `a4sx-mesh.exe`), os.Executable() may report the renamed `.old.<hex>` or ` (deleted)` path;
// preferring the canonical InitialExecPath captured at startup ensures the NEW binary is relaunched.
// When InitialExecPath is set, it MUST exist as a regular non-symlink file — a missing or symlinked
// canonical binary fails closed instead of falling back to an `.old.<hex>`/`.prev.<hex>` backup.
func resolveRelaunchExe(candidate, initialPath, goos string) (string, error) {
	if goos == "" {
		goos = runtime.GOOS
	}
	initClean := strings.TrimSpace(initialPath)
	if initClean != "" {
		if _, _, inBundle := status.AppBundleRoot(initClean); inBundle {
			return status.ValidateBundleExecutable(initClean, goos)
		}
		cleaned := filepath.Clean(initClean)
		if err := validateExistingRegularNonSymlink(cleaned, goos); err != nil {
			return "", err
		}
		return cleaned, nil
	}

	cand := strings.TrimSpace(candidate)
	if cand == "" {
		return "", errors.New(status.InternalError("could not determine executable path"))
	}
	if goos != "windows" {
		cand = strings.TrimSuffix(cand, " (deleted)")
	}
	if _, _, inBundle := status.AppBundleRoot(cand); inBundle {
		return status.ValidateBundleExecutable(cand, goos)
	}
	if isDesktopBackupSuffix(cand) {
		return "", errors.New(status.InternalError("relaunch_backup_path"))
	}
	if fi, err := os.Lstat(cand); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparsePointPath(cand) || !fi.Mode().IsRegular() {
			return "", errors.New(status.InternalError("relaunch_exe_unsafe"))
		}
	}
	return cand, nil
}

// BuildArgs constructs the relaunch argv preserving configured flags, current window visibility, and --relaunch-wait-pid.
func (r *Relauncher) BuildArgs(selfPID int) []string {
	var args []string
	if r != nil {
		if bin := strings.TrimSpace(r.Flags.A4SXBin); bin != "" {
			args = append(args, "--a4sx-bin", bin)
		}
		if r.Flags.ReleaseWebView {
			args = append(args, "--release-webview")
		}
		if r.IsVisible != nil {
			if r.IsVisible() {
				args = append(args, "--show")
			} else {
				args = append(args, "--hidden")
			}
		}
	}
	if selfPID > 0 {
		args = append(args, relaunchWaitFlag, strconv.Itoa(selfPID))
	}
	return args
}

// Restart spawns a new instance of the current executable and triggers clean exit of the current instance.
// Single-flight guarded so concurrent or duplicate restart triggers cannot spawn duplicate replacements.
func (r *Relauncher) Restart() error {
	if r == nil {
		return errors.New(status.InternalError("relauncher not configured"))
	}
	if !r.restarting.CompareAndSwap(false, true) {
		return ErrRestartInProgress
	}
	goos := r.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	var cand string
	var execErr error
	execPath := r.ExecPath
	if execPath == nil {
		execPath = os.Executable
	}
	cand, execErr = execPath()
	if execErr != nil && strings.TrimSpace(r.InitialExecPath) == "" {
		r.restarting.Store(false)
		return execErr
	}
	exe, err := resolveRelaunchExe(cand, r.InitialExecPath, goos)
	if err != nil {
		r.restarting.Store(false)
		return err
	}

	getPID := r.GetPID
	if getPID == nil {
		getPID = os.Getpid
	}
	selfPID := getPID()
	args := r.BuildArgs(selfPID)

	// Mark shutting-down state (and write atomic shutting-down marker) BEFORE spawning replacement.
	if r.OnBeforeSpawn != nil {
		r.OnBeforeSpawn(selfPID)
	}

	execSelf := r.ExecSelf
	if execSelf == nil {
		execSelf = startDetachedSelf
	}
	if err := execSelf(exe, args); err != nil {
		if r.OnSpawnFailed != nil {
			r.OnSpawnFailed(selfPID)
		}
		r.restarting.Store(false)
		return err
	}
	if r.ExitFunc != nil {
		if r.ExitDelay > 0 {
			exitFn := r.ExitFunc
			delay := r.ExitDelay
			go func() {
				time.Sleep(delay)
				exitFn()
			}()
		} else {
			r.ExitFunc()
		}
	}
	return nil
}

// UpdateAndRestart runs `<a4sx> update` via runner; if an update actually installed (OK && status=="ok"),
// it restarts the app cleanly. Otherwise (already up-to-date, not_served, unavailable, or error), it does
// NOT restart or exit, and brings the window to front via ShowUI so the user sees the sanitized result.
func (r *Relauncher) UpdateAndRestart(ctx context.Context, runner *status.ActionRunner) status.ActionResult {
	if runner == nil {
		return status.ActionResult{
			OK:      false,
			Action:  "update",
			Status:  status.ActionStatusError,
			Summary: "Update runner unavailable",
			Error:   status.InternalError("action runner is nil"),
		}
	}
	res := runner.RunUpdate(ctx)
	if res.OK && res.Status == status.ActionStatusOK {
		if err := r.Restart(); err != nil {
			res.OK = false
			res.Status = status.ActionStatusError
			res.Summary = TextUpdatedRestartByHand
			res.Error = status.SanitizeOutputWithLimit(err.Error(), 512)
			if r != nil && r.ShowUI != nil {
				r.ShowUI()
			}
			return res
		}
		res.Summary = TextUpdatedRestartingA4sxMesh
		return res
	}
	if r != nil && r.ShowUI != nil {
		r.ShowUI()
	}
	return res
}

type shuttingDownMarker struct {
	PID           int   `json:"pid"`
	StartedAtUnix int64 `json:"started_at_unix"`
}

func sanitizeMarkerKey(id string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(id) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func shuttingDownMarkerPath(baseDir, id string) string {
	dir := strings.TrimSpace(baseDir)
	if dir == "" {
		dir = status.A4SX()
	}
	if strings.TrimSpace(dir) == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "shutting-down-"+sanitizeMarkerKey(id)+".json")
}

// writeShuttingDownMarker atomically records that pid is shutting down so any replacement or
// double-clicked launch waits for pid to exit before acquiring Wails SingleInstance.
func writeShuttingDownMarker(path string, pid int, now time.Time) error {
	if strings.TrimSpace(path) == "" || pid <= 0 {
		return errors.New("invalid shutting-down marker arguments")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(shuttingDownMarker{
		PID:           pid,
		StartedAtUnix: now.UTC().Unix(),
	})
	if err != nil {
		return err
	}
	b = append(b, '\n')

	tmp, err := os.CreateTemp(dir, ".shutting-down-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readRawShuttingDownMarker(path string) (shuttingDownMarker, bool) {
	if strings.TrimSpace(path) == "" {
		return shuttingDownMarker{}, false
	}
	f, err := openUIPrefsFile(path)
	if err != nil {
		return shuttingDownMarker{}, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > shuttingDownMarkerMaxLen {
		return shuttingDownMarker{}, false
	}
	b, err := io.ReadAll(io.LimitReader(f, shuttingDownMarkerMaxLen+1))
	if err != nil || len(b) == 0 || len(b) > shuttingDownMarkerMaxLen {
		return shuttingDownMarker{}, false
	}
	var m shuttingDownMarker
	if err := json.Unmarshal(b, &m); err != nil {
		return shuttingDownMarker{}, false
	}
	if m.PID <= 0 || m.StartedAtUnix <= 0 {
		return shuttingDownMarker{}, false
	}
	return m, true
}

// readShuttingDownMarker returns a live, unexpired shutting-down marker for another process.
// Corrupt, truncated, oversized, future-skewed, expired (> maxAge), or dead-PID markers are
// safely treated as expired.
func readShuttingDownMarker(path string, selfPID int, now time.Time, maxAge time.Duration, aliveFn func(int) bool) (shuttingDownMarker, bool) {
	m, ok := readRawShuttingDownMarker(path)
	if !ok {
		return shuttingDownMarker{}, false
	}
	if m.PID == selfPID {
		return shuttingDownMarker{}, false
	}
	started := time.Unix(m.StartedAtUnix, 0)
	if maxAge > 0 {
		if now.Sub(started) > maxAge || started.Sub(now) > maxAge {
			return shuttingDownMarker{}, false
		}
	}
	if aliveFn == nil {
		aliveFn = status.ProcessAlive
	}
	if !aliveFn(m.PID) {
		return shuttingDownMarker{}, false
	}
	return m, true
}

// removeShuttingDownMarker best-effort removes path only if it belongs to pid (or is corrupt),
// so an exiting older instance never removes a newer instance's shutting-down marker.
func removeShuttingDownMarker(path string, pid int) {
	if strings.TrimSpace(path) == "" {
		return
	}
	m, ok := readRawShuttingDownMarker(path)
	if !ok || m.PID == pid {
		_ = os.Remove(path)
	}
}

func pollProcessExit(pid int, maxWait time.Duration, aliveFn func(int) bool) bool {
	if pid <= 0 || pid == os.Getpid() {
		return true
	}
	if aliveFn == nil {
		aliveFn = status.ProcessAlive
	}
	if !aliveFn(pid) {
		return true
	}
	if maxWait <= 0 {
		return false
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		if !aliveFn(pid) {
			return true
		}
	}
	return !aliveFn(pid)
}

// waitForPreviousPID waits up to maxWait for a relaunching parent PID to exit before acquiring SingleInstance.
// Returns true if the PID exited (or was invalid/already gone), false if it was still alive after maxWait.
func waitForPreviousPID(pidStr string, maxWait time.Duration, aliveFn func(int) bool) bool {
	pid, err := strconv.Atoi(strings.TrimSpace(pidStr))
	if err != nil || pid <= 0 || pid == os.Getpid() {
		return true
	}
	if aliveFn != nil {
		return pollProcessExit(pid, maxWait, aliveFn)
	}
	return waitForProcessExit(pid, maxWait)
}

type startupWaitOpts struct {
	WaitPIDStr string
	MarkerPath string
	MaxWait    time.Duration
	MarkerAge  time.Duration
	SelfPID    int
	Now        func() time.Time
	WaitPIDFn  func(pid int, remaining time.Duration) bool
	AliveFn    func(pid int) bool
	OnTimeout  func(title, body string)
	OnWaited   func(pid int, elapsed time.Duration)
	GOOS       string
}

// coordinateStartupWait waits (within a shared MaxWait budget) for both any explicit --relaunch-wait-pid
// and any live shutting-down marker to exit before Wails SingleInstance is acquired.
// If the previous instance is still alive when MaxWait expires, OnTimeout is invoked and false is returned.
func coordinateStartupWait(opts startupWaitOpts) bool {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	maxWait := opts.MaxWait
	if maxWait <= 0 {
		maxWait = relaunchWaitTimeout
	}
	markerAge := opts.MarkerAge
	if markerAge <= 0 {
		markerAge = shuttingDownMarkerMaxAge
	}
	selfPID := opts.SelfPID
	if selfPID <= 0 {
		selfPID = os.Getpid()
	}
	aliveFn := opts.AliveFn
	if aliveFn == nil {
		aliveFn = status.ProcessAlive
	}
	waitPIDFn := opts.WaitPIDFn
	if waitPIDFn == nil {
		if opts.AliveFn != nil {
			waitPIDFn = func(pid int, remaining time.Duration) bool {
				return pollProcessExit(pid, remaining, aliveFn)
			}
		} else {
			waitPIDFn = waitForProcessExit
		}
	}

	notifyTimeout := func() bool {
		if opts.OnTimeout != nil {
			title, body := restartTimeoutAlertText(opts.GOOS)
			opts.OnTimeout(title, body)
		}
		return false
	}

	deadline := nowFn().Add(maxWait)

	// 1. Explicit --relaunch-wait-pid from a Restart / Update and restart handoff.
	if pid, err := strconv.Atoi(strings.TrimSpace(opts.WaitPIDStr)); err == nil && pid > 0 && pid != selfPID {
		tStart := nowFn()
		rem := deadline.Sub(tStart)
		if !waitPIDFn(pid, rem) {
			return notifyTimeout()
		}
		if opts.OnWaited != nil {
			opts.OnWaited(pid, nowFn().Sub(tStart))
		}
	}

	// 2. Shutting-down marker (covers both post-wait handoff and normal double-click during shutdown).
	if strings.TrimSpace(opts.MarkerPath) == "" {
		return true
	}
	for {
		now := nowFn()
		m, ok := readShuttingDownMarker(opts.MarkerPath, selfPID, now, markerAge, aliveFn)
		if !ok {
			return true
		}
		rem := deadline.Sub(now)
		if rem <= 0 {
			if !aliveFn(m.PID) {
				return true
			}
			return notifyTimeout()
		}
		tStart := now
		if !waitPIDFn(m.PID, rem) {
			return notifyTimeout()
		}
		if opts.OnWaited != nil {
			opts.OnWaited(m.PID, nowFn().Sub(tStart))
		}
		// If the same PID is somehow still reported alive after waitPIDFn returned true, guard against spinning.
		if aliveFn(m.PID) && nowFn().After(deadline) {
			return notifyTimeout()
		}
	}
}
