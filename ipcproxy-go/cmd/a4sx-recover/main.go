// Command a4sx-recover is the tiny unexchanged post-update recovery starter
// for the desktop 4-binary bundle (a4sx-mesh, a4sx, a4sx-ipc-proxy,
// a4sx-watchdog).
//
// It imports only the Go standard library plus internal/updatejournal,
// internal/update, and internal/install, with zero dependency on a4sx-watchdog
// or a4sx-mesh, and never touches running cell sessions.
//
// Lifecycle invariants:
//   - Startup: launched by the existing single host-watchdog Task Scheduler /
//     LaunchAgent entry (wrapping a4sx-watchdog, zero extra scheduled tasks to
//     uninstall; wiring the task command waits for a review
//     before enabling).
//   - Self-update: never replaced during routine swap / pending_verify; only
//     replaced by the installer or strictly post-ConfirmHealthy once the
//     4-binary update is already committed.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const rollbackJournalEnv = "A4SX_ROLLBACK_JOURNAL"

type recoverOptions struct {
	journalPath  string
	installDir   string
	watchdogPath string
	once         bool
	jsonOut      bool
	watchdogArgs []string
}

type recoverResult struct {
	OK                 bool   `json:"ok"`
	Action             string `json:"action"`
	SwitchEnabled      bool   `json:"switch_enabled"`
	WatchdogExitCode   int    `json:"watchdog_exit_code"`
	Attempts           int    `json:"attempts,omitempty"`
	MaxAttempts        int    `json:"max_attempts,omitempty"`
	RolledBack         bool   `json:"rolled_back,omitempty"`
	ResumedRollingBack bool   `json:"resumed_rolling_back,omitempty"`
	DeferredLockBusy   bool   `json:"deferred_lock_busy,omitempty"`
	JournalState       string `json:"journal_state,omitempty"`
	TargetVersion      string `json:"target_version,omitempty"`
	PrevVersion        string `json:"prev_version,omitempty"`
	WatchdogStdout     string `json:"watchdog_stdout,omitempty"`
	WatchdogStderr     string `json:"watchdog_stderr,omitempty"`
	Error              string `json:"error,omitempty"`
}

func main() {
	os.Exit(runRecover(os.Args[1:], os.Stdout, os.Stderr))
}

func parseRecoverArgs(argv []string) (recoverOptions, error) {
	var opts recoverOptions
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			opts.watchdogArgs = append([]string(nil), argv[i+1:]...)
			break
		}
		switch {
		case arg == "--once":
			opts.once = true
		case arg == "--json":
			opts.jsonOut = true
		case arg == "--journal":
			if i+1 >= len(argv) {
				return opts, errors.New("missing_journal_value")
			}
			i++
			opts.journalPath = argv[i]
		case strings.HasPrefix(arg, "--journal="):
			opts.journalPath = strings.TrimPrefix(arg, "--journal=")
		case arg == "--install-dir":
			if i+1 >= len(argv) {
				return opts, errors.New("missing_install_dir_value")
			}
			i++
			opts.installDir = argv[i]
		case strings.HasPrefix(arg, "--install-dir="):
			opts.installDir = strings.TrimPrefix(arg, "--install-dir=")
		case arg == "--watchdog":
			if i+1 >= len(argv) {
				return opts, errors.New("missing_watchdog_value")
			}
			i++
			opts.watchdogPath = argv[i]
		case strings.HasPrefix(arg, "--watchdog="):
			opts.watchdogPath = strings.TrimPrefix(arg, "--watchdog=")
		default:
			return opts, fmt.Errorf("unknown_arg:%s", arg)
		}
	}
	return opts, nil
}

func watchdogBinaryName() string {
	if runtime.GOOS == "windows" {
		return "a4sx-watchdog.exe"
	}
	return "a4sx-watchdog"
}

func normalizeV1JournalPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	const suffix = "-v2.json"
	if len(p) >= len(suffix) {
		tail := p[len(p)-len(suffix):]
		if tail == suffix || (runtime.GOOS == "windows" && strings.EqualFold(tail, suffix)) {
			return p[:len(p)-len(suffix)] + ".json"
		}
	}
	return p
}

func journalFilesExist(v1Path string) bool {
	if v1Path == "" {
		return false
	}
	if _, err := os.Lstat(v1Path); err == nil {
		return true
	}
	v2Path := updatejournal.V2Path(v1Path)
	if v2Path != "" && v2Path != v1Path {
		if _, err := os.Lstat(v2Path); err == nil {
			return true
		}
	}
	return false
}

func resolveInstallDir(explicitInstallDir, explicitWatchdog string, j *updatejournal.JournalV2) string {
	if v := strings.TrimSpace(explicitInstallDir); v != "" {
		return v
	}
	if j != nil && strings.TrimSpace(j.InstallDir) != "" {
		return strings.TrimSpace(j.InstallDir)
	}
	if v := strings.TrimSpace(explicitWatchdog); v != "" {
		return filepath.Dir(v)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		return filepath.Dir(exe)
	}
	return ""
}

func resolveWatchdogPath(explicitWatchdog, installDir string, j *updatejournal.JournalV2) string {
	if v := strings.TrimSpace(explicitWatchdog); v != "" {
		return v
	}
	if installDir == "" {
		return ""
	}
	if j != nil && j.Kind == updatejournal.KindDesktopBundle && strings.TrimSpace(j.TargetBundle) != "" {
		return filepath.Join(installDir, strings.TrimSpace(j.TargetBundle), "Contents", "MacOS", watchdogBinaryName())
	}
	return filepath.Join(installDir, watchdogBinaryName())
}

func execWatchdog(path string, args []string, stdout, stderr io.Writer, capture bool) (int, string, string, error) {
	cmd := exec.Command(path, args...)
	hideConsoleWindow(cmd)
	cmd.Dir = filepath.Dir(path)
	cmd.Env = os.Environ()

	var outBuf, errBuf bytes.Buffer
	if capture {
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
	} else {
		cmd.Stdout = stdout
		cmd.Stderr = stderr
	}

	err := cmd.Run()
	outStr := strings.TrimSpace(outBuf.String())
	errStr := strings.TrimSpace(errBuf.String())
	if err == nil {
		return 0, outStr, errStr, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code == 0 {
			code = 1
		}
		return code, outStr, errStr, nil
	}
	return 1, outStr, errStr, err
}

func emitResult(stdout, stderr io.Writer, jsonOut bool, res recoverResult) {
	if jsonOut {
		b, err := json.Marshal(res)
		if err == nil && stdout != nil {
			_, _ = fmt.Fprintln(stdout, string(b))
		}
		return
	}
	if res.Error != "" && stderr != nil {
		_, _ = fmt.Fprintf(stderr, "a4sx-recover: action=%s err=%s\n", res.Action, res.Error)
	}
}

func runRecover(argv []string, stdout, stderr io.Writer) int {
	opts, err := parseRecoverArgs(argv)
	if err != nil {
		emitResult(stdout, stderr, opts.jsonOut, recoverResult{
			OK:     false,
			Action: "arg_error",
			Error:  err.Error(),
		})
		return 2
	}

	journalPath := normalizeV1JournalPath(opts.journalPath)
	if journalPath == "" {
		journalPath = install.ResolveDesktopJournalPath()
	}
	switchOn := updatejournal.RollbackEnabledForJournal(journalPath)
	if !switchOn {
		installDir := resolveInstallDir(opts.installDir, opts.watchdogPath, nil)
		watchdogPath := resolveWatchdogPath(opts.watchdogPath, installDir, nil)
		if watchdogPath == "" {
			emitResult(stdout, stderr, opts.jsonOut, recoverResult{
				OK:            false,
				Action:        "missing_watchdog",
				SwitchEnabled: false,
				Error:         "missing_watchdog",
			})
			return 2
		}
		code, outStr, errStr, startErr := execWatchdog(watchdogPath, opts.watchdogArgs, stdout, stderr, opts.jsonOut)
		res := recoverResult{
			OK:               code == 0,
			Action:           "passthrough",
			SwitchEnabled:    false,
			WatchdogExitCode: code,
			WatchdogStdout:   outStr,
			WatchdogStderr:   errStr,
		}
		if startErr != nil {
			res.Error = startErr.Error()
		}
		emitResult(stdout, stderr, opts.jsonOut, res)
		return code
	}

	var (
		j       *updatejournal.JournalV2
		loadErr error
	)
	if journalFilesExist(journalPath) {
		_, _ = updatejournal.Prepare(journalPath) // sets a damaged one aside; the watchdog starts in any case
		_, _ = (&updatejournal.Store{}).CloseIfReplaced(journalPath)
		j, loadErr = updatejournal.Load(journalPath)
	}

	installDir := resolveInstallDir(opts.installDir, opts.watchdogPath, j)
	watchdogPath := resolveWatchdogPath(opts.watchdogPath, installDir, j)
	resumedRollingBack := false

	// Step 1: Resume an interrupted rollback left in StateRollingBack.
	if loadErr == nil && j != nil && j.State == updatejournal.StateRollingBack {
		lockDir := strings.TrimSpace(j.InstallDir)
		if lockDir == "" {
			lockDir = installDir
		}
		lk, lockErr := update.AcquireLock(lockDir)
		if lockErr != nil {
			if errors.Is(lockErr, update.ErrUpdateLocked) {
				emitResult(stdout, stderr, opts.jsonOut, recoverResult{
					OK:               true,
					Action:           "deferred_lock_busy",
					SwitchEnabled:    true,
					DeferredLockBusy: true,
					JournalState:     string(j.State),
				})
				return 0
			}
			emitResult(stdout, stderr, opts.jsonOut, recoverResult{
				OK:            false,
				Action:        "resume_lock_error",
				SwitchEnabled: true,
				JournalState:  string(j.State),
				Error:         lockErr.Error(),
			})
			return 1
		}
		var rb *updatejournal.JournalV2
		var rbErr error
		// Without the old copies there is nothing to resume: the journal is closed, and the watchdog starts.
		noWayBack, _ := (&updatejournal.Store{}).CloseIfNoWayBack(journalPath)
		if noWayBack {
			rb, rbErr = updatejournal.Load(journalPath)
		} else {
			rb, rbErr = updatejournal.ExecuteRollback(journalPath, "recover_resume_rolling_back")
		}
		_ = lk.Release()
		if rbErr != nil {
			emitResult(stdout, stderr, opts.jsonOut, recoverResult{
				OK:            false,
				Action:        "resume_rollback_failed",
				SwitchEnabled: true,
				JournalState:  string(j.State),
				Error:         rbErr.Error(),
			})
			return 1
		}
		resumedRollingBack = !noWayBack
		j = rb
		installDir = resolveInstallDir(opts.installDir, opts.watchdogPath, j)
		watchdogPath = resolveWatchdogPath(opts.watchdogPath, installDir, j)
	}

	if watchdogPath == "" {
		emitResult(stdout, stderr, opts.jsonOut, recoverResult{
			OK:                 false,
			Action:             "missing_watchdog",
			SwitchEnabled:      true,
			ResumedRollingBack: resumedRollingBack,
			Error:              "missing_watchdog",
		})
		return 2
	}

	// Step 2: Execute watchdog with passthrough args.
	code, outStr, errStr, startErr := execWatchdog(watchdogPath, opts.watchdogArgs, stdout, stderr, opts.jsonOut)
	if code == 0 {
		action := "watchdog_ok"
		if resumedRollingBack {
			action = "resumed_and_started"
		}
		res := recoverResult{
			OK:                 true,
			Action:             action,
			SwitchEnabled:      true,
			WatchdogExitCode:   0,
			ResumedRollingBack: resumedRollingBack,
			WatchdogStdout:     outStr,
			WatchdogStderr:     errStr,
		}
		if j != nil {
			res.JournalState = string(j.State)
			res.Attempts = j.Attempts
			res.MaxAttempts = j.MaxAttempts
		}
		emitResult(stdout, stderr, opts.jsonOut, res)
		return 0
	}

	// Step 3: Watchdog failed to start (exec error or non-zero exit).
	// Reload journal to observe current state before recording a boot attempt.
	var cur *updatejournal.JournalV2
	if journalFilesExist(journalPath) {
		if loaded, err := updatejournal.Load(journalPath); err == nil {
			cur = loaded
		}
	}

	if cur != nil && (cur.State == updatejournal.StatePendingVerify || cur.State == updatejournal.StateRollingBack) {
		updated, shouldRollback, recErr := updatejournal.RecordBootAttempt(journalPath, true)
		if recErr != nil {
			emitResult(stdout, stderr, opts.jsonOut, recoverResult{
				OK:                 false,
				Action:             "record_attempt_failed",
				SwitchEnabled:      true,
				WatchdogExitCode:   code,
				ResumedRollingBack: resumedRollingBack,
				JournalState:       string(cur.State),
				WatchdogStdout:     outStr,
				WatchdogStderr:     errStr,
				Error:              recErr.Error(),
			})
			return code
		}
		if !shouldRollback {
			res := recoverResult{
				OK:                 false,
				Action:             "attempt_recorded",
				SwitchEnabled:      true,
				WatchdogExitCode:   code,
				Attempts:           updated.Attempts,
				MaxAttempts:        updated.MaxAttempts,
				ResumedRollingBack: resumedRollingBack,
				JournalState:       string(updated.State),
				TargetVersion:      updated.TargetVersion,
				PrevVersion:        updated.PrevVersion,
				WatchdogStdout:     outStr,
				WatchdogStderr:     errStr,
			}
			if startErr != nil {
				res.Error = startErr.Error()
			}
			emitResult(stdout, stderr, opts.jsonOut, res)
			return code
		}

		lockDir := strings.TrimSpace(updated.InstallDir)
		if lockDir == "" {
			lockDir = installDir
		}
		lk, lockErr := update.AcquireLock(lockDir)
		if lockErr != nil {
			deferred := errors.Is(lockErr, update.ErrUpdateLocked)
			action := "rollback_lock_error"
			if deferred {
				action = "deferred_lock_busy"
			}
			emitResult(stdout, stderr, opts.jsonOut, recoverResult{
				OK:                 false,
				Action:             action,
				SwitchEnabled:      true,
				WatchdogExitCode:   code,
				Attempts:           updated.Attempts,
				MaxAttempts:        updated.MaxAttempts,
				DeferredLockBusy:   deferred,
				ResumedRollingBack: resumedRollingBack,
				JournalState:       string(updated.State),
				WatchdogStdout:     outStr,
				WatchdogStderr:     errStr,
				Error:              lockErr.Error(),
			})
			return code
		}

		rb, rbErr := updatejournal.ExecuteRollback(journalPath, "watchdog_failed_to_start")
		_ = lk.Release()
		if rbErr != nil {
			emitResult(stdout, stderr, opts.jsonOut, recoverResult{
				OK:                 false,
				Action:             "rollback_failed",
				SwitchEnabled:      true,
				WatchdogExitCode:   code,
				Attempts:           updated.Attempts,
				MaxAttempts:        updated.MaxAttempts,
				ResumedRollingBack: resumedRollingBack,
				JournalState:       string(updated.State),
				WatchdogStdout:     outStr,
				WatchdogStderr:     errStr,
				Error:              rbErr.Error(),
			})
			return code
		}

		emitResult(stdout, stderr, opts.jsonOut, recoverResult{
			OK:                 true,
			Action:             "rolled_back",
			SwitchEnabled:      true,
			WatchdogExitCode:   code,
			Attempts:           rb.Attempts,
			MaxAttempts:        rb.MaxAttempts,
			RolledBack:         true,
			ResumedRollingBack: resumedRollingBack,
			JournalState:       string(rb.State),
			TargetVersion:      rb.TargetVersion,
			PrevVersion:        rb.PrevVersion,
			WatchdogStdout:     outStr,
			WatchdogStderr:     errStr,
		})
		return 0
	}

	res := recoverResult{
		OK:                 false,
		Action:             "watchdog_failed",
		SwitchEnabled:      true,
		WatchdogExitCode:   code,
		ResumedRollingBack: resumedRollingBack,
		WatchdogStdout:     outStr,
		WatchdogStderr:     errStr,
	}
	if cur != nil {
		res.JournalState = string(cur.State)
	}
	if startErr != nil {
		res.Error = startErr.Error()
	}
	emitResult(stdout, stderr, opts.jsonOut, res)
	return code
}
