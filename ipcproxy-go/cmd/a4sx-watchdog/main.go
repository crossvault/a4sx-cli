// Command a4sx-watchdog is the windowless background host watchdog entry point.
// On Windows it is built with `-ldflags "-H=windowsgui -s -w"` (PE subsystem 2:
// IMAGE_SUBSYSTEM_WINDOWS_GUI) so Task Scheduler (\a4sx\host-watchdog-*) never
// allocates or flashes a blank console window on user logon.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cellsview"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const (
	releaseStampPrefix  = "a4sx-release-stamp:"
	maxWatchdogLogBytes = 1 << 20 // 1 MiB cap before rotating to .1 backup
)

// version is stamped at build time via -ldflags "-X main.version=X.Y.Z"
// (in addition to release.StampedVersionMarker and internal/cli.Version).
var version = "0.0.0-go"

// cellsJSON switches `a4sx-watchdog --cells-json` on: it prints cellsview.Cells() and ends. Off: refused like any
// other unknown argument.
var cellsJSON = false

// watchdogGOOS is runtime.GOOS in production and overridable in unit tests.
var watchdogGOOS = runtime.GOOS

// watchdogStdout is os.Stdout in production and overridable in unit tests.
var watchdogStdout io.Writer = os.Stdout

// autostartDisabledExitCode returns EX_CONFIG (78) on Linux so systemd's
// RestartPreventExitStatus=78 halts restart loops when machine autostart is off,
// while returning 0 on macOS (LaunchAgent KeepAlive SuccessfulExit=false) and Windows.
func autostartDisabledExitCode(goos string) int {
	if goos == "linux" {
		return install.SystemdRefusedExitCode
	}
	return 0
}

func init() {
	if v, ok := strings.CutPrefix(release.StampedVersionMarker, releaseStampPrefix); ok && v != "" && v != "unstamped" {
		cli.Version = v
		version = v
		return
	}
	if version != "" && version != "0.0.0-go" {
		cli.Version = version
	}
}

func main() {
	// Watchdog is an idle background supervisor; cap OS threads and heap overhead when unset.
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > 2 {
		runtime.GOMAXPROCS(2)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(25)
	}
	logPath := orchestrator.DefaultWatchdogLogPath()
	defer func() {
		if recover() != nil {
			writeWatchdogLog(logPath, "watchdog: panic")
			os.Exit(1)
		}
	}()
	os.Exit(runWatchdog(os.Args[1:], logPath, orchestrator.HostRunOptions{
		StartHarnessFunc:    attachcmd.StartForHookHarness,
		StartMCPHarnessFunc: attachcmd.StartForHookMCPHarness,
	}))
}

func runWatchdog(argv []string, logPath string, baseOpts orchestrator.HostRunOptions) int {
	for _, arg := range argv {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			_, _ = fmt.Fprint(watchdogStdout, cli.WatchdogUsageText)
			return 0
		}
	}
	if cellsJSON && len(argv) == 1 && argv[0] == "--cells-json" {
		if json.NewEncoder(os.Stdout).Encode(cellsview.Cells()) != nil {
			return 1
		}
		return 0
	}
	if strings.TrimSpace(logPath) == "" {
		logPath = orchestrator.DefaultWatchdogLogPath()
	}

	cfgPath, explicitCfg, once, err := parseWatchdogArgs(argv)
	if err != nil {
		writeWatchdogLog(logPath, fmt.Sprintf("watchdog: error=%s", err))
		return 2
	}

	nowFn := baseOpts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var logFile io.Writer
	closeLog := func() {}
	ensureLog := func() {
		if logFile != nil {
			return
		}
		logFile, closeLog = openWatchdogLog(logPath)
	}
	defer func() { closeLog() }()

	logLine := func(msg string) {
		ensureLog()
		if logFile == nil {
			return
		}
		_, _ = fmt.Fprintf(logFile, "%s %s\n", nowFn().UTC().Format(time.RFC3339), msg)
	}

	opts := baseOpts
	if opts.StartHarnessFunc == nil {
		opts.StartHarnessFunc = attachcmd.StartForHookHarness
	}
	if opts.StartMCPHarnessFunc == nil {
		opts.StartMCPHarnessFunc = attachcmd.StartForHookMCPHarness
	}
	if cfgPath != "" || explicitCfg {
		opts.ConfigPath = cfgPath
		opts.ExplicitConfig = explicitCfg
	}
	if once {
		opts.Once = true
	}
	// M2: Only open/write watchdog.log after acquiring the singleton lock so 2-minute
	// Task Scheduler repetitions when already_running produce zero log churn.
	prevOnStart := opts.OnStart
	opts.OnStart = func() {
		logLine("watchdog: start")
		if prevOnStart != nil {
			prevOnStart()
		}
		debug.FreeOSMemory()
	}

	opts.OnJournalWarning = func(code string) { logLine("watchdog: " + code) }

	res, err := orchestrator.RunHost(opts)
	if err != nil {
		logLine(fmt.Sprintf("watchdog: error=%s", err))
		return 1
	}
	if res.AlreadyRunning {
		return 0
	}
	if res.AutostartDisabled {
		logLine("watchdog: autostart_disabled")
		return autostartDisabledExitCode(watchdogGOOS)
	}
	if res.RolledBack {
		logLine("watchdog: rolled_back")
		return 0
	}
	state := string(orchestrator.StateIdle)
	if res.Journal != nil && res.Journal.State != "" {
		state = string(res.Journal.State)
	}
	logLine(fmt.Sprintf("watchdog_exit state=%s targets=%d", state, len(res.Snapshot.Targets)))
	return 0
}

func parseWatchdogArgs(argv []string) (cfgPath string, explicitCfg bool, once bool, err error) {
	if len(argv) > 0 && argv[0] == "orchestrate" {
		argv = argv[1:]
	}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--no-tray":
			// Accepted for compatibility with legacy Task Scheduler arguments.
		case arg == "--once":
			once = true
		case arg == "--config":
			if i+1 >= len(argv) {
				return "", false, false, orchestrator.ErrConfigInvalid
			}
			i++
			cfgPath = strings.TrimSpace(argv[i])
			explicitCfg = true
		case strings.HasPrefix(arg, "--config="):
			cfgPath = strings.TrimSpace(strings.TrimPrefix(arg, "--config="))
			explicitCfg = true
		default:
			return "", false, false, orchestrator.ErrConfigInvalid
		}
	}
	return cfgPath, explicitCfg, once, nil
}

func openWatchdogLog(logPath string) (io.Writer, func()) {
	noop := func() {}
	if logPath == "" || strings.ContainsRune(logPath, 0) {
		return nil, noop
	}
	if err := orchestrator.EnsurePrivateDirChain(filepath.Dir(logPath)); err != nil {
		return nil, noop
	}
	if fi, err := os.Lstat(logPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, noop
		}
		if fi.Size() >= maxWatchdogLogBytes {
			rotateWatchdogLog(logPath)
		}
	}
	f, err := pf.OpenNoFollow(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, noop
	}
	if sfi, err := f.Stat(); err != nil || !sfi.Mode().IsRegular() {
		_ = f.Close()
		return nil, noop
	}
	return f, func() { _ = f.Close() }
}

func rotateWatchdogLog(logPath string) {
	backup := logPath + ".1"
	if fi, err := os.Lstat(backup); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return
		}
	}
	_ = pf.RotateFile(logPath, backup)
}

func writeWatchdogLog(logPath, msg string) {
	w, closeFn := openWatchdogLog(logPath)
	defer closeFn()
	if w != nil {
		_, _ = fmt.Fprintf(w, "%s %s\n", time.Now().UTC().Format(time.RFC3339), msg)
	}
}
