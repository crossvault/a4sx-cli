// a4sx Mesh desktop app: system tray and native window in Wails v3 (WebView2 on Windows, WebKit on macOS) over ./status.
//
//	a4sx-mesh                   open the window and the tray icon (tray only if the start_hidden preference is set; not on a Mac)
//	a4sx-mesh --hidden          tray only (what start-at-sign-in runs, on Windows with --signin)
//	a4sx-mesh --show            always open the window on launch (overrides start_hidden preference)
//	a4sx-mesh --a4sx-bin PATH   use a native Go a4sx binary (overrides A4SX_CLI_BIN / sibling / amdx fallback)
//	a4sx-mesh --release-webview destroy the hidden WebView on close/minimise to reclaim renderer RAM (recreates on open)
//	a4sx-mesh --snapshot F      write the data the window would show to F as JSON and exit (no GUI)
//	a4sx-mesh --icon F          write the tray icon (status "ok") to F as PNG and exit
package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed assets
var assetsFS embed.FS

const (
	appName            = "a4sx Mesh"
	uniqueID           = "de.crossvault.a4sx.mesh"
	autostartID        = "a4sx-mesh"
	refreshS           = 20
	activeFeedInterval = time.Second
	hiddenFeedInterval = 5 * time.Second
	activeTrayInterval = 2 * time.Second
	hiddenTrayInterval = 5 * time.Second
	timingMaxLines     = 64
	timingPinHeadLines = 8
	timingMaxBytes     = 16 * 1024
)

func feedIntervalForVisible(visible bool) time.Duration {
	if visible {
		return activeFeedInterval
	}
	return hiddenFeedInterval
}

func trayIntervalForVisible(visible bool) time.Duration {
	if visible {
		return activeTrayInterval
	}
	return hiddenTrayInterval
}

func traySyncNeeded(snapAt int64, feedRev uint64, have bool, lastSnapAt int64, lastFeedRev uint64) bool {
	return !have || snapAt != lastSnapAt || feedRev != lastFeedRev
}

var t0 = time.Now()

type timingLog struct {
	mu            sync.Mutex
	path          string
	privateBase   string
	t0            time.Time
	lines         []string
	maxLines      int
	maxBytes      int
	logFn         func(string)
	seenFirstSnap bool
	lastSnapState string
	lastSnapErr   bool
	seenInternal  map[string]bool
	held          bool // lines are only collected until begin
}

func newTimingLog(path string) *timingLog {
	return newTimingLogWithBase(path, "")
}

func newTimingLogWithBase(path, privateBase string) *timingLog {
	return &timingLog{
		path:        path,
		privateBase: privateBase,
		t0:          t0,
		maxLines:    timingMaxLines,
		maxBytes:    timingMaxBytes,
	}
}

// timing notes startup milestones and state transitions in <state>/a4sx/logs/a4sx-mesh-timing.txt
// (strictly bounded, falling back to a private temp subdir only when no state home is set)
// and mirrors them to stderr via log.Print. Nothing is written to the file before begin: a second start that hands over to the
// running app, or a restart that gives up waiting, must not replace the running app's log.
var timing = func() *timingLog {
	path, base := defaultTimingLogLocation()
	l := newTimingLogWithBase(path, base)
	l.logFn = func(line string) { log.Print(line) }
	l.held = true
	return l
}()

// begin starts the file once this process is the running app: the log of the app before it stays as
// a4sx-mesh-timing-previous.txt (one file at most), so the reason for a restart can still be read after it.
func (l *timingLog) begin() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.held {
		return
	}
	l.held = false
	if !l.ensureDirLocked() {
		return
	}
	keepPreviousLog(l.path)
	if len(l.lines) > 0 {
		l.writeLocked()
	}
}

func (l *timingLog) ensureDirLocked() bool {
	if l.path == "" {
		return false
	}
	return ensureTimingLogDir(filepath.Dir(l.path), l.privateBase) == nil
}

func previousLogPath(path string) string {
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "-previous" + ext
}

// keepPreviousLog renames the log at path, best effort. It only ever moves a normal file and
// only ever replaces one: a link at either name is left alone. A missing or empty log doesn't replace an older one.
func keepPreviousLog(path string) {
	if path == "" {
		return
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return
	}
	prev := previousLogPath(path)
	if fi, err := os.Lstat(prev); err == nil && !fi.Mode().IsRegular() || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	_ = os.Rename(path, prev)
}

func (l *timingLog) mark(what string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	entry := l.appendLocked(what)
	logFn := l.logFn
	l.mu.Unlock()
	if logFn != nil && entry != "" {
		logFn(entry)
	}
}

// markInternalError notes the raw text of an internal error once per run: a state that is read again every few seconds would
// push everything else out of the bounded log.
func (l *timingLog) markInternalError(raw string) {
	l.mu.Lock()
	seen := l.seenInternal[raw]
	if !seen {
		if l.seenInternal == nil {
			l.seenInternal = map[string]bool{}
		}
		l.seenInternal[raw] = true
	}
	l.mu.Unlock()
	if !seen {
		l.mark("internal error: " + raw)
	}
}

func init() { status.LogInternalError = timing.markInternalError }

func (l *timingLog) markSnapshot(st string, s status.Snapshot) bool {
	if l == nil {
		return false
	}
	hasErr := len(s.Errors) > 0
	l.mu.Lock()
	var entry string
	if !l.seenFirstSnap {
		l.seenFirstSnap = true
		l.lastSnapState = st
		l.lastSnapErr = hasErr
		entry = l.appendLocked(fmt.Sprintf("first snapshot ready (%s, %s took %d ms, status=%s)", st, s.CLISource, s.TookMS, s.StatusSource))
	} else if st == l.lastSnapState && hasErr == l.lastSnapErr {
		l.mu.Unlock()
		return false
	} else {
		prev := l.lastSnapState
		l.lastSnapState = st
		l.lastSnapErr = hasErr
		entry = l.appendLocked(fmt.Sprintf("snapshot state changed (%s -> %s, err=%v, %s took %d ms, status=%s)", prev, st, hasErr, s.CLISource, s.TookMS, s.StatusSource))
	}
	logFn := l.logFn
	l.mu.Unlock()
	if logFn != nil && entry != "" {
		logFn(entry)
	}
	return true
}

func (l *timingLog) appendLocked(what string) string {
	maxLines := l.maxLines
	if maxLines <= 0 {
		maxLines = timingMaxLines
	}
	maxBytes := l.maxBytes
	if maxBytes <= 0 {
		maxBytes = timingMaxBytes
	}
	header := l.header()
	entry := fmt.Sprintf("%6d ms  %s", time.Since(l.t0).Milliseconds(), strings.ReplaceAll(strings.ReplaceAll(what, "\r", " "), "\n", " "))
	maxEntryBytes := maxBytes - len(header) - 1
	if maxEntryBytes < 0 {
		maxEntryBytes = 0
	}
	if len(entry) > maxEntryBytes {
		entry = entry[:maxEntryBytes]
	}

	pinHead := timingPinHeadLines
	if pinHead > maxLines/2 {
		pinHead = maxLines / 2
	}

	l.lines = append(l.lines, entry)
	if len(l.lines) > maxLines {
		tailCount := maxLines - pinHead
		trimmed := make([]string, 0, maxLines)
		trimmed = append(trimmed, l.lines[:pinHead]...)
		trimmed = append(trimmed, l.lines[len(l.lines)-tailCount:]...)
		l.lines = trimmed
	}

	body := joinLines(l.lines)
	for len(l.lines) > 0 && len(header)+len(body) > maxBytes {
		if len(l.lines) > pinHead {
			l.lines = append(l.lines[:pinHead], l.lines[pinHead+1:]...)
		} else {
			l.lines = l.lines[1:]
		}
		body = joinLines(l.lines)
	}

	if !l.held {
		l.writeLocked()
	}
	return entry
}

func (l *timingLog) header() string {
	return fmt.Sprintf("%s %s/%s pid %d\n", l.t0.Format(time.RFC3339), runtime.GOOS, runtime.GOARCH, os.Getpid())
}

func (l *timingLog) writeLocked() {
	if !l.ensureDirLocked() {
		return
	}
	maxBytes := l.maxBytes
	if maxBytes <= 0 {
		maxBytes = timingMaxBytes
	}
	content := l.header() + joinLines(l.lines)
	if len(content) > maxBytes {
		content = content[:maxBytes]
	}
	_ = writeTimingFilePrivate(l.path, []byte(content), l.privateBase != "")
}

func mark(what string) {
	timing.mark(what)
}

func singleInstanceID() string {
	home, _ := os.UserHomeDir()
	return singleInstanceIDForStateHome(os.Getenv("XDG_STATE_HOME"), home, runtime.GOOS)
}

// singleInstanceIDForStateHome scopes Wails SingleInstance to a custom XDG_STATE_HOME
// so isolated profiles never collide with a user's default running desktop instance.
func singleInstanceIDForStateHome(xdgStateHome, homeDir, goos string) string {
	xdg := strings.TrimSpace(xdgStateHome)
	if xdg == "" {
		return uniqueID
	}
	cleanXDG := filepath.Clean(xdg)
	if goos == "windows" {
		cleanXDG = strings.ToLower(cleanXDG)
	} else if strings.TrimSpace(homeDir) != "" {
		defaultHome := filepath.Clean(filepath.Join(homeDir, ".local", "state"))
		if cleanXDG == defaultHome {
			return uniqueID
		}
	}
	sum := sha256.Sum256([]byte(cleanXDG))
	// Prefix with a letter because D-Bus forbids dot-separated segments starting with a digit (0-9).
	return uniqueID + ".p" + hex.EncodeToString(sum[:8])
}

func healDesktopAutostartForInstance(instanceID string, runFn func() string) string {
	if instanceID != uniqueID {
		return "autostart self-heal skipped (custom state home)"
	}
	if runFn == nil {
		return "autostart self-heal skipped"
	}
	return runFn()
}

// writeDesktopHealthyStartupHeartbeat writes <state>/a4sx/orchestrator/desktop-healthy.json
// after sibling verification and ApplicationStarted succeed, gated behind back_to_last_good
// or A4SX_ROLLBACK_JOURNAL=1 (both off by default).
func writeDesktopHealthyStartupHeartbeat(
	a4sxDir string,
	cliRes status.CLIResolution,
	appVersion string,
	exePathFn func() (string, error),
	now time.Time,
) string {
	if !status.BackToLastGoodEnabled(a4sxDir) {
		return "desktop-healthy: off"
	}
	if strings.TrimSpace(cliRes.Warning) != "" {
		return "desktop-healthy: sibling_warning"
	}
	if exePathFn == nil {
		exePathFn = install.InitialDesktopExecPath
	}
	exePath, err := exePathFn()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return "desktop-healthy: no_exe"
	}
	if _, err := status.WriteDesktopHealthyHeartbeat(a4sxDir, appVersion, exePath, now); err != nil {
		return "desktop-healthy: " + status.SanitizeOutputWithLimit(err.Error(), 120)
	}
	return "desktop-healthy: written"
}

func joinLines(ls []string) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}

func envBool(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func openAgainEnabledFor(goos string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(tryOpenAgainEnv))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return goos == "windows"
}

func envBoolDefaultOn(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

type cliArgs struct {
	a4sxBin        string
	snapshotPath   string
	hasSnapshot    bool
	iconPath       string
	hasIcon        bool
	waitPID        string
	releaseWebView bool
	show           bool
	hidden         bool
	signIn         bool
	help           bool
}

const cliUsageText = `usage: a4sx-mesh [options]
  --hidden                   start in the tray without opening the window
  --show                     always open the window on launch
  --signin                   mark launch as triggered by sign-in autostart
  --a4sx-bin PATH            use a native Go a4sx binary
  --release-webview          destroy hidden WebView on close/minimise
  --snapshot FILE            write snapshot JSON to FILE and exit
  --icon FILE                write tray icon PNG to FILE and exit
  --relaunch-wait-pid PID    wait for previous process PID before starting
  -h, --help                 show this help and exit
`

// parseCLIArgs strictly validates command-line flags before touching markers, tray, or window.
func parseCLIArgs(args []string) (cliArgs, error) {
	var opts cliArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		takeVal := func(name string) (string, error) {
			if strings.HasPrefix(arg, name+"=") {
				v := strings.TrimPrefix(arg, name+"=")
				if v == "" {
					return "", fmt.Errorf("flag %s requires a value", name)
				}
				return v, nil
			}
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
				return "", fmt.Errorf("flag %s requires a value", name)
			}
			i++
			return args[i], nil
		}
		switch {
		case arg == "-h" || arg == "--help":
			opts.help = true
			return opts, nil
		case arg == "--hidden":
			opts.hidden = true
		case arg == "--show":
			opts.show = true
		case arg == "--signin" || arg == install.SignInFlag:
			opts.signIn = true
		case arg == "--release-webview":
			opts.releaseWebView = true
		case arg == "--a4sx-bin" || strings.HasPrefix(arg, "--a4sx-bin="):
			v, err := takeVal("--a4sx-bin")
			if err != nil {
				return opts, err
			}
			opts.a4sxBin = v
		case arg == "--snapshot" || strings.HasPrefix(arg, "--snapshot="):
			v, err := takeVal("--snapshot")
			if err != nil {
				return opts, err
			}
			opts.snapshotPath = v
			opts.hasSnapshot = true
		case arg == "--icon" || strings.HasPrefix(arg, "--icon="):
			v, err := takeVal("--icon")
			if err != nil {
				return opts, err
			}
			opts.iconPath = v
			opts.hasIcon = true
		case arg == relaunchWaitFlag || strings.HasPrefix(arg, relaunchWaitFlag+"="):
			v, err := takeVal(relaunchWaitFlag)
			if err != nil {
				return opts, err
			}
			opts.waitPID = v
		default:
			return opts, fmt.Errorf("unknown argument: %s", arg)
		}
	}
	return opts, nil
}

func handleCLIArgs(args []string, stdout, stderr io.Writer) (cliArgs, int, bool) {
	opts, err := parseCLIArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "a4sx-mesh: %v\n%s", err, cliUsageText)
		return opts, 2, true
	}
	if opts.help {
		fmt.Fprint(stdout, cliUsageText)
		return opts, 0, true
	}
	return opts, 0, false
}

const addCellWizardMountPath = "/add-cell-wizard"

// newAppHTTPHandler builds the desktop app HTTP mux serving bundled UI assets
// plus feature-gated HTTP handlers (currently AddCellWizardHandler at /add-cell-wizard,
// returning 404 when A4SX_ADD_CELL_WIZARD is explicitly off).
func newAppHTTPHandler(assets fs.FS, ui *UI) http.Handler {
	mux := http.NewServeMux()
	wizard := NewWiredAddCellWizard(ui, AddCellWizardEnabled())
	wizardHandler := ui.AddCellWizardHandler(wizard)
	stripWizard := http.StripPrefix(addCellWizardMountPath, wizardHandler)
	mux.Handle(addCellWizardMountPath+"/", stripWizard)
	mux.HandleFunc(addCellWizardMountPath, func(rw http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		r2.URL.RawPath = "/"
		wizardHandler.ServeHTTP(rw, r2)
	})
	mux.Handle("/", application.BundledAssetFileServer(assets))
	return mux
}

func main() {
	opts, code, done := handleCLIArgs(os.Args[1:], os.Stdout, os.Stderr)
	if done {
		os.Exit(code)
	}

	a4sxBin := opts.a4sxBin
	cli := status.FindCLI(a4sxBin)

	if opts.hasSnapshot { // headless check of the data layer
		feed := status.NewFeedPaused(status.A4SX(), nil)
		feed.PollOnce()
		doc := map[string]any{"snapshot": status.Take(cli), "live": feed.View()}
		b, _ := json.MarshalIndent(doc, "", " ")
		if err := os.WriteFile(opts.snapshotPath, b, 0o600); err != nil {
			log.Fatal(err)
		}
		return
	}
	if opts.hasIcon {
		if err := os.WriteFile(opts.iconPath, trayIconForPlatform(runtime.GOOS, "ok"), 0o644); err != nil {
			log.Fatal(err)
		}
		return
	}
	dropSessionMarkers() // not earlier: --snapshot runs without a click
	if err := checkLinuxGUIRuntime(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		showWebView2ErrorDialogNative(appName, err.Error())
		os.Exit(1)
	}
	instanceID := singleInstanceID()
	waitPID := opts.waitPID
	markerPath := shuttingDownMarkerPath(status.A4SX(), instanceID)
	if !coordinateStartupWait(startupWaitOpts{
		WaitPIDStr: waitPID,
		MarkerPath: markerPath,
		MaxWait:    relaunchWaitTimeout,
		MarkerAge:  shuttingDownMarkerMaxAge,
		OnTimeout:  showRestartTimeoutAlert,
		OnWaited: func(pid int, elapsed time.Duration) {
			mark(fmt.Sprintf("previous pid %d exited after %d ms", pid, elapsed.Milliseconds()))
		},
	}) {
		mark("startup aborted: previous instance still running after 60s timeout")
		os.Exit(1)
	}
	hidden := shouldStartHidden(os.Args[1:], loadUIPrefs(status.A4SX()), runtime.GOOS)
	releaseFlag := opts.releaseWebView
	// When the WebView is made and when it goes:
	// - Under --hidden, WebView creation is ALWAYS deferred until first Open (saving ~143 MB WebView2 on Windows
	//   and ~73 MB WKWebView XPC RSS on macOS while idling in the tray).
	// - Once opened, default keeps the WebView warm when hidden for instant reopen; opt in via --release-webview
	//   (or A4SX_RELEASE_WEBVIEW=1) to destroy it again on close/minimise and recreate lazily on reopen.
	releaseWebView := releaseFlag || envBool("A4SX_RELEASE_WEBVIEW")

	feed := status.NewFeed()
	ui := newUI(cli, feed, releaseWebView)
	oldLayout.Store(ui.OldLayout())
	ui.open = cellsOpenHere()
	if envBool(tryOpenCellEnv) {
		ui.clicks = openCellsHere(t0)
	}
	if openAgainEnabledFor(runtime.GOOS) {
		ui.again = newAgainUI(ui, againSystem(t0))
	}
	ui.cellChatEnabled = envBool(tryCellChatEnv)
	assets, _ := fs.Sub(assetsFS, "assets")

	var (
		app              *application.App
		winMu            sync.Mutex
		window           *application.WebviewWindow
		started          atomic.Bool
		windowVisible    atomic.Bool
		windowShownCount atomic.Int64
		shuttingDown     atomic.Bool
		webView2Missing  atomic.Bool
		webView2Once     onceLogger
	)
	setWindowVisible := func(vis bool) {
		windowVisible.Store(vis)
		feed.SetInterval(feedIntervalForVisible(vis))
	}
	setWindowVisible(!hidden)
	beginShutdown := func(reason string) {
		first := !shuttingDown.Swap(true)
		_ = writeShuttingDownMarker(markerPath, os.Getpid(), time.Now())
		if first && reason != "" {
			mark(reason)
		}
	}
	cancelShutdown := func() {
		shuttingDown.Store(false)
		removeShuttingDownMarker(markerPath, os.Getpid())
	}
	cleanupShutdownMarker := func() {
		removeShuttingDownMarker(markerPath, os.Getpid())
	}
	bgForTheme := func(isDark bool) application.RGBA {
		if isDark {
			return application.NewRGB(20, 20, 22)
		}
		return application.NewRGB(231, 237, 244) // #e7edf4 matches light --bg-sidebar/--bg-titlebar
	}
	// Callers hold winMu, which isn't reentrant: newWindow must never lock it.
	newWindow := func(startHidden bool) *application.WebviewWindow {
		if err := handleWebView2Check(&webView2Once, func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
			mark(msg)
		}); err != nil {
			webView2Missing.Store(true)
			return nil
		}
		webView2Missing.Store(false)
		isDark := true
		if started.Load() && app != nil && app.Env != nil {
			isDark = app.Env.IsDarkMode()
		}
		winW, winH, minW, minH := initialWindowBounds(app)
		w := app.Window.NewWithOptions(application.WebviewWindowOptions{
			Name:             "main",
			Title:            appName,
			Width:            winW,
			Height:           winH,
			MinWidth:         minW,
			MinHeight:        minH,
			InitialPosition:  application.WindowCentered,
			Frameless:        runtime.GOOS == "windows",
			Hidden:           startHidden,
			URL:              "/",
			BackgroundColour: bgForTheme(isDark),
			Windows:          application.WindowsWindow{Theme: application.SystemDefault},
			Mac:              application.MacWindow{TitleBar: application.MacTitleBarHiddenInset},
		})
		if releaseWebView {
			// Destroy the WebView on close/minimise so WebView2/WebKit renderer RAM is freed while hidden;
			// tray click or second instance lazily recreates it with warm Go-side data.
			w.OnWindowEvent(events.Common.WindowClosing, func(e *application.WindowEvent) {
				winMu.Lock()
				if window == w {
					window = nil
				}
				winMu.Unlock()
				setWindowVisible(false)
			})
			w.OnWindowEvent(events.Common.WindowMinimise, func(e *application.WindowEvent) {
				winMu.Lock()
				if window == w {
					window = nil
				}
				winMu.Unlock()
				setWindowVisible(false)
				w.Close()
			})
		} else {
			// Default: keep the WebView warm and hidden for instant reopen.
			w.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
				setWindowVisible(false)
				w.Hide()
				e.Cancel()
			})
			w.OnWindowEvent(events.Common.WindowMinimise, func(e *application.WindowEvent) {
				setWindowVisible(false)
				w.Hide()
			})
			w.OnWindowEvent(events.Common.WindowHide, func(e *application.WindowEvent) {
				setWindowVisible(false)
			})
		}
		w.OnWindowEvent(events.Common.WindowShow, func(e *application.WindowEvent) {
			setWindowVisible(true)
			windowShownCount.Add(1)
			mark("window shown")
		})
		mark("window created")
		return w
	}
	show := func() {
		if shuttingDown.Load() {
			return
		}
		before := windowShownCount.Load()
		winMu.Lock()
		w := window
		if w == nil {
			w = newWindow(false)
			window = w
		}
		winMu.Unlock()
		if w == nil {
			return
		}
		setWindowVisible(true)
		w.Show()
		w.Restore()
		w.Focus()
		if windowShownCount.Load() == before && w.IsVisible() {
			windowShownCount.Add(1)
			mark("window shown")
		}
	}

	app = application.New(application.Options{
		Name:        appName,
		Description: TextA4sxMeshOnThisComputer,
		Services:    []application.Service{application.NewService(ui)},
		Assets:      application.AssetOptions{Handler: newAppHTTPHandler(assets, ui)},
		Icon:        trayIcon(256, ""),
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true, // tray app stays alive when WebView is released
		},
		Linux: application.LinuxOptions{
			DisableQuitOnLastWindowClosed: true,
		},
		Mac: application.MacOptions{
			ActivationPolicy: application.ActivationPolicyRegular, // show Dock icon, Cmd+Tab switcher, and macOS menu bar
			ApplicationShouldTerminateAfterLastWindowClosed: false, // closing the window keeps the menu-bar tray icon alive
		},
		OnShutdown: func() {
			beginShutdown("application shutting down")
		},
		PostShutdown: cleanupShutdownMarker,
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: instanceID,
			OnSecondInstanceLaunch: func(data application.SecondInstanceData) {
				if shuttingDown.Load() {
					mark("second instance launch ignored while shutting down")
					return
				}
				go show() // must run off the Win32 UI thread so NewWithOptions/InvokeSync never self-deadlocks
			},
		},
	})
	timing.begin() // New ends a second start itself, so this process is the running app
	ui.app = app
	ui.setWindowControls(
		func() bool {
			winMu.Lock()
			w := window
			winMu.Unlock()
			if w == nil {
				return false
			}
			w.Minimise()
			return true
		},
		func() bool {
			winMu.Lock()
			w := window
			winMu.Unlock()
			if w == nil {
				return false
			}
			w.ToggleMaximise()
			return w.IsMaximised()
		},
		func() bool {
			winMu.Lock()
			w := window
			if w == nil {
				winMu.Unlock()
				return false
			}
			if releaseWebView {
				window = nil
				winMu.Unlock()
				w.Close()
				return true
			}
			winMu.Unlock()
			w.Hide()
			return true
		},
		func() bool {
			winMu.Lock()
			w := window
			winMu.Unlock()
			if w == nil {
				return false
			}
			return w.IsMaximised()
		},
	)
	ui.relauncher = newRelauncher(RelaunchFlags{
		A4SXBin:        a4sxBin,
		ReleaseWebView: releaseFlag,
	}, func() { app.Quit() }, show)
	ui.relauncher.IsVisible = func() bool {
		winMu.Lock()
		w := window
		winMu.Unlock()
		return w != nil && w.IsVisible()
	}
	ui.relauncher.OnBeforeSpawn = func(int) {
		beginShutdown("restart requested")
	}
	ui.relauncher.OnSpawnFailed = func(int) {
		cancelShutdown()
	}

	// Defer WebView window creation whenever started with --hidden so neither WebView2 (~143 MB) nor
	// WKWebView's XPC helpers (~73 MB RSS) are instantiated until the user opens the window.
	if !hidden {
		winMu.Lock()
		window = newWindow(false)
		winMu.Unlock()
	}

	if runtime.GOOS == "darwin" {
		appMenu := app.NewMenu()
		appMenu.AddRole(application.AppMenu)
		appMenu.AddRole(application.FileMenu)
		appMenu.AddRole(application.EditMenu)
		appMenu.AddRole(application.WindowMenu)
		app.Menu.SetApplicationMenu(appMenu)

		app.Event.OnApplicationEvent(events.Mac.ApplicationShouldHandleReopen, func(*application.ApplicationEvent) {
			go show()
		})
	}

	tray := app.SystemTray.New()
	lastTrayState := "off"
	tray.SetIcon(trayIconForPlatform(runtime.GOOS, lastTrayState))
	var lastTrayTip string
	if err := handleWebView2Check(&webView2Once, func(msg string) {
		fmt.Fprintln(os.Stderr, msg)
		mark(msg)
	}); err != nil {
		webView2Missing.Store(true)
		lastTrayTip = appName + ": " + webView2MissingShort
	} else {
		lastTrayTip = appName + ": starting…"
	}
	tray.SetTooltip(lastTrayTip)
	var trayMu sync.Mutex
	tray.OnClick(func() { go show() })
	var trayMenuMu sync.Mutex
	lastAttnSig := "__init__"
	openAttentionTarget := func(nav status.AttentionNav) {
		ui.SetPendingNav(nav)
		show()
	}
	makeMenu := func(attn status.AttentionSummary) *application.Menu {
		return buildTrayMenu(app, attn, openAttentionTarget, show, ui, func() {
			beginShutdown("quit requested")
			ui.open.quit() // a sign-out or an update ends the app without this
			app.Quit()
		})
	}
	applyTrayState := func(s status.Snapshot) (string, string) {
		st, tip := trayState(s)
		st, tip = ui.reconnectTrayOverride(st, tip)
		recheckWebView2Missing(&webView2Missing, &webView2Once)
		if webView2Missing.Load() {
			tip = appName + ": " + webView2MissingShort
		}
		trayMu.Lock()
		iconChanged := st != lastTrayState
		tipChanged := tip != lastTrayTip
		if iconChanged {
			lastTrayState = st
		}
		if tipChanged {
			lastTrayTip = tip
		}
		trayMu.Unlock()
		if iconChanged {
			tray.SetIcon(trayIconForPlatform(runtime.GOOS, st))
		}
		if tipChanged {
			tray.SetTooltip(tip)
		}
		attn := attentionOfSnapshot(s)
		sig := trayAttentionSig(attn)
		trayMenuMu.Lock()
		changed := sig != lastAttnSig
		if changed {
			lastAttnSig = sig
		}
		trayMenuMu.Unlock()
		if changed {
			tray.SetMenu(makeMenu(attn))
		}
		return st, tip
	}
	trayMenuMu.Lock()
	lastAttnSig = ""
	trayMenuMu.Unlock()
	tray.SetMenu(makeMenu(status.AttentionSummary{}))

	ui.onUpdate = func(s status.Snapshot) {
		if feed != nil {
			s = status.OverlayLiveProxies(s, feed.View().Proxies, status.A4SX())
		}
		st, _ := applyTrayState(s)
		timing.markSnapshot(st, s)
		ui.observeNotifications(s)
		ui.observeReconnect(s)
		if SavedBackupUIEnabled {
			ui.tickDailyAutoSave(s)
		}
	}
	syncWindowBG := func() {
		if app == nil || app.Env == nil {
			return
		}
		bg := bgForTheme(app.Env.IsDarkMode())
		winMu.Lock()
		w := window
		winMu.Unlock()
		if w != nil {
			w.SetBackgroundColour(bg)
		}
	}
	refreshStop := make(chan struct{})
	var refreshStopOnce sync.Once
	stopRefresh := func() { refreshStopOnce.Do(func() { close(refreshStop) }) }
	// Common, not Windows.SystemThemeChanged: that one never fires on a Mac.
	app.Event.OnApplicationEvent(events.Common.ThemeChanged, func(*application.ApplicationEvent) {
		syncWindowBG()
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		started.Store(true)
		syncWindowBG()
		mark(fmt.Sprintf("application started (cli=%s, release_webview=%v)", cli.Source(), releaseWebView))
		ui.again.start()
		ui.watchCells()
		ui.refresh()
		// Run best-effort startup housekeeping asynchronously so ApplicationStarted and the first
		// snapshot never block on directory scans, OS autostart checks, or heartbeat disk I/O.
		go func() {
			// Best-effort crash-recovery and strict 16-hex cleanup of leftover backups and stale
			// staging artifacts runs ONLY after SingleInstance confirms this is the primary instance.
			mark(cleanupOldDesktopFiles(install.InitialDesktopExecPath, status.RecoverAndCleanupDesktopOldFiles))
			// Best-effort self-heal of our own autostart entry when the app folder was moved.
			// Skipped when running under a custom state home so isolated instances never touch OS autostart state.
			mark(healDesktopAutostartForInstance(instanceID, func() string {
				return healDesktopAutostart(install.DesktopLaunchExecPath, status.SelfHealDesktopAutostart)
			}))
			// Write private desktop-healthy.json startup heartbeat ONLY when back_to_last_good or
			// A4SX_ROLLBACK_JOURNAL=1 AND sibling check + ApplicationStarted have succeeded.
			mark(writeDesktopHealthyStartupHeartbeat(status.A4SX(), cli.ResolutionInfo(), resolvedAppVersion(), install.InitialDesktopExecPath, time.Now().UTC()))
		}()
		go func() {
			ticker := time.NewTicker(refreshS * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-refreshStop:
					return
				case <-ticker.C:
					ui.refresh()
				}
			}
		}()
		go func() {
			var (
				haveTraySync    bool
				lastTraySnapAt  int64
				lastTrayFeedRev uint64
			)
			for {
				timer := time.NewTimer(trayIntervalForVisible(windowVisible.Load()))
				select {
				case <-refreshStop:
					timer.Stop()
					return
				case <-timer.C:
				}
				snap := ui.Snapshot()
				if snap == nil || feed == nil {
					continue
				}
				feedRev := feed.Revision()
				if !traySyncNeeded(snap.At, feedRev, haveTraySync, lastTraySnapAt, lastTrayFeedRev) {
					continue
				}
				haveTraySync = true
				lastTraySnapAt = snap.At
				lastTrayFeedRev = feedRev
				applyTrayState(status.OverlayLiveProxies(*snap, feed.View().Proxies, status.A4SX()))
			}
		}()
	})
	if err := app.Run(); err != nil {
		stopRefresh()
		feed.Stop()
		cleanupShutdownMarker()
		log.Fatal(err)
	}
	stopRefresh()
	feed.Stop()
	cleanupShutdownMarker()
}

// buildTrayMenu constructs the system tray menu with version header, optional attention rows, and standard actions.
func buildTrayMenu(app *application.App, attn status.AttentionSummary, onOpenAttention func(status.AttentionNav), show func(), ui *UI, onQuit func()) *application.Menu {
	menu := app.NewMenu()
	menu.Add(versionLine()).SetEnabled(false)
	rows := trayAttentionRows(attn)
	if len(rows) > 0 {
		menu.AddSeparator()
		for _, row := range rows {
			nav := row.Nav
			menu.Add(row.Label).OnClick(func(*application.Context) { go onOpenAttention(nav) })
		}
		menu.AddSeparator()
	}
	menu.Add("Open a4sx Mesh").OnClick(func(*application.Context) { go show() })
	menu.Add("Refresh now").OnClick(func(*application.Context) { go ui.refresh() })
	menu.AddSeparator()
	menu.Add("Update and restart").OnClick(func(*application.Context) { go ui.UpdateAndRestartFromTray() })
	menu.Add("Restart").OnClick(func(*application.Context) { go ui.RestartApp() })
	menu.AddSeparator()
	menu.Add("Quit").OnClick(func(*application.Context) { onQuit() })
	return menu
}

// trayAttentionRow is one quiet, secret-free action row shown in the system tray menu when something waits for the user.
type trayAttentionRow struct {
	Label string
	Nav   status.AttentionNav
}

const maxTrayTooltipUTF16 = 127

func attentionOfSnapshot(s status.Snapshot) status.AttentionSummary {
	if !status.IsSignedIn(s.Me) {
		return status.AttentionSummary{}
	}
	if s.Attention != nil {
		return *s.Attention
	}
	return status.ComputeAttention(s, "")
}

func truncateUTF16(s string, maxUnits int) string {
	if maxUnits <= 0 {
		return ""
	}
	enc := utf16.Encode([]rune(s))
	if len(enc) <= maxUnits {
		return s
	}
	ellipsis := utf16.Encode([]rune("…"))
	limit := maxUnits - len(ellipsis)
	if limit <= 0 {
		return "…"
	}
	// Never split a UTF-16 surrogate pair.
	if utf16.IsSurrogate(rune(enc[limit-1])) && limit > 0 {
		limit--
	}
	runes := utf16.Decode(enc[:limit])
	return string(runes) + "…"
}

func formatTrayTooltip(running int, attn status.AttentionSummary) string {
	if attn.Total == 0 {
		switch {
		case running == 1:
			return fmt.Sprintf("%s: 1 cell running here", appName)
		case running > 1:
			return fmt.Sprintf("%s: %d cells running here", appName, running)
		default:
			return appName + TextSignedInNoCellsRunningHere
		}
	}
	var parts []string
	if attn.JoinRequests == 1 {
		parts = append(parts, "1 join request")
	} else if attn.JoinRequests > 1 {
		parts = append(parts, fmt.Sprintf("%d join requests", attn.JoinRequests))
	}
	if attn.PendingCells == 1 {
		parts = append(parts, "1 pending cell")
	} else if attn.PendingCells > 1 {
		parts = append(parts, fmt.Sprintf("%d pending cells", attn.PendingCells))
	}
	if attn.Confirmations == 1 {
		parts = append(parts, "1 confirmation")
	} else if attn.Confirmations > 1 {
		parts = append(parts, fmt.Sprintf("%d confirmations", attn.Confirmations))
	}
	if attn.Claims == 1 {
		parts = append(parts, "1 claim")
	} else if attn.Claims > 1 {
		parts = append(parts, fmt.Sprintf("%d claims", attn.Claims))
	}
	if attn.WaitingMessages == 1 {
		parts = append(parts, "1 waiting message")
	} else if attn.WaitingMessages > 1 {
		parts = append(parts, fmt.Sprintf("%d waiting messages", attn.WaitingMessages))
	}
	if attn.WaitingReplies == 1 {
		parts = append(parts, "1 waiting reply")
	} else if attn.WaitingReplies > 1 {
		parts = append(parts, fmt.Sprintf("%d waiting replies", attn.WaitingReplies))
	}
	if attn.PendingDrafts == 1 {
		parts = append(parts, "1 waiting draft")
	} else if attn.PendingDrafts > 1 {
		parts = append(parts, fmt.Sprintf("%d waiting drafts", attn.PendingDrafts))
	}
	if attn.WakeHeld == 1 {
		parts = append(parts, "1 held message")
	} else if attn.WakeHeld > 1 {
		parts = append(parts, fmt.Sprintf("%d held messages", attn.WakeHeld))
	}
	if attn.StoppedCells == 1 {
		parts = append(parts, "1 stopped cell")
	} else if attn.StoppedCells > 1 {
		parts = append(parts, fmt.Sprintf("%d stopped cells", attn.StoppedCells))
	}
	if len(parts) == 0 {
		return truncateUTF16(fmt.Sprintf("%s: %d waiting", appName, attn.Total), maxTrayTooltipUTF16)
	}
	return truncateUTF16(appName+": "+strings.Join(parts, " · "), maxTrayTooltipUTF16)
}

func trayAttentionRows(attn status.AttentionSummary) []trayAttentionRow {
	if attn.Total == 0 {
		return nil
	}
	const maxRows = 3
	var rows []trayAttentionRow
	if len(attn.Items) > 0 && len(attn.Items) <= maxRows {
		for _, it := range attn.Items {
			rows = append(rows, trayAttentionRow{
				Label: it.Label,
				Nav: status.AttentionNav{
					Kind:   it.Kind,
					ID:     it.ID,
					MeshID: it.MeshID,
					Cell:   it.Cell,
					URL:    it.Detail,
				},
			})
		}
		return rows
	}
	firstOf := func(kinds ...string) status.AttentionItem {
		for _, it := range attn.Items {
			for _, k := range kinds {
				if it.Kind == k {
					return it
				}
			}
		}
		return status.AttentionItem{}
	}
	if reqTot := attn.JoinRequests + attn.PendingCells; reqTot > 0 {
		it := firstOf(status.AttentionJoinRequest, status.AttentionPendingCell)
		label := fmt.Sprintf("%d join requests — Review", reqTot)
		if reqTot == 1 {
			label = "1 join request — Review"
		}
		rows = append(rows, trayAttentionRow{
			Label: label,
			Nav:   status.AttentionNav{Kind: it.Kind, ID: it.ID, MeshID: it.MeshID, Cell: it.Cell},
		})
	}
	if msgTot := attn.WaitingMessages + attn.WaitingReplies + attn.PendingDrafts + attn.WakeHeld; msgTot > 0 {
		it := firstOf(status.AttentionPendingDraft, status.AttentionWaitingReply, status.AttentionWaitingMessage, status.AttentionWakeHeld)
		label := fmt.Sprintf("%d waiting messages", msgTot)
		if (attn.WaitingReplies > 0 || attn.PendingDrafts > 0) && attn.WaitingMessages == 0 && attn.WakeHeld == 0 {
			label = "An answer is waiting for your yes."
		} else if attn.WakeHeld > 0 && attn.WaitingMessages == 0 && attn.WaitingReplies == 0 && attn.PendingDrafts == 0 {
			if attn.WakeHeld == 1 {
				label = "1 held message"
			} else {
				label = fmt.Sprintf("%d held messages", attn.WakeHeld)
			}
		} else if msgTot == 1 {
			label = "1 waiting message"
		}
		rows = append(rows, trayAttentionRow{
			Label: label,
			Nav:   status.AttentionNav{Kind: it.Kind, ID: it.ID, Cell: it.Cell},
		})
	}
	if attn.StoppedCells > 0 {
		it := firstOf(status.AttentionStoppedCell)
		label := fmt.Sprintf("%d stopped cells", attn.StoppedCells)
		if attn.StoppedCells == 1 {
			label = "1 stopped cell: " + it.Cell
		}
		rows = append(rows, trayAttentionRow{
			Label: label,
			Nav:   status.AttentionNav{Kind: status.AttentionStoppedCell, ID: it.ID, MeshID: it.MeshID, Cell: it.Cell},
		})
	}
	if len(rows) == 0 && attn.Confirmations > 0 {
		it := firstOf(status.AttentionConfirmation)
		rows = append(rows, trayAttentionRow{
			Label: fmt.Sprintf("%d confirmation(s) waiting", attn.Confirmations),
			Nav:   status.AttentionNav{Kind: status.AttentionConfirmation, ID: it.ID, URL: it.Detail},
		})
	}
	if len(rows) == 0 && attn.Claims > 0 {
		it := firstOf(status.AttentionClaim)
		label := "1 pending claim"
		if attn.Claims > 1 {
			label = fmt.Sprintf("%d pending claims", attn.Claims)
		}
		rows = append(rows, trayAttentionRow{
			Label: label,
			Nav:   status.AttentionNav{Kind: status.AttentionClaim, ID: it.ID},
		})
	}
	if len(rows) > maxRows {
		rows = rows[:maxRows]
	}
	return rows
}

func trayAttentionSig(attn status.AttentionSummary) string {
	if attn.Total == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d:%d:%d:%d:%d:%d:%d:%d:%d", attn.JoinRequests, attn.PendingCells, attn.Confirmations, attn.Claims, attn.WaitingMessages, attn.WaitingReplies, attn.PendingDrafts, attn.WakeHeld, attn.StoppedCells)
	for _, r := range trayAttentionRows(attn) {
		b.WriteByte('|')
		b.WriteString(r.Label)
		b.WriteByte(':')
		b.WriteString(r.Nav.Kind)
		b.WriteByte(':')
		b.WriteString(r.Nav.MeshID)
		b.WriteByte(':')
		b.WriteString(r.Nav.Cell)
		b.WriteByte(':')
		b.WriteString(r.Nav.ID)
	}
	return b.String()
}

// trayState is: amber whenever signed in with anything waiting (join requests, waiting messages,
// unexpectedly stopped cells) or zero cells running here; green when signed in with cells running and
// nothing waiting; red when a4sx can't be reached; grey while starting/signed out.
func trayState(s status.Snapshot) (string, string) {
	signedIn := status.IsSignedIn(s.Me)
	runningCells := map[string]bool{}
	if m, ok := s.Cells.(map[string]any); ok {
		if cs, ok := m["cells"].([]any); ok {
			for _, c := range cs {
				if cm, ok := c.(map[string]any); ok {
					name, _ := cm["name"].(string)
					ps, hasPS := s.Proxies[name]
					proxyDead := hasPS && !ps.Reachable && (ps.Error == "stale" || ps.Error == "unreachable" || strings.HasPrefix(ps.Error, "http "))
					if loc, ok := cm["local"].(map[string]any); ok && loc["state"] == "running" && !proxyDead {
						if name == "" {
							name = fmt.Sprint(len(runningCells))
						}
						runningCells[name] = true
					}
				}
			}
		}
	}
	for name, ps := range s.Proxies {
		if ps.Reachable && ps.Mesh != "stopped" {
			runningCells[name] = true
		}
	}
	running := len(runningCells)
	attn := attentionOfSnapshot(s)
	switch {
	case signedIn && attn.Total > 0:
		return "warn", formatTrayTooltip(running, attn)
	case signedIn && running > 0:
		return "ok", formatTrayTooltip(running, attn)
	case signedIn:
		return "warn", formatTrayTooltip(0, attn)
	case len(s.Errors) > 0:
		return "err", appName + TextNotSignedInOrA4sxCant
	}
	return "off", appName + ": not signed in"
}
