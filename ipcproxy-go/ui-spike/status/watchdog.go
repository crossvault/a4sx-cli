package status

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

const (
	// RebootRecoveryYes indicates the cell will be brought back after a restart.
	RebootRecoveryYes = "yes"
	// RebootRecoveryStoppedByUser indicates the user explicitly stopped the cell.
	RebootRecoveryStoppedByUser = "stopped_by_user"
	// RebootRecoveryWatchdogOff indicates the computer-wide host watchdog is turned off.
	RebootRecoveryWatchdogOff = "watchdog_off"
	// RebootRecoveryUnknown indicates the host watchdog setting could not be read reliably.
	RebootRecoveryUnknown = "unknown"
	// RebootRecoveryManual indicates a pull-only harness that must be reconnected manually after restart.
	RebootRecoveryManual = "manual"

	// WatchdogProbeTimeout bounds watchdog status queries and CLI toggle commands.
	WatchdogProbeTimeout = 10 * time.Second

	// watchdogCacheTTL bounds how long a clean OS watchdog query result is reused
	// so tray-idle polling does not spawn schtasks.exe every 20 seconds.
	watchdogCacheTTL = 60 * time.Second

	watchdogTaskPrefix = `\a4sx\host-watchdog-`
	watchdogLaunchLbl  = "com.crossvault.a4sx.watchdog"
)

// ErrWatchdogRefused is returned when a watchdog safety or manifest verification check fails.
var ErrWatchdogRefused = errors.New("watchdog refused")

// watchdogRefusal is ErrWatchdogRefused with just the words for a person.
type watchdogRefusal string

func (w watchdogRefusal) Error() string        { return string(w) }
func (w watchdogRefusal) Is(target error) bool { return target == ErrWatchdogRefused }

// WatchdogStatus reports whether the host watchdog (reboot recovery) is enabled on this computer.
type WatchdogStatus struct {
	Enabled      bool   `json:"enabled"`
	Supported    bool   `json:"supported"`
	NeedsInstall bool   `json:"needs_install,omitempty"`
	NoCLI        bool   `json:"no_cli,omitempty"` // a Mac where nothing could bring cells back: off, and no installed CLI to turn it on
	TaskName     string `json:"task_name,omitempty"`
	Error        string `json:"error,omitempty"`
	ErrorMessage string `json:"error_message,omitempty"`
	ErrorDetail  string `json:"error_detail,omitempty"`
}

// ComputeCellRebootRecovery returns "yes", "stopped_by_user", or "watchdog_off" for a local cell.
func ComputeCellRebootRecovery(watchdogEnabled, stoppedByUser bool) string {
	if !watchdogEnabled {
		return RebootRecoveryWatchdogOff
	}
	if stoppedByUser {
		return RebootRecoveryStoppedByUser
	}
	return RebootRecoveryYes
}

// ComputeCellRebootRecoveryFromStatus returns "unknown" when the host watchdog status has an error
// (so the UI never falsely claims "No (turned off for this computer)"), otherwise delegates to ComputeCellRebootRecovery.
func ComputeCellRebootRecoveryFromStatus(wd WatchdogStatus, stoppedByUser bool) string {
	if strings.TrimSpace(wd.Error) != "" || !wd.Supported {
		return RebootRecoveryUnknown
	}
	return ComputeCellRebootRecovery(wd.Enabled, stoppedByUser)
}

// IsCellStoppedByUser checks (read-only Lstat, never reading file contents) whether `a4sx mesh cell stop`
// wrote the per-cell stopped marker under <a4sxDir>/attach/p/<sha256(iid)[:16]>/stopped.
func IsCellStoppedByUser(a4sxDir, instanceID string) bool {
	iid := strings.TrimSpace(instanceID)
	if a4sxDir == "" || iid == "" {
		return false
	}
	sum := sha256.Sum256([]byte(iid))
	hash16 := hex.EncodeToString(sum[:])[:16]
	stopPath := filepath.Join(a4sxDir, "attach", "p", hash16, "stopped")
	_, err := os.Lstat(stopPath)
	return err == nil
}

// WatchdogTaskNameForSID returns the deterministic per-user Windows Scheduled Task name
// (\a4sx\host-watchdog-<12-hex>) matching ipcproxy-go/internal/install.
func WatchdogTaskNameForSID(userSID string) (string, error) {
	uid := strings.TrimSpace(userSID)
	if uid == "" {
		return "", errors.New("empty user SID")
	}
	sum := sha256.Sum256([]byte(strings.ToUpper(uid)))
	return watchdogTaskPrefix + hex.EncodeToString(sum[:6]), nil
}

var watchdogTaskNameRx = regexp.MustCompile(`^\\a4sx\\host-watchdog-[0-9a-f]{12}$`)

// parseSchtasksXMLEnabled parses locale-independent Task Scheduler XML returned by
// `schtasks.exe /Query /TN <name> /XML`. Task XML always uses English boolean tokens
// (<Settings><Enabled>true|false</Enabled></Settings>) regardless of Windows UI language.
func parseSchtasksXMLEnabled(xmlOut string) (bool, bool) {
	trimmed := strings.TrimSpace(xmlOut)
	if trimmed == "" {
		return false, false
	}
	// Strip UTF-8 BOM if present.
	trimmed = strings.TrimPrefix(trimmed, "\xef\xbb\xbf")
	// schtasks prints in the OEM code page: an umlaut in the program's path (C:\Users\Jörg\...) isn't valid UTF-8, and the
	// decoder would refuse the whole task. Only <Enabled> is read here, so those letters don't matter.
	trimmed = strings.ToValidUTF8(trimmed, "?")
	// Strip any XML declaration encoding="UTF-16" since Go's xml.Decoder expects UTF-8 input.
	if idx := strings.Index(trimmed, "<Task"); idx >= 0 {
		trimmed = trimmed[idx:]
	}
	var doc struct {
		Settings struct {
			Enabled *bool `xml:"Enabled"`
		} `xml:"Settings"`
	}
	if err := xml.Unmarshal([]byte(trimmed), &doc); err != nil {
		return false, false
	}
	if doc.Settings.Enabled == nil {
		// In Task Scheduler schema 1.2, <Enabled> defaults to true when omitted.
		return true, true
	}
	return *doc.Settings.Enabled, true
}

// classifySchtasksQueryError distinguishes a genuinely missing Scheduled Task ("off") from
// timeouts, access-denied, or unexpected query errors ("unknown" via non-empty Error).
func classifySchtasksQueryError(ctx context.Context, taskName, out string, err error) WatchdogStatus {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (ctx != nil && ctx.Err() != nil) {
		return WatchdogStatus{
			Enabled:   false,
			Supported: true,
			TaskName:  taskName,
			Error:     TextComputerTookTooLong,
		}
	}
	low := strings.ToLower(out + "\n" + err.Error())
	for _, denied := range []string{"access is denied", "zugriff verweigert", "0x80070005", "permission denied"} {
		if strings.Contains(low, denied) {
			return WatchdogStatus{
				Enabled:      false,
				Supported:    true,
				TaskName:     taskName,
				Error:        TextWatchdogPermissionDenied,
				ErrorMessage: TextWatchdogPermissionDenied,
				ErrorDetail:  SanitizeOutputWithLimit(out, 256),
			}
		}
	}
	for _, missing := range []string{
		"cannot find the file",
		"cannot find the path",
		"does not exist",
		"0x80070002",
		"0x80070003",
		"nicht finden",
		"nicht gefunden",
		"existiert nicht",
		"introuvable",
		"no se puede encontrar",
	} {
		if strings.Contains(low, missing) {
			return WatchdogStatus{
				Enabled:   false,
				Supported: true,
				TaskName:  taskName,
			}
		}
	}
	msg := SanitizeOutputWithLimit(out, 256)
	if msg == "" {
		msg = SanitizeOutputWithLimit(err.Error(), 256)
	}
	return WatchdogStatus{
		Enabled:      false,
		Supported:    true,
		TaskName:     taskName,
		Error:        TextCouldntCheckRestartSetting,
		ErrorMessage: TextCouldntCheckRestartSetting,
		ErrorDetail:  msg,
	}
}

func checkNonRootEUID(euid int) error {
	if euid == 0 {
		return watchdogRefusal(MsgLaunchAgentRefusedAsRoot)
	}
	return nil
}

// resolveManifestVerifiedCLI delegates to ResolveInstalledNativeCLI so WatchdogManager.Set
// enforces full Windows owner SID + SDDL DACL + fail-closed isReparseOrSymlink and POSIX
// dir/file symlink + uid/mode (0o022) + manifest.Files/SHA-256 verification before executing
// `a4sx install` (never trusting A4SX_CLI_BIN or --a4sx-bin overrides).
func resolveManifestVerifiedCLI(installDir string) (string, error) {
	if exe, ok := ResolveInstalledNativeCLI(installDir); ok {
		return exe, nil
	}
	return "", watchdogRefusal(TextCouldntCheckInstalledA4sx)
}

// macAppCLI returns the a4sx inside the running app, when the app lies where `a4sx install` puts its own bundle
// (<appsDir>/a4sx Mesh.app, appsDir defaults to ~/Applications). A Mac has no install-manifest.json, so this is the only
// installed CLI the app can recognise there. Not from any other place (Downloads, a disk image, /Applications): `a4sx
// install` would build a second bundle next to the app.
//
// The a4sx inside must be one that keeps the desktop app (CLI 1.0.3 and later): an older one replaces the app it lies in.
func macAppCLI(exe, appsDir string) (string, bool) {
	root, _, ok := AppBundleRoot(exe)
	if !ok {
		return "", false
	}
	want, err := install.MacAppBundlePath(appsDir)
	if err != nil || !sameCleanPath(root, want) {
		return "", false
	}
	return resolveBundleSibling(exe, "a4sx", "darwin")
}

// WatchdogManager queries the host watchdog read-only and delegates toggles to the canonical
// installed `a4sx` CLI (`install --autostart --yes` / `install --no-autostart --yes`) — single writer.
type WatchdogManager struct {
	CLI         Amdx
	Timeout     time.Duration
	ManifestDir string // optional override for isolated unit tests
	GOOS        string // optional override for isolated unit tests
	QueryFn     func(ctx context.Context) WatchdogStatus
	SetFn       func(ctx context.Context, on bool, exePath string) WatchdogStatus
	RunCLIFn    func(ctx context.Context, exePath string, args []string) (string, error)
	EUIDFn      func() int
	AppCLIFn    func() (string, bool) // optional override for isolated unit tests; defaults to macAppCLI of the running app
}

// appCLI is macAppCLI for the running app; never anything on Windows and Linux.
func (m *WatchdogManager) appCLI() (string, bool) {
	if m.goos() != "darwin" {
		return "", false
	}
	if m != nil && m.AppCLIFn != nil {
		return m.AppCLIFn()
	}
	exe, err := install.InitialDesktopExecPath()
	if err != nil {
		return "", false
	}
	return macAppCLI(exe, "")
}

// NewWatchdogManager constructs a WatchdogManager backed by cli.
func NewWatchdogManager(cli Amdx) *WatchdogManager {
	return &WatchdogManager{
		CLI:     cli,
		Timeout: WatchdogProbeTimeout,
	}
}

func (m *WatchdogManager) timeout() time.Duration {
	if m != nil && m.Timeout > 0 {
		return m.Timeout
	}
	return WatchdogProbeTimeout
}

func (m *WatchdogManager) goos() string {
	if m != nil && m.GOOS != "" {
		return m.GOOS
	}
	return runtime.GOOS
}

// Status reports whether the host watchdog is currently enabled on this computer (read-only).
func (m *WatchdogManager) Status(ctx context.Context) WatchdogStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, m.timeout())
	defer cancel()
	var st WatchdogStatus
	if m != nil && m.QueryFn != nil {
		st = m.QueryFn(runCtx)
	} else {
		st = queryOSWatchdog(runCtx)
	}
	if m.goos() == "darwin" && !st.Enabled && st.Error == "" {
		dir := ""
		if m != nil {
			dir = strings.TrimSpace(m.ManifestDir)
		}
		_, ok, missing := CheckInstalledNativeCLI(dir)
		_, inApp := m.appCLI()
		st.NoCLI = !ok && missing && !inApp
	}
	return st
}

type watchdogStatusCache struct {
	mu     sync.Mutex
	has    bool
	at     time.Time
	status WatchdogStatus
	nowFn  func() time.Time
}

func (c *watchdogStatusCache) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func (c *watchdogStatusCache) get(ttl time.Duration) (WatchdogStatus, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.has || ttl <= 0 || c.now().Sub(c.at) >= ttl {
		return WatchdogStatus{}, false
	}
	return c.status, true
}

func (c *watchdogStatusCache) set(st WatchdogStatus) {
	c.mu.Lock()
	c.status = st
	c.at = c.now()
	c.has = true
	c.mu.Unlock()
}

func (c *watchdogStatusCache) invalidate() {
	c.mu.Lock()
	c.has = false
	c.at = time.Time{}
	c.status = WatchdogStatus{}
	c.mu.Unlock()
}

// InvalidateWatchdogCache clears any cached OS watchdog status so the next Status()
// call re-queries the OS directly (called after enable, disable, or repair).
func InvalidateWatchdogCache() {
	invalidateOSWatchdogCache()
}

// Set delegates toggling the host watchdog to the single canonical CLI writer
// (`a4sx install --autostart --yes` / `a4sx install --no-autostart --yes`) via the
// installed, manifest-verified `a4sx` binary, or on a Mac the one inside the app (never writing plists or tasks directly
// from the UI).
func (m *WatchdogManager) Set(ctx context.Context, on bool) WatchdogStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, m.timeout())
	defer cancel()

	goos := m.goos()
	if goos == "darwin" {
		euid := os.Geteuid()
		if m != nil && m.EUIDFn != nil {
			euid = m.EUIDFn()
		}
		if err := checkNonRootEUID(euid); err != nil {
			st := m.Status(runCtx)
			st.Error = MsgLaunchAgentRefusedAsRoot
			return st
		}
	}

	if m != nil && m.SetFn != nil {
		exePath := ""
		if m.CLI.IsNative() {
			exePath = m.CLI.Bin
		}
		InvalidateWatchdogCache()
		return m.SetFn(runCtx, on, exePath)
	}

	manifestDir := ""
	if m != nil {
		manifestDir = strings.TrimSpace(m.ManifestDir)
	}
	verifiedExe, err := resolveManifestVerifiedCLI(manifestDir)
	if err != nil {
		if exe, ok := m.appCLI(); ok {
			verifiedExe, err = exe, nil
		}
	}
	if err != nil {
		st := m.Status(runCtx)
		st.Error = SanitizeOutputWithLimit(err.Error(), 256)
		return st
	}

	args := []string{"install", "--no-autostart", "--yes"}
	if on {
		args = []string{"install", "--autostart", "--yes"}
	}

	var out string
	if m != nil && m.RunCLIFn != nil {
		out, err = m.RunCLIFn(runCtx, verifiedExe, args)
	} else {
		out, err = runWatchdogCLI(runCtx, verifiedExe, args)
	}
	InvalidateWatchdogCache()
	st := m.Status(runCtx)
	if err != nil {
		msg := SanitizeOutputWithLimit(out, 256)
		if msg == "" {
			msg = SanitizeOutputWithLimit(err.Error(), 256)
		}
		st.Error = TextCouldntChangeRestartSetting
		st.ErrorMessage = TextCouldntChangeRestartSetting
		st.ErrorDetail = msg
	}
	return st
}

func runWatchdogCLI(ctx context.Context, exePath string, args []string) (string, error) {
	install.BlockProgramInTests("installed CLI", exePath)
	cmd := exec.CommandContext(ctx, exePath, args...)
	hideConsole(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin = nil
	buf := &limitedBuffer{limit: 32 * 1024}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	return buf.buf.String(), err
}
