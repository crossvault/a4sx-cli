package status

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
)

const (
	MsgInstallDialogTitle = "Install a4sx"
)

// InstallDesktopResult describes the outcome of installing the 4-binary desktop bundle
// into the user's private install directory and enabling sign-in autostart.
type InstallDesktopResult struct {
	OK                bool   `json:"ok"`
	AlreadyNewer      bool   `json:"already_newer,omitempty"`
	CanInstallOlder   bool   `json:"can_install_older,omitempty"`
	InstallOlderLabel string `json:"install_older_label,omitempty"`
	ErrorCode         string `json:"error_code,omitempty"`
	Summary           string `json:"summary"`
	Error             string `json:"error,omitempty"`
	InstallDir        string `json:"install_dir,omitempty"`
	ExePath           string `json:"exe_path,omitempty"`
	AutostartOn       bool   `json:"autostart_on,omitempty"`
}

// DesktopInstaller installs the verified 4-binary bundle via internal/install (single writer)
// and turns on sign-in autostart.
type DesktopInstaller struct {
	ExecPathFn               func() (string, error)
	InstallDir               string
	SourceCLIVersion         string
	SourceAppVersionFn       func() string
	PinsFn                   func() BundledPins
	GOOS                     string
	SkipStartMenu            bool
	EnableWatchdogTask       *bool
	IsTrustedDirFn           func(string) bool
	ProbeCLIVersionFn        func(ctx context.Context, cliPath string) string
	ProbeInstalledCLIVersion func(ctx context.Context, cliPath string) (string, error)
	InstallFn                func(opts install.InstallOptions) (*install.InstallResult, error)
	Reg                      install.RegBackend
	TaskRunner               install.TaskRunner
	CreateShortcut           install.CreateShortcutFunc
}

func (d *DesktopInstaller) pins() BundledPins {
	if d != nil && d.PinsFn != nil {
		return d.PinsFn()
	}
	return currentBundledPins()
}

func (d *DesktopInstaller) goos() string {
	if d != nil && d.GOOS != "" {
		return d.GOOS
	}
	return runtime.GOOS
}

func (d *DesktopInstaller) isTrustedDir(dir string) bool {
	if d != nil && d.IsTrustedDirFn != nil {
		return d.IsTrustedDirFn(dir)
	}
	return isTrustedExecutableDir(dir)
}

func (d *DesktopInstaller) enableWatchdogTask() bool {
	if d != nil && d.EnableWatchdogTask != nil {
		return *d.EnableWatchdogTask
	}
	return d.goos() == "windows" || (d != nil && d.TaskRunner != nil)
}

func (d *DesktopInstaller) execPath() (string, error) {
	if d != nil && d.ExecPathFn != nil {
		return d.ExecPathFn()
	}
	return os.Executable()
}

// sourceCLIProbeTimeout: offline, but the first start of a new program can take long (virus scanners look at it first).
const sourceCLIProbeTimeout = 20 * time.Second

func (d *DesktopInstaller) probeCLIVersion(ctx context.Context, cliPath string) string {
	if d != nil && strings.TrimSpace(d.SourceCLIVersion) != "" {
		return strings.TrimSpace(d.SourceCLIVersion)
	}
	if d != nil && d.ProbeCLIVersionFn != nil {
		return strings.TrimSpace(d.ProbeCLIVersionFn(ctx, cliPath))
	}
	runCtx, cancel := context.WithTimeout(ctx, sourceCLIProbeTimeout)
	defer cancel()
	// Never --version: that one also asks the server, and hangs without a network.
	out, err := runWatchdogCLI(runCtx, cliPath, []string{update.SelfCheckArg})
	if err != nil {
		return ""
	}
	return extractVersionString(out)
}

func (d *DesktopInstaller) appVersion() string {
	if d != nil && d.SourceAppVersionFn != nil {
		return strings.TrimSpace(d.SourceAppVersionFn())
	}
	return ""
}

// FormatInstallDialogBody formats the approved verbatim body string for the "Install a4sx" dialog.
func FormatInstallDialogBody(installDir string) string {
	return fmt.Sprintf(MsgInstallDialogBodyTemplate, installDir)
}

// InstallAndEnableAutostart strictly verifies the 3 pinned companion checksums and folder rights,
// calls install.Install with RequireAllDesktopBinaries + EnableAutostart (+ watchdog task on Windows),
// and maps every refusal/error cleanly to the approved verbatim messages.
func (d *DesktopInstaller) InstallAndEnableAutostart(ctx context.Context) InstallDesktopResult {
	return d.InstallAndEnableAutostartWithOptions(ctx, false)
}

// InstallAndEnableAutostartWithOptions runs InstallAndEnableAutostart, optionally allowing an
// explicit downgrade override (AllowDowngrade) when the user opts to install an older version.
func (d *DesktopInstaller) InstallAndEnableAutostartWithOptions(ctx context.Context, allowDowngrade bool) InstallDesktopResult {
	if ctx == nil {
		ctx = context.Background()
	}
	pins := d.pins()
	if !pins.isComplete() {
		return InstallDesktopResult{
			OK:        false,
			ErrorCode: "checksum_mismatch",
			Summary:   MsgInstallFilesChanged,
		}
	}

	exePath, err := d.execPath()
	if err != nil || strings.TrimSpace(exePath) == "" {
		reason := MsgInstallReasonNoExecutable
		if err != nil {
			reason = SanitizeOutputWithLimit(err.Error(), 160)
		}
		return InstallDesktopResult{
			OK:        false,
			ErrorCode: "install_failed",
			Summary:   MsgInstallFailedCouldntStart,
			Error:     reason,
		}
	}
	appDir := filepath.Clean(filepath.Dir(exePath))
	if !d.isTrustedDir(appDir) {
		return InstallDesktopResult{
			OK:        false,
			ErrorCode: "source_untrusted",
			Summary:   MsgInstallFolderWritable,
		}
	}

	srcCLI := filepath.Join(appDir, install.ExeName())
	if _, statErr := os.Lstat(srcCLI); statErr != nil {
		if os.IsNotExist(statErr) && isZipPreviewDir(appDir, os.TempDir()) {
			return InstallDesktopResult{
				OK:        false,
				ErrorCode: "zip_not_extracted",
				Summary:   MsgInstallExtractFirst,
			}
		}
		return InstallDesktopResult{
			OK:        false,
			ErrorCode: "checksum_mismatch",
			Summary:   MsgInstallFilesChanged,
		}
	}

	// Verify all three sibling binaries against build-time pins BEFORE probing srcCLI __version-plain
	// so an untrusted or tampered binary is never executed.
	verifiedCLI := srcCLI
	if d.InstallFn == nil || (d.SourceCLIVersion == "" && d.ProbeCLIVersionFn == nil) {
		vPath, _, _, warnCode, _, _, ok := resolveBundledSiblingSet(appDir, d.goos(), pins)
		if !ok {
			if warnCode == CLISiblingWarnUntrustedFolder {
				return InstallDesktopResult{
					OK:        false,
					ErrorCode: "source_untrusted",
					Summary:   MsgInstallFolderWritable,
				}
			}
			return InstallDesktopResult{
				OK:        false,
				ErrorCode: "checksum_mismatch",
				Summary:   MsgInstallFilesChanged,
			}
		}
		verifiedCLI = vPath
	}

	srcCLIVer := d.probeCLIVersion(ctx, verifiedCLI)
	srcAppVer := d.appVersion()

	installDir := ""
	if d != nil {
		installDir = strings.TrimSpace(d.InstallDir)
	}
	opts := install.InstallOptions{
		InstallDir:                installDir,
		SourceExe:                 srcCLI,
		SkipStartMenu:             d != nil && d.SkipStartMenu,
		EnableAutostart:           true,
		EnableWatchdogTask:        d.enableWatchdogTask(),
		AllowDowngrade:            allowDowngrade,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			install.ExeName():         strings.ToLower(strings.TrimSpace(pins.CLI)),
			install.ProxyExeName():    strings.ToLower(strings.TrimSpace(pins.Proxy)),
			install.WatchdogExeName(): strings.ToLower(strings.TrimSpace(pins.Watchdog)),
		},
		SourceCLIVersion:         srcCLIVer,
		SourceAppVersion:         srcAppVer,
		ProbeInstalledCLIVersion: d.ProbeInstalledCLIVersion,
		Reg:                      d.Reg,
		TaskRunner:               d.TaskRunner,
		CreateShortcut:           d.CreateShortcut,
	}

	installFn := install.Install
	if d != nil && d.InstallFn != nil {
		installFn = d.InstallFn
	}
	res, err := installFn(opts)
	if err != nil {
		return mapDesktopInstallError(err)
	}
	return InstallDesktopResult{
		OK:          true,
		Summary:     MsgInstallSuccess,
		InstallDir:  res.InstallDir,
		ExePath:     res.ExePath,
		AutostartOn: true,
	}
}

// isZipPreviewDir reports whether dir is where Explorer puts a single file started from inside a zip: a folder
// directly in the temp folder named after the zip ("Temp1_<name>.zip" or "<guid>_<name>.zip.<3 hex>").
func isZipPreviewDir(dir, tempDir string) bool {
	if !zipPreviewDirRE.MatchString(filepath.Base(dir)) {
		return false
	}
	// Compared as files, not as names: %TEMP% often holds the short form (C:\Users\ABCDEF~1\...).
	parent, err := os.Stat(filepath.Dir(filepath.Clean(dir)))
	if err != nil {
		return false
	}
	temp, err := os.Stat(tempDir)
	return err == nil && os.SameFile(parent, temp)
}

var zipPreviewDirRE = regexp.MustCompile(`(?i)^(?:Temp\d+_.+\.zip|\{?[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}?_.+\.zip(?:\.[0-9a-z]{3})?)$`)

func classifyInstallFailureSummary(err error) string {
	if err == nil {
		return MsgInstallFailedGeneric
	}
	if isPlatformDiskFullError(err) {
		return MsgInstallFailedDiskFull
	}
	if isPlatformFileInUseError(err) {
		return MsgInstallFailedFileInUse
	}
	if errors.Is(err, os.ErrPermission) {
		return MsgInstallFailedAccessDenied
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "disk full"),
		strings.Contains(low, "no space left"),
		strings.Contains(low, "not enough space"):
		return MsgInstallFailedDiskFull
	case strings.Contains(low, "access is denied"),
		strings.Contains(low, "permission denied"),
		strings.Contains(low, "zugriff verweigert"):
		return MsgInstallFailedAccessDenied
	case strings.Contains(low, "being used by another process"),
		strings.Contains(low, "sharing violation"),
		strings.Contains(low, "text file busy"),
		strings.Contains(low, "file is locked"),
		strings.Contains(low, "device or resource busy"):
		return MsgInstallFailedFileInUse
	default:
		return MsgInstallFailedGeneric
	}
}

func mapDesktopInstallError(err error) InstallDesktopResult {
	var rbe *install.InstallRollbackError
	if errors.As(err, &rbe) && !rbe.RollbackOK {
		reason := "unexpected error"
		if rbe.Cause != nil {
			reason = SanitizeOutputWithLimit(rbe.Cause.Error(), 200)
		}
		return InstallDesktopResult{
			OK:         false,
			ErrorCode:  "install_rollback_incomplete",
			Summary:    MsgInstallRollbackIncomplete,
			Error:      reason,
			InstallDir: rbe.InstallDir,
		}
	}
	var de *install.DowngradeError
	if errors.As(err, &de) {
		if de.MissingApp {
			return InstallDesktopResult{
				OK:           false,
				AlreadyNewer: true,
				ErrorCode:    "cli_version_mismatch",
				Summary:      fmt.Sprintf(MsgInstallCLIMismatchTemplate, de.Installed, de.Source),
				InstallDir:   de.InstallDir,
			}
		}
		return InstallDesktopResult{
			OK:           false,
			AlreadyNewer: true,
			ErrorCode:    "downgrade_refused",
			Summary:      fmt.Sprintf(MsgInstallNewerExistsTemplate, de.Installed),
			InstallDir:   de.InstallDir,
		}
	}
	switch {
	case errors.Is(err, install.ErrSourceUntrusted):
		return InstallDesktopResult{
			OK:        false,
			ErrorCode: "source_untrusted",
			Summary:   MsgInstallFolderWritable,
		}
	case errors.Is(err, install.ErrChecksumMismatch), errors.Is(err, install.ErrBundleIncomplete), errors.Is(err, install.ErrUnsafeTask):
		if strings.Contains(strings.ToLower(err.Error()), "writable_by_others") || strings.Contains(strings.ToLower(err.Error()), "parent_unsafe") {
			return InstallDesktopResult{
				OK:        false,
				ErrorCode: "source_untrusted",
				Summary:   MsgInstallFolderWritable,
			}
		}
		return InstallDesktopResult{
			OK:        false,
			ErrorCode: "checksum_mismatch",
			Summary:   MsgInstallFilesChanged,
		}
	}
	reason := SanitizeOutputWithLimit(err.Error(), 200)
	return InstallDesktopResult{
		OK:        false,
		ErrorCode: "install_failed",
		Summary:   classifyInstallFailureSummary(err),
		Error:     reason,
	}
}
