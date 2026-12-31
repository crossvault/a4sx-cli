package install

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// RegBackend abstracts per-user Windows Registry writes so tests never touch real HKCU.
type RegBackend interface {
	SetString(keyPath, name, value string) error
	DeleteValue(keyPath, name string) error
}

// RegReader is an optional extension of RegBackend that reads exact pre-existing
// registry values before mutation so rollback can restore them verbatim.
type RegReader interface {
	GetString(keyPath, name string) (value string, exists bool, err error)
}

// RegTypedEntry captures a Windows registry string value together with its exact value type
// (e.g. REG_SZ = 1, REG_EXPAND_SZ = 2) so rollback restores verbatim type as well as data.
type RegTypedEntry struct {
	Value string
	Type  uint32
}

// RegTypedBackend is an optional extension of RegBackend that reads and writes string values
// with their exact registry value type (REG_SZ, REG_EXPAND_SZ).
type RegTypedBackend interface {
	GetStringWithType(keyPath, name string) (entry RegTypedEntry, exists bool, err error)
	SetStringWithType(keyPath, name, value string, valType uint32) error
}

// RegBinaryBackend is an optional extension of RegBackend that reads and writes binary values
// (used to manage Explorer\StartupApproved\Run on explicit autostart enable and restore exact
// prior bytes on rollback).
type RegBinaryBackend interface {
	GetBinary(keyPath, name string) (data []byte, exists bool, err error)
	SetBinary(keyPath, name string, data []byte) error
}

const (
	// DesktopAutostartValueName is the alternate Run value name used by Wails/desktop builds.
	DesktopAutostartValueName = "a4sx-mesh"

	// StartupApprovedKeyPath is the Windows Explorer key storing per-entry Task Manager startup state.
	StartupApprovedKeyPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`

	// RegTypeSZ and RegTypeExpandSZ match Windows REG_SZ and REG_EXPAND_SZ constants.
	RegTypeSZ       uint32 = 1
	RegTypeExpandSZ uint32 = 2
)

// CreateShortcutFunc creates a Start Menu shortcut at shortcutPath pointing to targetExe.
type CreateShortcutFunc func(shortcutPath, targetExe string) error

// StopProxiesFunc stops this host's running ipc-proxies before uninstall removes binaries.
type StopProxiesFunc func() error

// RegisterPluginFunc registers the installed Claude Code plugin marketplace with the `claude` CLI.
// Returning (false, "") means `claude` was not found; (true, "") means registered.
type RegisterPluginFunc func(ctx context.Context, mktDir string, reinstall bool) (bool, string)

// UnregisterPluginFunc unregisters the a4sx Claude Code plugin before its marketplace tree is removed.
// Returning (true, nil) means unregistered; (false, nil) means `claude` was not found (skipped).
type UnregisterPluginFunc func(ctx context.Context, mktDir string) (bool, error)

// InstallOptions configures a per-user installation.
type InstallOptions struct {
	InstallDir                string
	SourceExe                 string
	StateDir                  string
	StartMenuDir              string
	SkipStartMenu             bool
	InstallPlugin             bool                                                      // defaults to false (OFF): native install never touches the shared Claude Code plugin unless explicitly opted in
	EnableAutostart           bool                                                      // defaults to false (OFF); turning on is gated
	EnableWatchdogTask        bool                                                      // defaults to false (OFF); registers per-user Scheduled Task when enabled
	AllowDowngrade            bool                                                      // defaults to false (OFF); when true, bypasses DowngradeError refusal while keeping all security/checksum checks
	RequireAllDesktopBinaries bool                                                      // when true, require all 4 binaries + 3 pinned SHA-256 digests + strict source folder rights
	ExpectedHashes            map[string]string                                         // optional expected 64-hex SHA-256 digests keyed by binary basename
	SourceCLIVersion          string                                                    // optional SemVer 2.0.0 version of the source CLI (for no-downgrade guard + desktop companion)
	SourceAppVersion          string                                                    // optional SemVer 2.0.0 version of the source desktop app (for no-downgrade guard + desktop companion)
	ProbeInstalledCLIVersion  func(ctx context.Context, exePath string) (string, error) // optional override for running installed a4sx __version-plain
	TaskUserID                string
	Reg                       RegBackend
	TaskRunner                TaskRunner
	CreateShortcut            CreateShortcutFunc
	RegisterPlugin            RegisterPluginFunc // optional override for Claude CLI registration
	AgyHomeDir                string             // optional override for user home when refreshing Antigravity hooks.json
	AgyPluginRoot             string             // optional override for Antigravity plugin dir (tests)
}

// InstallResult describes a completed per-user installation.
type InstallResult struct {
	InstallDir         string
	ExePath            string
	ManifestPath       string
	Manifest           *Manifest
	DesktopInstallPath string
	DesktopInstall     *DesktopInstall
	Plugin             *ccplugin.InstallResult
	PluginRegistered   bool
	AgyGuardNoticeFile string
	AgyGuardNoticeKind string // "behind_link" or "read_only"
	JournalWarning     string
}

// Install performs a per-user installation with protected DACL, atomic binary copy,
// optional Start Menu shortcut, gated HKCU Run entry (OFF by default), Claude Code plugin
// pointing at the stable executable path, and a private install-manifest.json.
func Install(opts InstallOptions) (ret *InstallResult, retErr error) {
	installDir := opts.InstallDir
	if installDir == "" {
		var err error
		installDir, err = DefaultInstallDir()
		if err != nil {
			return nil, err
		}
	}
	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	checkPathNotRealForTest("install dir", absDir)
	checkPathNotRealForTest("state dir", opts.StateDir)
	checkPathNotRealForTest("start menu dir", opts.StartMenuDir)
	if isReparseOrSymlink(absDir) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absDir)
	}

	sourceExe := opts.SourceExe
	if sourceExe == "" {
		sourceExe, err = os.Executable()
		if err != nil {
			return nil, err
		}
	}
	if err := validateSourceFile(sourceExe); err != nil {
		return nil, err
	}
	srcDir := filepath.Dir(sourceExe)
	absSrcDir, err := filepath.Abs(srcDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	inPlace := sameCleanPath(absSrcDir, absDir)

	stableExe := filepath.Join(absDir, ExeName())
	stableProxy := filepath.Join(absDir, ProxyExeName())
	stableWatchdog := filepath.Join(absDir, WatchdogExeName())
	stableTray := filepath.Join(absDir, TrayExeName())
	stableRecover := filepath.Join(absDir, RecoverExeName())
	manifestPath := filepath.Join(absDir, ManifestFileName)
	desktopPath := filepath.Join(absDir, DesktopInstallFileName)

	// Load any existing valid manifest and desktop companion BEFORE touching disk
	// (needed for no-downgrade guard, preserving previously recorded artifacts, and
	// byte-exact rollback on failure).
	var (
		prevManifest      *Manifest
		prevManifestBytes []byte
		hadPrevManifest   bool
		prevDesktop       *DesktopInstall
		prevDesktopBytes  []byte
		hadPrevDesktop    bool
		prevRunEntry      *RegistryEntry
	)
	if fi, serr := os.Lstat(manifestPath); serr == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && !isReparseOrSymlink(manifestPath) {
		if raw, rerr := os.ReadFile(manifestPath); rerr == nil {
			hadPrevManifest = true
			prevManifestBytes = raw
		}
	}
	if prev, merr := ReadManifest(manifestPath); merr == nil {
		scope := ManifestScope{
			InstallDir:   absDir,
			StartMenuDir: opts.StartMenuDir,
			StateDir:     opts.StateDir,
		}
		if ValidateManifestScope(prev, scope) == nil {
			prevManifest = prev
			for i := range prev.RegistryValues {
				e := prev.RegistryValues[i]
				if strings.EqualFold(e.Hive, "HKCU") && strings.EqualFold(e.Key, RunKeyPath) && strings.EqualFold(e.Name, RunValueName) {
					cp := e
					prevRunEntry = &cp
					break
				}
			}
		}
	}
	// The app never replaces a manifest it can't read: what that recorded (plugin, shortcut) would be forgotten.
	if _, serr := os.Lstat(manifestPath); opts.RequireAllDesktopBinaries && prevManifest == nil && !os.IsNotExist(serr) {
		return nil, fmt.Errorf("%w: installed_manifest", ErrManifestInvalid)
	}
	if fi, serr := os.Lstat(desktopPath); serr == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && !isReparseOrSymlink(desktopPath) {
		if raw, rerr := os.ReadFile(desktopPath); rerr == nil {
			hadPrevDesktop = true
			prevDesktopBytes = raw
		}
	}
	if prevD, derr := ReadDesktopInstall(desktopPath); derr == nil {
		if ValidateDesktopInstallScope(prevD, absDir) == nil {
			prevDesktop = prevD
		}
	}

	// Discover sibling binaries alongside sourceExe.
	// When installing in-place from absDir itself, never auto-adopt unrecorded files on disk.
	srcProxy := filepath.Join(absSrcDir, ProxyExeName())
	srcWatchdog := filepath.Join(absSrcDir, WatchdogExeName())
	srcTray := filepath.Join(absSrcDir, TrayExeName())
	srcRecover := filepath.Join(absSrcDir, RecoverExeName())

	hasSrcProxy, err := sourceFileExists(srcProxy)
	if err != nil {
		return nil, err
	}
	hasSrcWatchdog, err := sourceFileExists(srcWatchdog)
	if err != nil {
		return nil, err
	}
	hasSrcTray, err := sourceFileExists(srcTray)
	if err != nil {
		return nil, err
	}
	hasSrcRecover, err := sourceFileExists(srcRecover)
	if err != nil {
		return nil, err
	}
	if inPlace {
		hasSrcProxy = (desktopInstallHasFile(prevDesktop, stableProxy) || manifestHasFile(prevManifest, stableProxy)) && hasSrcProxy
		hasSrcWatchdog = manifestHasFile(prevManifest, stableWatchdog) && hasSrcWatchdog
		hasSrcTray = manifestHasFile(prevManifest, stableTray) && hasSrcTray
		hasSrcRecover = desktopInstallHasFile(prevDesktop, stableRecover) && hasSrcRecover
	} else if !opts.RequireAllDesktopBinaries {
		// A plain `a4sx install` runs from any folder (often Downloads), and the app it adopts is started at every
		// sign-in: adopt the app and the proxy lying next to it only with a checksum to hold them against.
		// Without one they are left alone, not refused: the folder may hold anything.
		hasSrcProxy = hasSrcProxy && hasValidExpectedHash(opts.ExpectedHashes, ProxyExeName())
		hasSrcTray = hasSrcTray && hasValidExpectedHash(opts.ExpectedHashes, TrayExeName())
	}

	// Preflight: a damaged journal is set aside only after the install. With rollback journaling enabled, refuse before touching any
	// file if an existing journal can't be read at all; when disabled, the result says so after the install.
	journals, err := checkJournalsForStateDir(opts.StateDir)
	if err != nil && rollbackJournalEnabledForStateDir(opts.StateDir) {
		return nil, err
	}

	// Strictly enforce all 4 binaries + 3 pinned checksums + folder rights when RequireAllDesktopBinaries is set.
	if opts.RequireAllDesktopBinaries {
		if !hasSrcProxy || !hasSrcWatchdog || !hasSrcTray {
			return nil, fmt.Errorf("%w: incomplete_bundle", ErrBundleIncomplete)
		}
		for _, reqName := range []string{ExeName(), ProxyExeName(), WatchdogExeName()} {
			h, ok := lookupExpectedHash(opts.ExpectedHashes, reqName)
			if !ok || !isValidLowerHexSHA256(strings.ToLower(strings.TrimSpace(h))) {
				return nil, fmt.Errorf("%w: hash_missing %s", ErrChecksumMismatch, reqName)
			}
		}
		if err := validateTaskExeSecurity(sourceExe); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSourceUntrusted, err)
		}
		for _, p := range []string{srcProxy, srcWatchdog, srcTray} {
			if err := validateTaskExeSecurity(p); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSourceUntrusted, err)
			}
		}
	}

	// Validate all present source files, folder rights (for watchdog/strict bundle), and SHA-256 digests
	// BEFORE creating/modifying anything in absDir so failure always leaves disk untouched.
	type plannedFile struct {
		baseName string
		srcPath  string
		dstPath  string
	}
	planned := []plannedFile{
		{baseName: ExeName(), srcPath: sourceExe, dstPath: stableExe},
	}
	if hasSrcProxy {
		planned = append(planned, plannedFile{baseName: ProxyExeName(), srcPath: srcProxy, dstPath: stableProxy})
	}
	if hasSrcWatchdog {
		planned = append(planned, plannedFile{baseName: WatchdogExeName(), srcPath: srcWatchdog, dstPath: stableWatchdog})
	}
	if hasSrcTray {
		planned = append(planned, plannedFile{baseName: TrayExeName(), srcPath: srcTray, dstPath: stableTray})
	}
	// Self-update safety invariant: if an existing a4sx-recover[.exe] is already present
	// in absDir AND the rollback journal reports pending_verify / rolling_back (or cannot
	// be read cleanly), NEVER overwrite a4sx-recover. Only install or update a4sx-recover
	// on a fresh install or once CanCleanupPrev is true (idle / committed / rolled_back).
	preserveExistingRecover := false
	if hasSrcRecover && !inPlace {
		if rfi, rErr := os.Lstat(stableRecover); rErr == nil {
			if rfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(stableRecover) {
				return nil, fmt.Errorf("%w: %s", ErrUnsafePath, stableRecover)
			}
			if rfi.Mode().IsRegular() {
				journalPath := resolveDesktopJournalPathForStateDir(opts.StateDir)
				canCleanup, jErr := updatejournal.CanCleanupPrev(journalPath)
				if jErr != nil || !canCleanup {
					preserveExistingRecover = true
				}
			}
		} else if !os.IsNotExist(rErr) {
			return nil, fmt.Errorf("%w: %v", ErrUnsafePath, rErr)
		}
	}
	if hasSrcRecover && !preserveExistingRecover {
		planned = append(planned, plannedFile{baseName: RecoverExeName(), srcPath: srcRecover, dstPath: stableRecover})
	}

	// Switching sign-in start on in the installed folder, but its recorded watchdog is gone (removed by a virus scanner,
	// say): refuse before anything is written, instead of quietly running the console program from the task.
	if inPlace && opts.EnableWatchdogTask && !hasSrcWatchdog && manifestHasFile(prevManifest, stableWatchdog) {
		return nil, fmt.Errorf("%w: watchdog_missing", ErrUnsafeTask)
	}

	computedHashes := make(map[string]string, len(planned))
	for _, pfItem := range planned {
		if err := validateSourceFile(pfItem.srcPath); err != nil {
			return nil, err
		}
		// Security: ANY adopted sibling binary (proxy, watchdog, OR tray) MUST pass full
		// folder + file ACL/reparse/owner checks in both desktop and CLI modes, preventing
		// adoption of a planted sibling binary from a shared/writable directory.
		if pfItem.baseName == ProxyExeName() || pfItem.baseName == WatchdogExeName() || pfItem.baseName == TrayExeName() || pfItem.baseName == RecoverExeName() {
			if err := validateTaskExeSecurity(pfItem.srcPath); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSourceUntrusted, err)
			}
		}
		if pfItem.baseName == WatchdogExeName() {
			// Always verify build-time embedded watchdog stamp when set, OR whenever no
			// valid caller-supplied pin exists (keeping legacy unset-stamp fail-closed guard intact).
			expWD, hasWD := lookupExpectedHash(opts.ExpectedHashes, WatchdogExeName())
			if ExpectedWatchdogSHA256() != "" || !hasWD || !isValidLowerHexSHA256(strings.ToLower(strings.TrimSpace(expWD))) {
				if err := VerifyWatchdogStamp(pfItem.srcPath); err != nil {
					return nil, err
				}
			}
		}
		expHex, hasExp := lookupExpectedHash(opts.ExpectedHashes, pfItem.baseName)
		gotHex, err := hashAndVerifySourceFile(pfItem.srcPath, expHex, hasExp)
		if err != nil {
			return nil, err
		}
		computedHashes[pfItem.baseName] = gotHex
	}
	// Set only when the watchdog is part of this install: verified against the caller's pin or the build-time stamp.
	verifiedWatchdogSHA256 := computedHashes[WatchdogExeName()]

	// No-downgrade guard (BEFORE ensurePrivateDir or any write in absDir):
	// determine the installed CLI version by executing the installed a4sx __version-plain directly
	// (ONLY after folder + file ACL/reparse/owner checks pass, bounded timeout, safe env),
	// never trusting a stale manifest/companion version. Fail closed if unknown/unparseable.
	srcCLIVer := normalizeInstallVersion(opts.SourceCLIVersion)
	srcAppVer := normalizeInstallVersion(opts.SourceAppVersion)
	prevHasApp := manifestHasFile(prevManifest, stableTray)
	if prevHasApp {
		if _, statErr := os.Lstat(stableTray); statErr != nil {
			prevHasApp = false
		}
	}
	_, stableExeStatErr := os.Lstat(stableExe)
	stableExeExists := stableExeStatErr == nil
	stableExeMissing := os.IsNotExist(stableExeStatErr)
	if !opts.AllowDowngrade {
		if stableExeExists && !inPlace && (opts.RequireAllDesktopBinaries || srcCLIVer != "" || opts.ProbeInstalledCLIVersion != nil) {
			probeFn := opts.ProbeInstalledCLIVersion
			if probeFn == nil {
				probeFn = probeInstalledCLIVersion
			}
			instRaw, perr := probeFn(context.Background(), stableExe)
			instCLIVer := normalizeInstallVersion(instRaw)
			if perr != nil || instCLIVer == "" {
				if perr != nil {
					return nil, fmt.Errorf("%w: %v", ErrVersionUnknown, perr)
				}
				return nil, fmt.Errorf("%w: empty_or_invalid", ErrVersionUnknown)
			}
			if opts.RequireAllDesktopBinaries && srcCLIVer == "" {
				return nil, fmt.Errorf("%w: source_cli_version_unknown", ErrVersionUnknown)
			}
			if srcCLIVer != "" {
				cmp, cerr := release.CompareAppVersion(srcCLIVer, instCLIVer)
				if cerr != nil {
					return nil, fmt.Errorf("%w: compare_failed", ErrVersionUnknown)
				}
				if cmp < 0 {
					return nil, &DowngradeError{
						Component:  "cli",
						Installed:  instCLIVer,
						Source:     srcCLIVer,
						InstallDir: absDir,
						MissingApp: !prevHasApp && hasSrcTray,
					}
				}
			}
		} else if !stableExeExists && !stableExeMissing && prevDesktop != nil {
			// Ignore stale desktop-install.json left behind by an older 1.0.2 uninstaller when a4sx[.exe] is absent.
			instCLIVer := normalizeInstallVersion(prevDesktop.CLIVersion)
			if srcCLIVer != "" && instCLIVer != "" {
				if cmp, cerr := release.CompareAppVersion(srcCLIVer, instCLIVer); cerr == nil && cmp < 0 {
					return nil, &DowngradeError{
						Component:  "cli",
						Installed:  instCLIVer,
						Source:     srcCLIVer,
						InstallDir: absDir,
						MissingApp: !prevHasApp && hasSrcTray,
					}
				}
			}
		}
		// The app has its own version: an older app never replaces a newer installed one, whatever the CLI versions say
		// (also when the source CLI is newer, or the installed a4sx[.exe] is gone while the app is still there). The app
		// file itself tells its version; the record is only asked when it doesn't, and a record that can't be read means
		// "unknown", never "older".
		_, trayStatErr := os.Lstat(stableTray)
		if hasSrcTray && srcAppVer != "" && !os.IsNotExist(trayStatErr) {
			instAppVer := normalizeInstallVersion(fileProductVersion(stableTray))
			if instAppVer == "" && prevDesktop != nil {
				instAppVer = normalizeInstallVersion(prevDesktop.AppVersion)
			}
			if _, recordErr := os.Lstat(desktopPath); instAppVer == "" && prevDesktop == nil && !os.IsNotExist(recordErr) {
				return nil, fmt.Errorf("%w: installed_app", ErrVersionUnknown)
			}
			if instAppVer != "" {
				if acmp, aerr := release.CompareAppVersion(srcAppVer, instAppVer); aerr == nil && acmp < 0 {
					return nil, &DowngradeError{
						Component:  "app",
						Installed:  instAppVer,
						Source:     srcAppVer,
						InstallDir: absDir,
					}
				}
			}
		}
	}

	// Capture exact pre-existing registry, task, and shortcut state BEFORE mutating anything.
	type capturedRegValue struct {
		name     string
		captured bool
		exists   bool
		value    string
		hasType  bool
		valType  uint32
	}
	type capturedRegBinary struct {
		keyPath  string
		name     string
		captured bool
		exists   bool
		data     []byte
	}
	var (
		prevRegA4sx      capturedRegValue
		prevRegA4sxMesh  capturedRegValue
		prevApprovedA4sx capturedRegBinary
		prevTaskKnown    bool
		prevTaskExisted  bool
		prevTaskXML      []byte
		prevShortcutSet  bool
		prevShortcut     []byte
		shortcutPath     string
	)
	if opts.EnableAutostart {
		reg := opts.Reg
		if reg == nil {
			reg = defaultRegBackend()
		}
		if val, valType, hasType, exists, supported, rerr := readRegStringEntry(reg, RunKeyPath, RunValueName); rerr != nil {
			return nil, rerr
		} else if supported {
			prevRegA4sx = capturedRegValue{name: RunValueName, captured: true, exists: exists, value: val, hasType: hasType, valType: valType}
		} else if prevRunEntry != nil {
			prevRegA4sx = capturedRegValue{name: RunValueName, captured: true, exists: true, value: prevRunEntry.Value}
		}
		if val, valType, hasType, exists, supported, rerr := readRegStringEntry(reg, RunKeyPath, DesktopAutostartValueName); rerr != nil {
			return nil, rerr
		} else if supported {
			prevRegA4sxMesh = capturedRegValue{name: DesktopAutostartValueName, captured: true, exists: exists, value: val, hasType: hasType, valType: valType}
		}
		if binReg, ok := reg.(RegBinaryBackend); ok {
			if data, exists, berr := binReg.GetBinary(StartupApprovedKeyPath, RunValueName); berr != nil {
				return nil, berr
			} else {
				var cp []byte
				if len(data) > 0 {
					cp = append([]byte(nil), data...)
				}
				prevApprovedA4sx = capturedRegBinary{
					keyPath:  StartupApprovedKeyPath,
					name:     RunValueName,
					captured: true,
					exists:   exists,
					data:     cp,
				}
			}
		}
	}
	if opts.EnableWatchdogTask {
		taskName, terr := WatchdogTaskNameForUser(opts.TaskUserID)
		if terr != nil {
			return nil, terr
		}
		runner := opts.TaskRunner
		if runner == nil {
			runner = defaultTaskRunner()
		}
		if d, ok := runner.(interface{ forInstallDir(string) TaskRunner }); ok {
			runner = d.forInstallDir(absDir)
		}
		if qr, ok := runner.(TaskQueryRunner); ok {
			xmlBytes, exists, qerr := qr.QueryXML(taskName)
			if qerr != nil {
				return nil, qerr
			}
			prevTaskKnown = true
			prevTaskExisted = exists
			prevTaskXML = xmlBytes
		}
	}
	if !opts.SkipStartMenu {
		smDir := opts.StartMenuDir
		if smDir == "" {
			smDir, err = DefaultStartMenuDir()
			if err != nil {
				return nil, err
			}
		}
		if smDir != "" {
			if isReparseOrSymlink(smDir) {
				return nil, fmt.Errorf("%w: %s", ErrUnsafePath, smDir)
			}
			absSM, aerr := filepath.Abs(smDir)
			if aerr != nil {
				return nil, fmt.Errorf("%w: %v", ErrUnsafePath, aerr)
			}
			checkPathNotRealForTest("start menu dir", absSM)
			shortcutPath = filepath.Join(absSM, "a4sx.lnk")
			if fi, serr := os.Lstat(shortcutPath); serr == nil {
				if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(shortcutPath) || !fi.Mode().IsRegular() {
					return nil, fmt.Errorf("%w: %s", ErrUnsafePath, shortcutPath)
				}
				raw, rerr := os.ReadFile(shortcutPath)
				if rerr != nil {
					return nil, rerr
				}
				prevShortcutSet = true
				prevShortcut = raw
			} else if !os.IsNotExist(serr) {
				return nil, serr
			}
		}
	}

	_, dirStatErr := os.Lstat(absDir)
	absDirExisted := dirStatErr == nil
	if err := ensurePrivateDir(absDir); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}

	manifest := &Manifest{
		V:           ManifestVersion,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		InstallDir:  absDir,
		ExePath:     stableExe,
		Files:       []string{stableExe},
	}
	desktop := &DesktopInstall{
		V:          DesktopInstallVersion,
		FileHashes: make(map[string]string),
	}
	if prevManifest != nil {
		manifest.InstalledAt = prevManifest.InstalledAt // until the new files are in place
		manifest.ShortcutPath = prevManifest.ShortcutPath
		manifest.PluginDir = prevManifest.PluginDir
		manifest.MarketplaceDir = prevManifest.MarketplaceDir
		manifest.PluginRegistered = prevManifest.PluginRegistered
		manifest.PluginPreExisting = prevManifest.PluginPreExisting
		manifest.RegistryValues = append([]RegistryEntry(nil), prevManifest.RegistryValues...)
		manifest.ScheduledTask = prevManifest.ScheduledTask
		// Preserve previously recorded sibling binaries ONLY when listed in the verified previous manifest.
		if manifestHasFile(prevManifest, stableTray) {
			manifest.Files = appendUniqueCleanPath(manifest.Files, stableTray)
		}
		if manifestHasFile(prevManifest, stableWatchdog) {
			if validateTaskExeSecurity(stableWatchdog) == nil && VerifyWatchdogStamp(stableWatchdog) == nil {
				manifest.Files = appendUniqueCleanPath(manifest.Files, stableWatchdog)
			}
		}
	}
	if prevDesktop != nil {
		if !stableExeMissing {
			desktop.CLIVersion = prevDesktop.CLIVersion
		}
		if !stableExeMissing || prevHasApp {
			desktop.AppVersion = prevDesktop.AppVersion
		}
		for k, v := range prevDesktop.FileHashes {
			if isAllowedBinaryBaseName(k) && isValidLowerHexSHA256(v) {
				desktop.FileHashes[k] = v
			}
		}
		if desktopInstallHasFile(prevDesktop, stableProxy) {
			desktop.ExtraFiles = appendUniqueCleanPath(desktop.ExtraFiles, stableProxy)
		}
		if desktopInstallHasFile(prevDesktop, stableRecover) {
			desktop.RecoverFile = stableRecover
			if isValidLowerHexSHA256(prevDesktop.RecoverSHA256) {
				desktop.RecoverSHA256 = prevDesktop.RecoverSHA256
			}
		}
	}
	if srcCLIVer != "" {
		desktop.CLIVersion = srcCLIVer
	}
	if srcAppVer != "" && hasSrcTray {
		desktop.AppVersion = srcAppVer
	}

	// Track mutations so strict desktop installs (RequireAllDesktopBinaries) ALWAYS roll back
	// everything on any error ("Nothing was changed." ONLY when rollbackOK is true), and any
	// binary mid-copy failure ALWAYS rolls back partial copies before returning.
	var (
		copiedRollbacks     []fileRollback
		copiesComplete      bool
		wroteShortcut       bool
		wroteReg            bool
		deletedLegacyMesh   bool
		clearedApprovedA4sx bool
		wroteTaskName       string
		wroteDesktop        bool
		regForRollback      RegBackend
		taskForRollback     TaskRunner
	)
	defer func() {
		if retErr == nil {
			for _, rb := range copiedRollbacks {
				if rb.prevPath != "" {
					_ = removeBestEffortFile(rb.prevPath)
				}
			}
			return
		}
		if !opts.RequireAllDesktopBinaries && copiesComplete {
			return
		}
		rollbackOK := true
		if wroteTaskName != "" {
			runner := taskForRollback
			if runner == nil {
				runner = defaultTaskRunner()
			}
			if prevTaskKnown && prevTaskExisted {
				if err := runner.CreateFromXML(wroteTaskName, prevTaskXML); err != nil {
					rollbackOK = false
				}
			} else {
				needDelete := true
				if qr, ok := runner.(TaskQueryRunner); ok {
					if _, exists, qerr := qr.QueryXML(wroteTaskName); qerr == nil && !exists {
						needDelete = false
					}
				}
				if needDelete {
					if err := UninstallWatchdogTask(wroteTaskName, runner); err != nil {
						rollbackOK = false
					}
				}
			}
		}
		if wroteReg && regForRollback != nil {
			restoreReg := func(cv capturedRegValue) {
				if !cv.captured {
					return
				}
				if cv.exists {
					if err := writeRegStringEntry(regForRollback, RunKeyPath, cv.name, cv.value, cv.hasType, cv.valType); err != nil {
						rollbackOK = false
					}
				} else {
					if err := regForRollback.DeleteValue(RunKeyPath, cv.name); err != nil {
						rollbackOK = false
					}
				}
			}
			if prevRegA4sx.captured {
				restoreReg(prevRegA4sx)
			} else {
				if err := regForRollback.DeleteValue(RunKeyPath, RunValueName); err != nil {
					rollbackOK = false
				}
			}
			if deletedLegacyMesh && prevRegA4sxMesh.captured {
				restoreReg(prevRegA4sxMesh)
			}
			if clearedApprovedA4sx && prevApprovedA4sx.captured && prevApprovedA4sx.exists {
				if binReg, ok := regForRollback.(RegBinaryBackend); ok {
					if err := binReg.SetBinary(prevApprovedA4sx.keyPath, prevApprovedA4sx.name, prevApprovedA4sx.data); err != nil {
						rollbackOK = false
					}
				}
			}
		}
		if wroteShortcut && shortcutPath != "" {
			if prevShortcutSet {
				if err := writeRawFileAtomic(shortcutPath, prevShortcut); err != nil {
					rollbackOK = false
				}
			} else {
				if err := os.Remove(shortcutPath); err != nil && !os.IsNotExist(err) {
					rollbackOK = false
				}
			}
		}
		for i := len(copiedRollbacks) - 1; i >= 0; i-- {
			rb := copiedRollbacks[i]
			if rb.prevPath != "" {
				if err := renameFile(rb.prevPath, rb.dstPath); err != nil {
					rollbackOK = false
					retErr = &RestoreError{Err: retErr, Undo: err}
				}
			} else if rb.created {
				if err := os.Remove(rb.dstPath); err != nil && !os.IsNotExist(err) {
					rollbackOK = false
				}
			}
		}
		if wroteDesktop || hadPrevDesktop {
			if hadPrevDesktop {
				if err := writeRawFileAtomic(desktopPath, prevDesktopBytes); err != nil {
					rollbackOK = false
				}
			} else {
				if err := os.Remove(desktopPath); err != nil && !os.IsNotExist(err) {
					rollbackOK = false
				}
			}
		}
		if hadPrevManifest {
			if err := writeRawFileAtomic(manifestPath, prevManifestBytes); err != nil {
				rollbackOK = false
			}
		} else {
			if err := os.Remove(manifestPath); err != nil && !os.IsNotExist(err) {
				rollbackOK = false
			}
		}
		if !absDirExisted {
			if err := os.Remove(absDir); err != nil && !os.IsNotExist(err) {
				rollbackOK = false
			}
		}
		if !rollbackOK {
			retErr = &InstallRollbackError{
				Cause:      retErr,
				InstallDir: absDir,
				RollbackOK: false,
			}
		}
	}()

	for _, pfItem := range planned {
		if sameCleanPath(pfItem.dstPath, stableRecover) {
			desktop.RecoverFile = pfItem.dstPath
			desktop.RecoverSHA256 = computedHashes[pfItem.baseName]
			continue
		}
		if sameCleanPath(pfItem.dstPath, stableProxy) {
			desktop.ExtraFiles = appendUniqueCleanPath(desktop.ExtraFiles, pfItem.dstPath)
		} else {
			manifest.Files = appendUniqueCleanPath(manifest.Files, pfItem.dstPath)
		}
		desktop.FileHashes[pfItem.baseName] = computedHashes[pfItem.baseName]
	}
	if preserveExistingRecover {
		desktop.RecoverFile = stableRecover
	}
	if len(desktop.FileHashes) == 0 {
		desktop.FileHashes = nil
	}
	recorded := prevManifest != nil // a valid record names every file already: it stays as it is until the new files are in place
	for _, f := range manifest.Files {
		recorded = recorded && manifestHasFile(prevManifest, f)
	}
	if !recorded {
		if err := WriteManifest(manifestPath, manifest); err != nil {
			return nil, err
		}
	}
	if !desktop.isEmpty() {
		wroteDesktop = true
		if err := WriteDesktopInstall(desktopPath, desktop); err != nil {
			return nil, err
		}
	}
	for _, pfItem := range planned {
		rb, err := copyFileAtomicRollback(pfItem.srcPath, pfItem.dstPath, absDir, computedHashes[pfItem.baseName])
		if err != nil {
			return nil, err
		}
		if rb.dstPath != "" {
			copiedRollbacks = append(copiedRollbacks, rb)
		}
	}
	copiesComplete = true
	manifest.InstalledAt = time.Now().UTC().Format(time.RFC3339)

	// Clean up any leftover unrecorded sibling watchdog binary in absDir so an
	// unverified or stale a4sx-watchdog[.exe] can never linger beside a4sx[.exe].
	if !manifestHasFile(manifest, stableWatchdog) {
		_ = removeBestEffortFile(stableWatchdog)
	}

	// Start Menu shortcut pointing at stableExe (record-then-act).
	if !opts.SkipStartMenu && shortcutPath != "" {
		manifest.ShortcutPath = shortcutPath
		if err := WriteManifest(manifestPath, manifest); err != nil {
			return nil, err
		}
		mkShortcut := opts.CreateShortcut
		if mkShortcut == nil {
			mkShortcut = defaultCreateShortcut
		}
		wroteShortcut = true
		if err := mkShortcut(shortcutPath, stableExe); err != nil {
			return nil, err
		}
	}

	// HKCU\...\Run entry strictly behind opts.EnableAutostart (defaults to false).
	if opts.EnableAutostart {
		reg := opts.Reg
		if reg == nil {
			reg = defaultRegBackend()
		}
		runVal := AutostartRunValue(stableExe, manifest.Files)
		if runVal == "" {
			return nil, fmt.Errorf("%w: non-absolute exe path", ErrUnsafePath)
		}
		entry := RegistryEntry{
			Hive:  "HKCU",
			Key:   RunKeyPath,
			Name:  RunValueName,
			Value: runVal,
		}
		manifest.RegistryValues = upsertRegistryEntry(manifest.RegistryValues, entry)
		if err := WriteManifest(manifestPath, manifest); err != nil {
			return nil, err
		}
		if err := reg.SetString(RunKeyPath, RunValueName, runVal); err != nil {
			return nil, err
		}
		wroteReg = true
		regForRollback = reg
		// Remove legacy HKCU\Run\a4sx-mesh (betas 0.1.0-0.1.2) ONLY when it points at a4sx-mesh.exe.
		if prevRegA4sxMesh.captured && prevRegA4sxMesh.exists && isLegacyA4sxMeshRunValue(prevRegA4sxMesh.value) {
			deletedLegacyMesh = true
			if err := reg.DeleteValue(RunKeyPath, DesktopAutostartValueName); err != nil {
				return nil, err
			}
		}
		// Explicit user opt-in ("Install a4sx" / --autostart) clears a Task-Manager-disabled
		// StartupApproved\Run\a4sx entry so the newly installed entry actually starts at sign-in.
		if prevApprovedA4sx.captured && prevApprovedA4sx.exists && isStartupApprovedDisabled(prevApprovedA4sx.data) {
			clearedApprovedA4sx = true
			if err := reg.DeleteValue(StartupApprovedKeyPath, RunValueName); err != nil {
				return nil, err
			}
		}
	}

	// Per-user Windows Scheduled Task watchdog strictly behind opts.EnableWatchdogTask (defaults to false).
	// Record the task name in the manifest ONLY AFTER task creation succeeds.
	if opts.EnableWatchdogTask {
		taskName, err := WatchdogTaskNameForUser(opts.TaskUserID)
		if err != nil {
			return nil, err
		}
		wroteTaskName = taskName
		taskForRollback = opts.TaskRunner
		if err := InstallWatchdogTask(TaskSpec{
			Name:          taskName,
			ExePath:       stableExe,
			WorkDir:       absDir,
			UserID:        opts.TaskUserID,
			ManifestFiles: manifest.Files,
			// The digest checked above, before and while copying. The desktop app has no build-time stamp of its
			// own, and without a digest the task would quietly run the console program instead.
			WatchdogSHA256:  verifiedWatchdogSHA256,
			RequireWatchdog: opts.RequireAllDesktopBinaries || manifestHasFile(manifest, stableWatchdog),
		}, opts.TaskRunner); err != nil {
			return nil, err
		}
		manifest.ScheduledTask = taskName
		if err := WriteManifest(manifestPath, manifest); err != nil {
			return nil, err
		}
	}

	// Install & register the shared Claude Code plugin ONLY when explicitly opted in
	// (InstallPlugin defaults to false so native install never takes over Python's plugin).
	var pluginRes *ccplugin.InstallResult
	pluginRegistered := false
	if opts.InstallPlugin {
		stateDir := opts.StateDir
		if stateDir == "" {
			stateDir = ccplugin.StateHome()
		}
		if stateDir != "" {
			checkPathNotRealForTest("state dir", stateDir)
			if absState, err := filepath.Abs(stateDir); err == nil {
				wantMkt := filepath.Join(absState, "a4sx", "claude-code-plugin")
				// S4: If the shared plugin tree already existed BEFORE this native install
				// ever created it (e.g. owned by Python), record PluginPreExisting=true so
				// Uninstall never deletes or unregisters a Python-created plugin.
				if manifest.MarketplaceDir == "" {
					if _, statErr := os.Lstat(wantMkt); statErr == nil {
						manifest.PluginPreExisting = true
					}
				}
				manifest.MarketplaceDir = wantMkt
				manifest.PluginDir = filepath.Join(wantMkt, "a4sx-mesh")
				if err := WriteManifest(manifestPath, manifest); err != nil {
					return nil, err
				}
			}
		}
		res, err := ccplugin.InstallClaudeCode(ccplugin.InstallOptions{
			ExePath:  stableExe,
			StateDir: opts.StateDir,
		})
		if err != nil {
			return nil, err
		}
		pluginRes = &res
		manifest.PluginDir = res.PluginDir
		manifest.MarketplaceDir = res.MarketplaceDir
		if err := WriteManifest(manifestPath, manifest); err != nil {
			return nil, err
		}

		regFn := opts.RegisterPlugin
		if regFn == nil {
			mustNotUseRealSideEffect("Claude plugin registration")
			regFn = func(ctx context.Context, mktDir string, reinstall bool) (bool, string) {
				ok, _, why := ccplugin.RegisterWithClaudeCtx(ctx, mktDir, reinstall)
				return ok, why
			}
		}
		// Record-then-act: record registration intent in manifest if registration succeeds.
		ctx, cancel := context.WithTimeout(context.Background(), ccplugin.CellAttachPluginBudget)
		ok, _ := regFn(ctx, res.MarketplaceDir, res.Reinstalled)
		cancel()
		pluginRegistered = ok
		if ok {
			manifest.PluginRegistered = true
			if err := WriteManifest(manifestPath, manifest); err != nil {
				return nil, err
			}
		}
	}

	manifest.InstalledAt = time.Now().UTC().Format(time.RFC3339)
	if err := WriteManifest(manifestPath, manifest); err != nil {
		return nil, err
	}
	resDesktopPath := ""
	var resDesktop *DesktopInstall
	if !desktop.isEmpty() {
		resDesktopPath = desktopPath
		resDesktop = desktop
	}

	// Best-effort refresh of an existing Antigravity hooks.json "a4sx-mesh-guard" and
	// mcp_config.json "a4sx-mesh" entry when missing or pointing to a non-installed download sourceExe.
	refRes, _ := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{
		HomeDir:      opts.AgyHomeDir,
		PluginRoot:   opts.AgyPluginRoot,
		ExePath:      stableExe,
		ReplacedExes: replacedExesForInstall(sourceExe),
	})
	noticeFile, noticeKind := agyGuardNoticeFromRefresh(refRes)

	// Strictly after all new files, manifest, and desktop-install.json are safely in place,
	// close any pending_verify or rolling_back journal for this InstallDir whose tracked
	// files were all actually replaced by this Install (skipping same-path no-op copies
	// such as `a4sx install --autostart` invoked from the already-installed binary).
	installedFiles := make([]string, 0, len(planned))
	for _, pfItem := range planned {
		if sameCleanPath(pfItem.srcPath, pfItem.dstPath) {
			continue
		}
		installedFiles = append(installedFiles, pfItem.baseName)
	}
	// An error here comes too late to stop: the files are in place.
	journalWarn := finishJournalsForStateDir(journals, updatejournal.ClearScope{
		InstallDir:   absDir,
		CoveredFiles: installedFiles,
	})

	return &InstallResult{
		InstallDir:         absDir,
		ExePath:            stableExe,
		ManifestPath:       manifestPath,
		Manifest:           manifest,
		DesktopInstallPath: resDesktopPath,
		DesktopInstall:     resDesktop,
		Plugin:             pluginRes,
		PluginRegistered:   pluginRegistered,
		AgyGuardNoticeFile: noticeFile,
		AgyGuardNoticeKind: noticeKind,
		JournalWarning:     journalWarn,
	}, nil
}

func agyGuardNoticeFromRefresh(r agyplugin.RefreshGuardHookResult) (file, kind string) {
	switch {
	case r.LegacyGuardBehindLink:
		return r.HooksFile, "behind_link"
	case r.LegacyGuardReadOnly:
		return r.HooksFile, "read_only"
	default:
		return "", ""
	}
}

func isInstalledCopyPath(exe string) bool {
	if exe == "" {
		return true
	}
	dir := filepath.Dir(exe)
	if _, err := os.Stat(filepath.Join(dir, ManifestFileName)); !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if strings.EqualFold(filepath.Base(dir), "MacOS") && strings.EqualFold(filepath.Base(filepath.Dir(dir)), "Contents") {
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "Info.plist")); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

func replacedExesForInstall(sourceExe string) []string {
	if isInstalledCopyPath(sourceExe) {
		return nil
	}
	if eval, err := filepath.EvalSymlinks(sourceExe); err == nil && eval != "" && isInstalledCopyPath(eval) {
		return nil
	}
	return []string{sourceExe}
}

// DisableAutostartOptions configures disabling Windows autostart (HKCU\Run\a4sx +
// \a4sx\host-watchdog-* Scheduled Task) without removing installed binaries.
type DisableAutostartOptions struct {
	InstallDir   string
	StartMenuDir string
	StateDir     string
	TaskUserID   string
	Reg          RegBackend
	TaskRunner   TaskRunner
}

// DisableAutostartResult summarizes what DisableAutostart removed.
type DisableAutostartResult struct {
	InstallDir           string
	RegistryRemoved      bool
	ScheduledTask        string
	ScheduledTaskRemoved bool
	KeptEntries          []KeptEntry // entries of another copy, or that couldn't be told
}

// DisableAutostart removes BOTH the HKCU\...\Run\a4sx value AND the per-user
// \a4sx\host-watchdog-* Scheduled Task (idempotently; each only when it is this copy's), updating install-manifest.json
// if present while keeping installed binaries intact.
func DisableAutostart(opts DisableAutostartOptions) (*DisableAutostartResult, error) {
	installDir := opts.InstallDir
	if installDir == "" {
		var err error
		installDir, err = DefaultInstallDir()
		if err != nil {
			return nil, err
		}
	}
	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	checkPathNotRealForTest("install dir", absDir)
	checkPathNotRealForTest("state dir", opts.StateDir)
	checkPathNotRealForTest("start menu dir", opts.StartMenuDir)
	if isReparseOrSymlink(absDir) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absDir)
	}

	res := &DisableAutostartResult{InstallDir: absDir}
	manifestPath := filepath.Join(absDir, ManifestFileName)
	var manifest *Manifest
	if prev, merr := ReadManifest(manifestPath); merr == nil {
		manifest = prev
	}

	reg := opts.Reg
	if reg == nil {
		reg = defaultRegBackend()
	}
	runOwner, runDir := runValueOwner(reg, RunKeyPath, RunValueName, absDir)
	if runOwner == entryOther || runOwner == entryUnknown {
		res.KeptEntries = append(res.KeptEntries, KeptEntry{Kind: EntryRunValue, Name: RunValueName, Dir: runDir})
	} else {
		if err := reg.DeleteValue(RunKeyPath, RunValueName); err != nil {
			return nil, err
		}
		res.RegistryRemoved = true
	}
	if err := RemoveLegacyAutostart(reg, false); err != nil {
		return nil, err
	}

	taskName := ""
	recordedInManifest := false
	if manifest != nil && manifest.ScheduledTask != "" && ValidateTaskName(manifest.ScheduledTask) == nil {
		taskName = manifest.ScheduledTask
		recordedInManifest = true
	} else {
		if tn, terr := WatchdogTaskNameForUser(opts.TaskUserID); terr == nil {
			taskName = tn
		}
	}
	owner := entryAbsent
	if taskName != "" {
		res.ScheduledTask = taskName
		var dir string
		owner, dir = taskOwner(taskName, absDir, opts.TaskRunner)
		if owner == entryOther || owner == entryUnknown {
			res.KeptEntries = append(res.KeptEntries, KeptEntry{Kind: EntryTask, Name: taskName, Dir: dir})
		} else if owner == entryAbsent {
			res.ScheduledTaskRemoved = true
		} else if err := UninstallWatchdogTask(taskName, opts.TaskRunner); err != nil {
			if recordedInManifest {
				return nil, err
			}
		} else {
			res.ScheduledTaskRemoved = true
		}
	}

	if manifest != nil && (len(manifest.RegistryValues) > 0 || manifest.ScheduledTask != "") {
		// What couldn't be told stays recorded, so a later uninstall looks at it again.
		if runOwner != entryUnknown {
			manifest.RegistryValues = nil
		}
		if owner != entryUnknown {
			manifest.ScheduledTask = ""
		}
		if err := WriteManifest(manifestPath, manifest); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// RemoveLegacyAutostart removes HKCU\Run\a4sx-mesh (betas 0.1.0-0.1.2) if it is there and starts an a4sx-mesh.exe;
// an entry of another program stays. An installed CLI up to 1.0.2 doesn't know this entry, so the app calls this too.
//
// onlyIfReplaced: leave it unless HKCU\Run\a4sx is there, starts a4sx and isn't switched off in Task Manager, so that
// nobody is left without the automatic start they had.
func RemoveLegacyAutostart(reg RegBackend, onlyIfReplaced bool) error {
	if reg == nil {
		reg = defaultRegBackend()
	}
	if onlyIfReplaced {
		if replaced, err := hasActiveAutostart(reg); err != nil || !replaced {
			return err
		}
	}
	val, _, _, exists, supported, err := readRegStringEntry(reg, RunKeyPath, DesktopAutostartValueName)
	if err != nil {
		return err
	}
	if supported && exists && isLegacyA4sxMeshRunValue(val) {
		return reg.DeleteValue(RunKeyPath, DesktopAutostartValueName)
	}
	return nil
}

func hasActiveAutostart(reg RegBackend) (bool, error) {
	val, _, _, exists, supported, err := readRegStringEntry(reg, RunKeyPath, RunValueName)
	if err != nil || !supported || !exists {
		return false, err
	}
	exe, ok := parseRunCommandExe(val)
	base := strings.ToLower(exe[strings.LastIndexAny(exe, `\/`)+1:])
	if !ok || (base != "a4sx-mesh.exe" && base != "a4sx.exe") {
		return false, nil
	}
	if b, ok := reg.(RegBinaryBackend); ok {
		data, exists, err := b.GetBinary(StartupApprovedKeyPath, RunValueName)
		if err != nil || (exists && isStartupApprovedDisabled(data)) {
			return false, err
		}
	}
	return true, nil
}

// SignInFlag tells the desktop app that the sign-in started it, not a person. Every version of the app starts with it: one
// that doesn't know it ignores it. An older entry without it goes on working and only gets it when it's written anew.
const SignInFlag = "--signin"

// AutostartRunValue returns the HKCU\...\Run command line for stableExe.
// It requires filepath.IsAbs(stableExe) (returning "" on relative paths, fail-closed).
// Per PRE-SIBLING-EXE-CHECKED, it launches "<trayExe>" --hidden --signin ONLY when the sibling
// desktop tray binary (a4sx-mesh.exe on Windows, a4sx-mesh on Unix) is BOTH explicitly
// recorded in manifestFiles AND present on disk as a regular non-reparse file passing
// validateTaskExeSecurity; otherwise it launches "<stableExe>" orchestrate.
func AutostartRunValue(stableExe string, manifestFiles []string) string {
	if !filepath.IsAbs(stableExe) {
		return ""
	}
	cleanExe := filepath.Clean(stableExe)
	trayExe := filepath.Join(filepath.Dir(cleanExe), TrayExeName())
	recorded := false
	for _, f := range manifestFiles {
		if sameCleanPath(f, trayExe) {
			recorded = true
			break
		}
	}
	if recorded {
		if fi, err := os.Lstat(trayExe); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 && !isReparseOrSymlink(trayExe) {
			if validateTaskExeSecurity(trayExe) == nil {
				return fmt.Sprintf(`"%s" --hidden %s`, trayExe, SignInFlag)
			}
		}
	}
	return fmt.Sprintf(`"%s" orchestrate`, cleanExe)
}

func isStartupApprovedDisabled(data []byte) bool {
	return len(data) > 0 && data[0]&1 == 1
}

func readRegStringEntry(reg RegBackend, keyPath, name string) (val string, valType uint32, hasType, exists, supported bool, err error) {
	if reg == nil {
		return "", 0, false, false, false, nil
	}
	if tb, ok := reg.(RegTypedBackend); ok {
		entry, okExists, rerr := tb.GetStringWithType(keyPath, name)
		return entry.Value, entry.Type, true, okExists, true, rerr
	}
	if reader, ok := reg.(RegReader); ok {
		v, okExists, rerr := reader.GetString(keyPath, name)
		return v, 0, false, okExists, true, rerr
	}
	return "", 0, false, false, false, nil
}

func writeRegStringEntry(reg RegBackend, keyPath, name, value string, hasType bool, valType uint32) error {
	if hasType {
		if tb, ok := reg.(RegTypedBackend); ok {
			return tb.SetStringWithType(keyPath, name, value, valType)
		}
	}
	return reg.SetString(keyPath, name, value)
}

// isLegacyA4sxMeshRunValue returns true strictly when val's parsed executable program
// (handling quotes, spaces, and trailing arguments like --hidden) has base filename
// a4sx-mesh.exe (case-insensitive). Foreign programs under Run\a4sx-mesh return false.
func isLegacyA4sxMeshRunValue(val string) bool {
	exe, ok := parseRunCommandExe(val)
	if !ok || exe == "" {
		return false
	}
	norm := strings.ReplaceAll(strings.TrimRight(exe, `\/`), `\`, "/")
	if norm == "" {
		return false
	}
	i := strings.LastIndexByte(norm, '/')
	base := norm
	if i >= 0 {
		base = norm[i+1:]
	}
	return strings.EqualFold(base, "a4sx-mesh.exe")
}

func parseRunCommandExe(cmd string) (string, bool) {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return "", false
	}
	if s[0] == '"' {
		var b strings.Builder
		backslashes := 0
		for i := 1; i < len(s); i++ {
			c := s[i]
			switch c {
			case '\\':
				backslashes++
			case '"':
				for j := 0; j < backslashes/2; j++ {
					b.WriteByte('\\')
				}
				if backslashes%2 == 1 {
					b.WriteByte('"')
					backslashes = 0
					continue
				}
				return b.String(), true
			default:
				for j := 0; j < backslashes; j++ {
					b.WriteByte('\\')
				}
				backslashes = 0
				b.WriteByte(c)
			}
		}
		return "", false
	}
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx], true
	}
	return s, true
}

func appendUniqueCleanPath(list []string, p string) []string {
	for _, existing := range list {
		if sameCleanPath(existing, p) {
			return list
		}
	}
	return append(list, p)
}

func upsertRegistryEntry(list []RegistryEntry, entry RegistryEntry) []RegistryEntry {
	for i := range list {
		if list[i].Hive == entry.Hive && list[i].Key == entry.Key && list[i].Name == entry.Name {
			list[i] = entry
			return list
		}
	}
	return append(list, entry)
}

func validateSourceFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(path) || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	return nil
}

type fileRollback struct {
	dstPath  string
	prevPath string
	created  bool
}

func sourceFileExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, fmt.Errorf("%w: %v", ErrUnsafePath, err)
}

func manifestHasFile(m *Manifest, target string) bool {
	if m == nil {
		return false
	}
	for _, f := range m.Files {
		if sameCleanPath(f, target) {
			return true
		}
	}
	return false
}

func lookupExpectedHash(m map[string]string, baseName string) (string, bool) {
	if len(m) == 0 {
		return "", false
	}
	if v, ok := m[baseName]; ok {
		return v, true
	}
	if runtime.GOOS == "windows" {
		for k, v := range m {
			if strings.EqualFold(k, baseName) {
				return v, true
			}
		}
	}
	return "", false
}

func hasValidExpectedHash(m map[string]string, baseName string) bool {
	h, ok := lookupExpectedHash(m, baseName)
	return ok && isValidLowerHexSHA256(strings.ToLower(strings.TrimSpace(h)))
}

// ProgramVersion is the version in the resources of the program at path; "" when it has none, and on other systems than
// Windows. The file is only read, never run.
func ProgramVersion(path string) string { return fileProductVersion(path) }

func normalizeInstallVersion(v string) string {
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	switch s {
	case "", "dev", "0.0.0", "0.0.0-go", "0.0.0-dev":
		return ""
	}
	if _, err := release.ParseAppVersion(s); err != nil {
		return ""
	}
	return s
}

func hashAndVerifySourceFile(path, expectedHex string, hasExpected bool) (string, error) {
	if hasExpected {
		wantHex := strings.ToLower(strings.TrimSpace(expectedHex))
		if !isValidLowerHexSHA256(wantHex) {
			return "", fmt.Errorf("%w: hash_invalid %s", ErrChecksumMismatch, filepath.Base(path))
		}
	}
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	if fi.Size() < 0 || fi.Size() > release.MaxDesktopArtifactBytes {
		return "", fmt.Errorf("%w: oversized %s", ErrChecksumMismatch, filepath.Base(path))
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, release.MaxDesktopArtifactBytes+1))
	if err != nil {
		return "", err
	}
	if n > release.MaxDesktopArtifactBytes {
		return "", fmt.Errorf("%w: oversized %s", ErrChecksumMismatch, filepath.Base(path))
	}
	gotSum := h.Sum(nil)
	gotHex := hex.EncodeToString(gotSum)
	if hasExpected {
		wantHex := strings.ToLower(strings.TrimSpace(expectedHex))
		wantSum, err := hex.DecodeString(wantHex)
		if err != nil || subtle.ConstantTimeCompare(gotSum, wantSum) != 1 {
			return "", fmt.Errorf("%w: %s", ErrChecksumMismatch, filepath.Base(path))
		}
	}
	return gotHex, nil
}

func writeRawFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := createPrivateTemp(dir, "a4sx-manifest-rb-")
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
	if _, err := tmp.Write(data); err != nil {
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
	if err := pf.Replace(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// renameFile is a test seam: a rename the system refuses.
var renameFile = os.Rename

func copyFileAtomicRollback(srcPath, dstPath, dir, expectedSHA256 string) (fileRollback, error) {
	if isReparseOrSymlink(dstPath) {
		return fileRollback{}, fmt.Errorf("%w: %s", ErrUnsafePath, dstPath)
	}
	if srcInfo, err := os.Lstat(srcPath); err == nil {
		if dstInfo, derr := os.Lstat(dstPath); derr == nil {
			if dstInfo.Mode()&os.ModeSymlink != 0 || !dstInfo.Mode().IsRegular() {
				return fileRollback{}, fmt.Errorf("%w: %s", ErrUnsafePath, dstPath)
			}
			if os.SameFile(srcInfo, dstInfo) {
				if err := validateTaskExeSecurity(dstPath); err != nil {
					return fileRollback{}, err
				}
				return fileRollback{}, setExeMode(dstPath)
			}
		}
	}
	// Open without following symlinks and verify SHA-256 of the copied bytes in a single
	// pass BEFORE renaming to dstPath, closing the TOCTOU window between validation and copy.
	src, err := pf.OpenNoFollow(srcPath, os.O_RDONLY, 0)
	if err != nil {
		return fileRollback{}, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	defer func() { _ = src.Close() }()

	fi, err := src.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return fileRollback{}, fmt.Errorf("%w: %s", ErrUnsafePath, srcPath)
	}
	if fi.Size() < 0 || fi.Size() > release.MaxDesktopArtifactBytes {
		return fileRollback{}, fmt.Errorf("%w: oversized %s", ErrChecksumMismatch, filepath.Base(srcPath))
	}

	var wantSum []byte
	if expectedSHA256 != "" {
		wantHex := strings.ToLower(strings.TrimSpace(expectedSHA256))
		if !isValidLowerHexSHA256(wantHex) {
			return fileRollback{}, fmt.Errorf("%w: hash_invalid %s", ErrChecksumMismatch, filepath.Base(srcPath))
		}
		wantSum, err = hex.DecodeString(wantHex)
		if err != nil {
			return fileRollback{}, fmt.Errorf("%w: hash_invalid %s", ErrChecksumMismatch, filepath.Base(srcPath))
		}
	}

	tmp, err := createPrivateTemp(dir, "a4sx-install-")
	if err != nil {
		return fileRollback{}, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(src, release.MaxDesktopArtifactBytes+1))
	if err != nil {
		_ = tmp.Close()
		return fileRollback{}, err
	}
	if n > release.MaxDesktopArtifactBytes {
		_ = tmp.Close()
		return fileRollback{}, fmt.Errorf("%w: oversized %s", ErrChecksumMismatch, filepath.Base(srcPath))
	}
	if len(wantSum) > 0 && subtle.ConstantTimeCompare(h.Sum(nil), wantSum) != 1 {
		_ = tmp.Close()
		return fileRollback{}, fmt.Errorf("%w: toctou_mismatch %s", ErrChecksumMismatch, filepath.Base(srcPath))
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fileRollback{}, err
	}
	if err := tmp.Close(); err != nil {
		return fileRollback{}, err
	}
	if err := setExeMode(tmpPath); err != nil {
		return fileRollback{}, err
	}

	// If destination exists (reinstall), move aside via .prev first (Windows-safe).
	if _, err := os.Lstat(dstPath); err == nil {
		_ = update.CleanupPrevExe(dstPath)
		prevPath := dstPath + ".prev"
		if err := renameFile(dstPath, prevPath); err != nil {
			runs, look := programRunsFrom(prevPath)
			return fileRollback{}, &ReplaceError{Err: err, OldRuns: runs && isInUseErr(err), Prev: look}
		}
		if err := os.Rename(tmpPath, dstPath); err != nil {
			_ = os.Rename(prevPath, dstPath)
			return fileRollback{}, err
		}
		cleanup = false
		return fileRollback{dstPath: dstPath, prevPath: prevPath}, nil
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fileRollback{}, err
	}
	cleanup = false
	return fileRollback{dstPath: dstPath, created: true}, nil
}
