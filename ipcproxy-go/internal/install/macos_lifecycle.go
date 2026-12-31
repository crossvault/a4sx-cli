package install

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// launchAgentProgramPathFunc resolves the POSIX program path placed in ProgramArguments[0]
// from the built bundle's main binary path; injectable for Windows unit tests.
var launchAgentProgramPathFunc = defaultLaunchAgentProgramPath

// putLinkBack puts the command's link back when uninstall fails. It doesn't replace what is there by then.
var putLinkBack = os.Symlink

func defaultLaunchAgentProgramPath(binaryPath string) string {
	if runtime.GOOS != "windows" {
		if resolved, err := filepath.EvalSymlinks(binaryPath); err == nil {
			return path.Clean(filepath.ToSlash(resolved))
		}
	}
	return path.Clean(filepath.ToSlash(binaryPath))
}

// RefuseRootEUID fails closed with ErrLaunchAgentRefusedAsRoot when running as root (euid == 0).
func RefuseRootEUID() error {
	if euidFunc() == 0 {
		return ErrLaunchAgentRefusedAsRoot
	}
	return nil
}

// DefaultMacAppsDir returns ~/Applications resolved from the OS user database.
func DefaultMacAppsDir() (string, error) {
	home, err := currentUserHomeDirFunc()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Applications"), nil
}

// DefaultMacCLISymlinkPath returns ~/.local/bin/a4sx resolved from the OS user database.
func DefaultMacCLISymlinkPath() (string, error) {
	home, err := currentUserHomeDirFunc()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "bin", "a4sx"), nil
}

// MacAppBundlePath returns <appsDir>/a4sx Mesh.app (defaulting appsDir to ~/Applications).
func MacAppBundlePath(appsDir string) (string, error) {
	if appsDir == "" {
		var err error
		appsDir, err = DefaultMacAppsDir()
		if err != nil {
			return "", err
		}
	}
	absApps, err := filepath.Abs(appsDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	return filepath.Join(absApps, DefaultMacAppDirName), nil
}

// MacAppBundleCLIBinary returns <bundlePath>/Contents/MacOS/a4sx.
func MacAppBundleCLIBinary(bundlePath string) string {
	return filepath.Join(bundlePath, "Contents", "MacOS", "a4sx")
}

// MacInstallOptions configures per-user macOS .app bundle + LaunchAgent installation.
type MacInstallOptions struct {
	AppsDir            string            // defaults to ~/Applications
	CLISymlinkPath     string            // defaults to ~/.local/bin/a4sx (unless SkipCLISymlink is true)
	LaunchAgentsDir    string            // defaults to ~/Library/LaunchAgents
	LogsDir            string            // defaults to ~/Library/Logs/a4sx
	SourceExe          string            // source a4sx binary; defaults to os.Executable()
	Version            string            // CFBundleShortVersionString; defaults to DefaultMacVersion
	InstallLaunchAgent bool              // install & bootstrap the per-user watchdog LaunchAgent
	LaunchAgentConsent bool              // must be explicitly true when InstallLaunchAgent is true
	LaunchAgentLabel   string            // defaults to WatchdogLaunchAgentLabel
	LaunchAgentArgs    []string          // defaults to []string{"orchestrate"}
	LaunchAgentRunner  LaunchAgentRunner // defaults to defaultLaunchAgentRunner()
	SkipCLISymlink     bool              // skip creating the CLI symlink
	AgyHomeDir         string            // optional override for user home when refreshing Antigravity hooks.json
	AgyPluginRoot      string            // optional override for Antigravity plugin dir (tests)
}

// MacInstallResult summarizes a completed macOS per-user installation.
type MacInstallResult struct {
	BundlePath           string
	BinaryPath           string
	InfoPlistPath        string
	CLISymlinkPath       string
	LaunchAgentInstalled bool
	LaunchAgentPlistPath string
	LaunchAgentLabel     string
	AgyGuardNoticeFile   string
	AgyGuardNoticeKind   string
	DesktopAppKept       bool // the desktop app is there: nothing was built, link and LaunchAgent use the a4sx inside it
}

// MacBundleNotOursError: at the place of a4sx's own bundle is something a4sx didn't build and can't use. It stays as it is.
type MacBundleNotOursError struct{ BundlePath string }

func (e *MacBundleNotOursError) Error() string { return "bundle_not_ours: " + e.BundlePath }
func (e *MacBundleNotOursError) Unwrap() error { return ErrUnsafePath }

type macBundleKind int

const (
	macBundleNone       macBundleKind = iota // nothing there
	macBundleOwn                             // built by a4sx itself: only this one is ever replaced or removed
	macBundleDesktopApp                      // the desktop app, which has the same name and place, with its own a4sx
	macBundleOther                           // a damaged app, somebody else's folder, a link
)

var (
	macPlistID         = regexp.MustCompile(`<key>CFBundleIdentifier</key>\s*<string>([^<]*)</string>`)
	macPlistExecutable = regexp.MustCompile(`<key>CFBundleExecutable</key>\s*<string>([^<]*)</string>`)
)

// macBundleAt says what is at the place of a4sx's own bundle. In doubt it's macBundleOther.
func macBundleAt(bundlePath string) (macBundleKind, error) {
	if _, err := os.Lstat(bundlePath); os.IsNotExist(err) {
		return macBundleNone, nil
	} else if err != nil {
		return macBundleOther, err
	}
	cliBin := MacAppBundleCLIBinary(bundlePath)
	macOSDir := filepath.Dir(cliBin)
	contents := filepath.Dir(macOSDir)
	for _, dir := range []string{bundlePath, contents} {
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || isReparseOrSymlink(dir) {
			return macBundleOther, nil
		}
	}
	plist := filepath.Join(contents, "Info.plist")
	if validateSourceFile(plist) != nil {
		return macBundleOther, nil
	}
	raw, err := os.ReadFile(plist)
	if err != nil {
		return macBundleOther, err
	}
	id, exe := macPlistID.FindSubmatch(raw), macPlistExecutable.FindSubmatch(raw)
	if id == nil || exe == nil || string(id[1]) != DefaultMacBundleID {
		return macBundleOther, nil
	}
	switch string(exe[1]) {
	case DefaultMacExecutable:
		if isReparseOrSymlink(macOSDir) || validateSourceFile(cliBin) != nil || validateSourceFile(filepath.Join(macOSDir, DefaultMacExecutable)) != nil {
			return macBundleOther, nil
		}
		return macBundleDesktopApp, nil
	case "a4sx":
		if own, err := onlyOwnBundleFiles(bundlePath); err != nil || !own {
			return macBundleOther, err
		}
		return macBundleOwn, nil
	}
	return macBundleOther, nil
}

// The names moveMacBundleAside gives: ".a4sx-bundle-old-" and the number os.MkdirTemp puts there.
var macBundleAside = regexp.MustCompile(`^\.a4sx-bundle-old-[0-9]+$`)

// What `a4sx update` leaves next to the program: its lock, the notice, the contents folder, and after an interrupted
// update the old, the refused and the half-unpacked files (internal/update).
var (
	macUpdateFile   = regexp.MustCompile(`^(update\.lock|NOTICE|a4sx-update-[0-9a-f]+\.tmp|a4sx-watchdog|a4sx-recover|a4sx(-watchdog|-recover)?\.(prev|failed)(-[0-9]+)?)$`)
	macUpdateFolder = regexp.MustCompile(`^(\.old\.)?(_a4sx-)?[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{8}(\.part|\.[0-9a-f]{8})?$`)
)

// onlyOwnBundleFiles: nothing is in the bundle but what BuildAppBundle and `a4sx update` put there (and Finder's
// .DS_Store).
func onlyOwnBundleFiles(bundlePath string) (bool, error) {
	own := true
	err := filepath.WalkDir(bundlePath, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(bundlePath, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		beside := "" // the name of something next to the program
		if path.Dir(rel) == "Contents/MacOS" {
			beside = path.Base(rel)
		}
		switch rel {
		case ".", "Contents", "Contents/MacOS", "Contents/Resources":
			own = d.IsDir()
		case "Contents/Info.plist", "Contents/PkgInfo", "Contents/MacOS/a4sx":
			own = d.Type().IsRegular()
		default:
			if d.IsDir() && macUpdateFolder.MatchString(beside) {
				return filepath.SkipDir
			}
			own = d.Type().IsRegular() && (path.Base(rel) == ".DS_Store" || macUpdateFile.MatchString(beside))
		}
		if !own {
			return filepath.SkipAll
		}
		return nil
	})
	return own, err
}

// ErrMacUpdateInApp: the a4sx to be updated is the one inside the desktop app, which is updated as a whole.
var ErrMacUpdateInApp = errors.New("update_in_app")

// CheckMacUpdate is asked before `a4sx update` changes anything. It refuses the a4sx inside a desktop app, wherever the
// app is, and a place where ApplyMacOSUpdate would refuse afterwards.
func CheckMacUpdate(appsDir, exePath string) error {
	exe, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	inside := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if sameCleanPath(exe, MacAppBundleCLIBinary(inside)) {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(exe), DefaultMacExecutable)); err == nil {
			return ErrMacUpdateInApp
		}
	}
	bundlePath, err := MacAppBundlePath(appsDir)
	if err != nil {
		return err
	}
	kind, err := macBundleAt(bundlePath)
	if err != nil {
		return err
	}
	if kind == macBundleOther {
		return &MacBundleNotOursError{BundlePath: bundlePath}
	}
	return nil
}

// keepDesktopApp returns the desktop app at the place of a4sx's own bundle, with the CLI link set to the a4sx inside it.
// It returns nil when a4sx may build its own bundle there, and an error for anything else that is there.
func keepDesktopApp(appsDir, cliSymlink string) (*AppBundleResult, error) {
	bundlePath, err := MacAppBundlePath(appsDir)
	if err != nil {
		return nil, err
	}
	kind, err := macBundleAt(bundlePath)
	if err != nil {
		return nil, err
	}
	switch kind {
	case macBundleNone, macBundleOwn:
		return nil, nil
	case macBundleOther:
		return nil, &MacBundleNotOursError{BundlePath: bundlePath}
	}
	res := &AppBundleResult{
		BundlePath:     bundlePath,
		InfoPlistPath:  filepath.Join(bundlePath, "Contents", "Info.plist"),
		MainBinaryPath: MacAppBundleCLIBinary(bundlePath),
	}
	if cliSymlink != "" {
		absLink, err := filepath.Abs(cliSymlink)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
		}
		if err := atomicReplaceSymlink(res.MainBinaryPath, absLink); err != nil {
			return nil, err
		}
		res.CLISymlinkPath = absLink
	}
	return res, nil
}

// macLeftoverAge is how old a leftover must be, by its change time: a move sets that one and leaves the modification time.
var macLeftoverAge = 24 * time.Hour

// tidyMacBundlesAside removes what an interrupted install, update or uninstall left at the names moveMacBundleAside gives,
// if nothing is in it but files of a4sx's own bundle. Half of a bundle counts too, so it doesn't ask macBundleAt. The
// desktop app or anything of the person stays. So does anything younger than a day: another run may have moved it aside just
// now and need it to go back.
func tidyMacBundlesAside(appsDir string) {
	entries, err := os.ReadDir(appsDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !macBundleAside.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(appsDir, e.Name())
		fi, err := os.Lstat(dir)
		if err != nil || time.Since(fileChanged(fi)) < macLeftoverAge {
			continue
		}
		if own, err := onlyOwnBundleFiles(dir); err == nil && own {
			_ = removeSafeDir(dir)
		}
	}
}

// InstallMacOS refuses root fail-closed, stages and atomically swaps ~/Applications/a4sx Mesh.app
// via BuildAppBundle (plus optional ~/.local/bin/a4sx symlink), and optionally installs and
// bootstraps the com.crossvault.a4sx.watchdog LaunchAgent when explicit user consent is granted.
func InstallMacOS(opts MacInstallOptions) (*MacInstallResult, error) {
	if err := RefuseRootEUID(); err != nil {
		return nil, err
	}
	if opts.InstallLaunchAgent && !opts.LaunchAgentConsent {
		return nil, ErrLaunchAgentConsentRequired
	}

	label := opts.LaunchAgentLabel
	if label == "" {
		label = WatchdogLaunchAgentLabel
	}
	if opts.InstallLaunchAgent {
		if err := ValidateLaunchAgentLabel(label); err != nil {
			return nil, err
		}
	}

	appsDir := opts.AppsDir
	if appsDir == "" {
		var err error
		appsDir, err = DefaultMacAppsDir()
		if err != nil {
			return nil, err
		}
	}
	if err := validateMacBundleParentDir(appsDir); err != nil {
		return nil, err
	}
	checkPathNotRealForTest("mac apps dir", appsDir)

	cliSymlink := ""
	if !opts.SkipCLISymlink {
		cliSymlink = opts.CLISymlinkPath
		if cliSymlink == "" {
			var err error
			cliSymlink, err = DefaultMacCLISymlinkPath()
			if err != nil {
				return nil, err
			}
		}
	}

	sourceExe := opts.SourceExe
	if sourceExe == "" {
		var err error
		sourceExe, err = os.Executable()
		if err != nil {
			return nil, err
		}
	}

	if cliSymlink != "" {
		bundlePath, err := MacAppBundlePath(appsDir)
		if err != nil {
			return nil, err
		}
		if _, err := validateMacCLISymlink(cliSymlink, bundlePath); err != nil {
			return nil, err
		}
	}

	bundleRes, err := keepDesktopApp(appsDir, cliSymlink)
	if err != nil {
		return nil, err
	}
	appKept := bundleRes != nil
	if !appKept {
		var helpers map[string]string
		srcRecover := filepath.Join(filepath.Dir(sourceExe), "a4sx-recover")
		if hasRecover, rErr := sourceFileExists(srcRecover); rErr != nil {
			return nil, rErr
		} else if hasRecover {
			if err := validateSourceFile(srcRecover); err != nil {
				return nil, err
			}
			if err := validateTaskExeSecurity(srcRecover); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSourceUntrusted, err)
			}
			chosenRecover := srcRecover
			if existingBundle, bErr := MacAppBundlePath(appsDir); bErr == nil {
				existingRecover := filepath.Join(existingBundle, "Contents", "MacOS", "a4sx-recover")
				if efi, eErr := os.Lstat(existingRecover); eErr == nil && efi.Mode()&os.ModeSymlink == 0 && !isReparseOrSymlink(existingRecover) && efi.Mode().IsRegular() {
					if canCleanup, jErr := updatejournal.CanCleanupPrev(ResolveDesktopJournalPath()); jErr != nil || !canCleanup {
						chosenRecover = existingRecover
					}
				}
			}
			helpers = map[string]string{"a4sx-recover": chosenRecover}
		}
		bundleRes, err = BuildAppBundle(AppBundleOptions{
			DestDir:    appsDir,
			AppDirName: DefaultMacAppDirName,
			Spec: BundleSpec{
				BundleName: DefaultMacBundleName,
				BundleID:   DefaultMacBundleID,
				Executable: "a4sx",
				Version:    opts.Version,
			},
			MainBinary:     sourceExe,
			HelperBinaries: helpers,
			CLISymlinkPath: cliSymlink,
			Overwrite:      true,
			onlyOwn:        true,
		})
		if err != nil {
			return nil, err
		}
	}

	tidyMacBundlesAside(appsDir)

	res := &MacInstallResult{
		DesktopAppKept: appKept,
		BundlePath:     bundleRes.BundlePath,
		BinaryPath:     bundleRes.MainBinaryPath,
		InfoPlistPath:  bundleRes.InfoPlistPath,
		CLISymlinkPath: bundleRes.CLISymlinkPath,
	}

	if opts.InstallLaunchAgent {
		plistDir := opts.LaunchAgentsDir
		if plistDir == "" {
			plistDir, err = DefaultLaunchAgentsDir()
			if err != nil {
				return nil, err
			}
		}
		logsDir := opts.LogsDir
		if logsDir == "" {
			logsDir, _ = DefaultMacLogsDir()
		}

		progPath := launchAgentProgramPathFunc(bundleRes.MainBinaryPath)
		args := opts.LaunchAgentArgs
		if len(args) == 0 {
			args = []string{"orchestrate"}
		}
		progArgs := watchdogLaunchAgentProgramArguments(progPath, bundleRes.MainBinaryPath, args)

		laSpec := LaunchAgentSpec{
			Label:                label,
			ProgramArguments:     progArgs,
			BootstrapWithConsent: true,
		}
		if logsDir != "" {
			slashLogs := path.Clean(filepath.ToSlash(logsDir))
			if isSafePOSIXAbsPath(slashLogs) && !isSystemRestrictedLogPath(slashLogs) {
				laSpec.StandardOutPath = path.Join(slashLogs, "watchdog.out.log")
				laSpec.StandardErrorPath = path.Join(slashLogs, "watchdog.err.log")
			}
		}

		plistPath, err := InstallLaunchAgent(laSpec, plistDir, opts.LaunchAgentRunner)
		if err != nil {
			return nil, err
		}
		res.LaunchAgentInstalled = true
		res.LaunchAgentPlistPath = plistPath
		res.LaunchAgentLabel = label
	}

	refRes, _ := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{
		HomeDir:      opts.AgyHomeDir,
		PluginRoot:   opts.AgyPluginRoot,
		ExePath:      res.BinaryPath,
		ReplacedExes: replacedExesForInstall(sourceExe),
	})
	res.AgyGuardNoticeFile, res.AgyGuardNoticeKind = agyGuardNoticeFromRefresh(refRes)

	return res, nil
}

// MacDisableAutostartOptions configures unloading and removing only the macOS LaunchAgent
// without touching ~/Applications/a4sx Mesh.app or ~/.local/bin/a4sx.
type MacDisableAutostartOptions struct {
	AppsDir           string            // folder of this copy's bundle; defaults to ~/Applications
	LaunchAgentsDir   string            // defaults to ~/Library/LaunchAgents
	LaunchAgentLabel  string            // defaults to WatchdogLaunchAgentLabel
	LaunchAgentRunner LaunchAgentRunner // defaults to defaultLaunchAgentRunner()
}

// MacDisableAutostartResult summarizes DisableMacOSAutostart.
type MacDisableAutostartResult struct {
	LaunchAgentLabel     string
	LaunchAgentPlistPath string
	LaunchAgentRemoved   bool
	KeptEntries          []KeptEntry // the LaunchAgent, when it is another copy's or that couldn't be told
}

// DisableMacOSAutostart refuses root fail-closed, boots out the LaunchAgent, and removes its
// plist (idempotent if already absent; another copy's is left alone) while keeping ~/Applications/a4sx Mesh.app intact.
func DisableMacOSAutostart(opts MacDisableAutostartOptions) (*MacDisableAutostartResult, error) {
	if err := RefuseRootEUID(); err != nil {
		return nil, err
	}
	label := opts.LaunchAgentLabel
	if label == "" {
		label = WatchdogLaunchAgentLabel
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return nil, err
	}
	plistDir := opts.LaunchAgentsDir
	if plistDir == "" {
		var err error
		plistDir, err = DefaultLaunchAgentsDir()
		if err != nil {
			return nil, err
		}
	}
	plistPath, err := LaunchAgentPlistPath(plistDir, label)
	if err != nil {
		return nil, err
	}
	checkPathNotRealForTest("mac launchagent plist", plistPath)

	if _, err := validateLaunchAgentUninstallTarget(plistPath); err != nil {
		return nil, err
	}
	appsDir := opts.AppsDir
	if appsDir == "" {
		if appsDir, err = DefaultMacAppsDir(); err != nil {
			return nil, err
		}
	}
	bundlePath, err := MacAppBundlePath(appsDir)
	if err != nil {
		return nil, err
	}

	owner, dir := launchAgentOwner(plistPath, bundlePath)
	if owner == entryOther || owner == entryUnknown {
		return &MacDisableAutostartResult{
			LaunchAgentLabel:     label,
			LaunchAgentPlistPath: plistPath,
			KeptEntries:          []KeptEntry{{Kind: EntryLaunchAgent, Name: label, Path: plistPath, Dir: dir}},
		}, nil
	}
	if err := UninstallLaunchAgent(label, plistDir, opts.LaunchAgentRunner); err != nil {
		return nil, err
	}
	return &MacDisableAutostartResult{
		LaunchAgentLabel:     label,
		LaunchAgentPlistPath: plistPath,
		LaunchAgentRemoved:   owner == entryOurs,
	}, nil
}

// MacUninstallOptions configures per-user macOS uninstallation.
type MacUninstallOptions struct {
	AppsDir           string            // defaults to ~/Applications
	CLISymlinkPath    string            // defaults to ~/.local/bin/a4sx
	LaunchAgentsDir   string            // defaults to ~/Library/LaunchAgents
	LaunchAgentLabel  string            // defaults to WatchdogLaunchAgentLabel
	LaunchAgentRunner LaunchAgentRunner // defaults to defaultLaunchAgentRunner()
	StopProxies       StopProxiesFunc   // optional; invoked before removing artifacts unless SkipStopProxies
	SkipStopProxies   bool
	StateDir          string // the state folder whose cells' last starts go; "": none
	KeysDir           string
	CellsFile         string
	DeleteKeys        bool
	ConfirmDeleteKeys func() (bool, error)
	KeepPlugin        bool   // keep installed Antigravity plugin files intact after removing the guard hook
	AgyHomeDir        string // optional override for user home when inspecting Antigravity hooks.json
	AgyPluginRoot     string // optional override for Antigravity plugin dir (tests)
}

// MacUninstallResult summarizes what UninstallMacOS removed.
type MacUninstallResult struct {
	BundlePath          string
	BundleRemoved       bool
	BundleKept          bool // something is there that a4sx didn't build: the desktop app or somebody else's folder
	DesktopAppKept      bool // what stays there is the desktop app
	CLISymlinkPath      string
	CLISymlinkRemoved   bool
	CLISymlinkKept      bool // something else is at its place by now
	LaunchAgentLabel    string
	LaunchAgentRemoved  bool
	ProxiesStopped      bool
	AgyHookRemoved      bool
	AgyHooksFile        string
	AgyPluginRemoved    bool
	AgyForeignGuardKept bool
	KeysDeleted         bool
	RemovedFiles        []string
	KeptEntries         []KeptEntry // the LaunchAgent, when it is another copy's or that couldn't be told
}

// UninstallMacOS refuses root fail-closed, validates symlink and bundle safety before mutating
// anything, boots out and removes the LaunchAgent plist (idempotently; another copy's is left alone), removes ~/.local/bin/a4sx
// only if it is a symlink pointing to our bundle (refusing unrelated files or symlinks), and
// removes ~/Applications/a4sx Mesh.app cleanly.
func UninstallMacOS(opts MacUninstallOptions) (*MacUninstallResult, error) {
	if err := RefuseRootEUID(); err != nil {
		return nil, err
	}

	label := opts.LaunchAgentLabel
	if label == "" {
		label = WatchdogLaunchAgentLabel
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return nil, err
	}

	appsDir := opts.AppsDir
	if appsDir == "" {
		var err error
		appsDir, err = DefaultMacAppsDir()
		if err != nil {
			return nil, err
		}
	}
	bundlePath, err := MacAppBundlePath(appsDir)
	if err != nil {
		return nil, err
	}

	cliSymlink := opts.CLISymlinkPath
	if cliSymlink == "" {
		cliSymlink, err = DefaultMacCLISymlinkPath()
		if err != nil {
			return nil, err
		}
	}
	absLink, err := filepath.Abs(cliSymlink)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}

	plistDir := opts.LaunchAgentsDir
	if plistDir == "" {
		plistDir, err = DefaultLaunchAgentsDir()
		if err != nil {
			return nil, err
		}
	}
	plistPath, err := LaunchAgentPlistPath(plistDir, label)
	if err != nil {
		return nil, err
	}
	checkPathNotRealForTest("mac apps dir", appsDir)
	checkPathNotRealForTest("mac cli symlink", absLink)
	checkPathNotRealForTest("mac launchagent plist", plistPath)
	checkPathNotRealForTest("keys dir", opts.KeysDir)
	checkPathNotRealForTest("cells file", opts.CellsFile)

	// Gate key deletion BEFORE mutating anything.
	if opts.DeleteKeys {
		if opts.ConfirmDeleteKeys == nil {
			return nil, ErrKeyDeleteDenied
		}
		ok, err := opts.ConfirmDeleteKeys()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrKeyDeleteDenied, err)
		}
		if !ok {
			return nil, ErrKeyDeleteDenied
		}
	}

	// Pre-validate CLI symlink safety BEFORE mutating anything: refuse regular files,
	// directories, or symlinks that do not point to our bundle's a4sx binary.
	linkExists, err := validateMacCLISymlink(absLink, bundlePath)
	if err != nil {
		return nil, err
	}

	// Pre-validate LaunchAgents directory and plist path safety BEFORE stopping proxies or mutating anything.
	skipPlistRemove, err := validateLaunchAgentUninstallTarget(plistPath)
	if err != nil {
		return nil, err
	}

	// Pre-validate bundle parent and bundle path safety BEFORE mutating anything.
	if isReparseOrSymlink(filepath.Dir(bundlePath)) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, filepath.Dir(bundlePath))
	}
	bundleExists := false
	if fi, statErr := os.Lstat(bundlePath); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(bundlePath) || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, bundlePath)
		}
		bundleExists = true
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}

	bundleKept, appKept := false, false
	if bundleExists {
		kind, err := macBundleAt(bundlePath)
		if err != nil {
			return nil, err
		}
		bundleKept, appKept = kind != macBundleOwn, kind == macBundleDesktopApp
	}

	res := &MacUninstallResult{
		BundleKept:       bundleKept,
		DesktopAppKept:   appKept,
		BundlePath:       bundlePath,
		CLISymlinkPath:   absLink,
		LaunchAgentLabel: label,
	}

	// Cells keep running when neither their program nor their keys go away.
	if opts.StopProxies != nil && !opts.SkipStopProxies && (!bundleKept || opts.DeleteKeys) {
		if err := opts.StopProxies(); err != nil {
			return nil, err
		}
		res.ProxiesStopped = true
	}

	// Step 1b: Remove our "a4sx-mesh-guard" entry from the current user's Antigravity hooks.json
	// AFTER precondition checks/StopProxies and BEFORE removing LaunchAgent, symlink, or bundle.
	uninstallPaths := []string{}
	if absLink != "" {
		uninstallPaths = append(uninstallPaths, absLink)
	}
	agyRes, err := agyplugin.RemoveGuardHook(agyplugin.RemoveGuardHookOpts{
		HomeDir:        opts.AgyHomeDir,
		PluginRoot:     opts.AgyPluginRoot,
		UninstallDir:   bundlePath,
		UninstallPaths: uninstallPaths,
	})
	if err != nil {
		return nil, err
	}
	res.AgyHookRemoved = agyRes.Removed
	res.AgyHooksFile = agyRes.HooksFile
	res.AgyForeignGuardKept = agyRes.ForeignGuardKept

	bundleExe := MacAppBundleCLIBinary(bundlePath)
	linkTarget := "" // set once the command's link is taken out
	agyDone := false // true once a4sx itself is out: from there on neither the link nor the hook comes back
	failWithRollback := func(cause error) error {
		if agyDone {
			return cause
		}
		if _, statErr := os.Stat(bundleExe); statErr != nil {
			return cause
		}
		// The link first: the hook may run a4sx through it. The hook only comes back when what it runs is there and ours.
		if linkTarget != "" {
			_ = putLinkBack(linkTarget, absLink)
		}
		if agyRes.Removed && agyRes.Rollback != nil {
			rbErr := runsBundleCLI(agyRes.Rollback.Exes(), bundlePath)
			if rbErr == nil {
				rbErr = agyRes.Rollback.Restore()
			}
			var notOurs *MacBundleNotOursError
			if errors.As(rbErr, &notOurs) {
				return cause
			}
			if rbErr != nil {
				return &AgyHookRestoreFailedError{File: agyRes.HooksFile, Cause: cause, RestoreErr: rbErr}
			}
		}
		return cause
	}

	owner, dir := launchAgentOwner(plistPath, bundlePath)
	if owner == entryOther || owner == entryUnknown {
		res.KeptEntries = append(res.KeptEntries, KeptEntry{Kind: EntryLaunchAgent, Name: label, Path: plistPath, Dir: dir})
	} else if !skipPlistRemove {
		if err := UninstallLaunchAgent(label, plistDir, opts.LaunchAgentRunner); err != nil {
			return nil, failWithRollback(err)
		}
	} else if err := UninstallLaunchAgent(label, plistDir, opts.LaunchAgentRunner); err != nil {
		return nil, failWithRollback(err)
	}
	if owner == entryOurs {
		res.LaunchAgentRemoved = true
		res.RemovedFiles = append(res.RemovedFiles, plistPath)
	}

	if agyRes.Recheck != nil {
		if err := agyRes.Recheck.VerifyUnchanged(); err != nil {
			return nil, err
		}
	}

	if linkExists {
		// Once more, since stopping the cells takes a while: only a4sx's own link goes.
		ours, err := validateMacCLISymlink(absLink, bundlePath)
		if ours {
			target, err := os.Readlink(absLink)
			if err != nil {
				return nil, failWithRollback(err)
			}
			if err := os.Remove(absLink); err != nil && !os.IsNotExist(err) {
				return nil, failWithRollback(err)
			}
			linkTarget = target
			res.CLISymlinkRemoved = true
			res.RemovedFiles = append(res.RemovedFiles, absLink)
		} else if err != nil {
			res.CLISymlinkKept = true
		}
	}

	if bundleExists && !bundleKept {
		aside, err := moveMacBundleAside(bundlePath, true)
		if err != nil {
			return nil, failWithRollback(err)
		}
		if err := removeSafeDir(aside); err != nil {
			return nil, failWithRollback(err)
		}
		res.BundleRemoved = true
		res.RemovedFiles = append(res.RemovedFiles, bundlePath)
	}
	tidyMacBundlesAside(filepath.Dir(bundlePath))
	if opts.StateDir != "" {
		_ = cli.ForgetAllLastStarts(opts.StateDir) // folders and settings of a person who doesn't use a4sx any more
	}

	agyDone = true
	if !opts.KeepPlugin && !agyRes.OtherInstallKept && !agyRes.ForeignGuardKept && !agyRes.BehindLink {
		if removed, _ := agyplugin.CleanupPluginAfterGuardRemoval(agyplugin.UninstallOpts{
			HomeDir:    opts.AgyHomeDir,
			PluginRoot: opts.AgyPluginRoot,
		}, agyRes.EmptyMatchedRecord, bundlePath, uninstallPaths); removed {
			res.AgyPluginRemoved = true
		}
	}

	if opts.DeleteKeys {
		if opts.KeysDir != "" {
			if err := removeSafeDir(opts.KeysDir); err != nil {
				return nil, failWithRollback(err)
			}
		}
		if opts.CellsFile != "" {
			tmpRes := &UninstallResult{}
			if err := removeSafeFile(opts.CellsFile, tmpRes); err != nil {
				return nil, failWithRollback(err)
			}
			res.RemovedFiles = append(res.RemovedFiles, tmpRes.RemovedFiles...)
		}
		res.KeysDeleted = true
	}

	return res, nil
}

// validateMacBundleParentDir enforces that appsDir is an allowlisted macOS .app bundle parent
// directory (e.g. ~/Applications or /Applications) and not a symlink, BEFORE touching disk.
func validateMacBundleParentDir(appsDir string) error {
	if appsDir == "" || hasControlChars(appsDir) || strings.ContainsRune(appsDir, 0) {
		return fmt.Errorf("%w: apps_dir", ErrUnsafePath)
	}
	absApps, err := filepath.Abs(appsDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(absApps) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, absApps)
	}
	resolvedApps := absApps
	if eval, err := filepath.EvalSymlinks(absApps); err == nil {
		resolvedApps = eval
	}

	for _, allowed := range allowedBundleParentsFunc() {
		if allowed == "" {
			continue
		}
		cleanAllowed := filepath.Clean(allowed)
		if sameCleanPath(absApps, cleanAllowed) || sameCleanPath(resolvedApps, cleanAllowed) {
			return nil
		}
		if evalAllowed, err := filepath.EvalSymlinks(cleanAllowed); err == nil {
			if sameCleanPath(absApps, evalAllowed) || sameCleanPath(resolvedApps, evalAllowed) {
				return nil
			}
		}
	}
	if runtime.GOOS == "windows" {
		if home, err := currentUserHomeDirFunc(); err == nil && home != "" {
			winDefault := filepath.Join(home, "Applications")
			if sameCleanPath(absApps, winDefault) || sameCleanPath(resolvedApps, winDefault) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: apps_dir_not_allowed_%s", ErrUnsafePath, absApps)
}

// validateMacCLISymlink verifies that cliSymlink either does not exist (returning false, nil)
// or is a symlink pointing to our bundle's Contents/MacOS/a4sx binary (returning true, nil).
// Any regular file, directory, symlinked parent dir, or foreign symlink is refused with ErrUnsafePath.
func validateMacCLISymlink(cliSymlink, bundlePath string) (bool, error) {
	absLink, err := filepath.Abs(cliSymlink)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(filepath.Dir(absLink)) {
		return false, fmt.Errorf("%w: %s", ErrUnsafePath, filepath.Dir(absLink))
	}
	fi, statErr := os.Lstat(absLink)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return false, nil
		}
		return false, statErr
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return false, fmt.Errorf("%w: unrelated_file_%s", ErrUnsafePath, absLink)
	}
	target, readErr := os.Readlink(absLink)
	if readErr != nil {
		return false, fmt.Errorf("%w: readlink_%v", ErrUnsafePath, readErr)
	}
	if !symlinkPointsToBundleBinary(absLink, target, bundlePath) {
		return false, fmt.Errorf("%w: unrelated_symlink_%s", ErrUnsafePath, absLink)
	}
	return true, nil
}

// runsBundleCLI: every one of exes is the a4sx in the bundle, by its own path or through a link, and the bundle is a4sx's
// own or the desktop app.
func runsBundleCLI(exes []string, bundlePath string) error {
	kind, err := macBundleAt(bundlePath)
	if err != nil {
		return err
	}
	if kind != macBundleOwn && kind != macBundleDesktopApp {
		return &MacBundleNotOursError{BundlePath: bundlePath}
	}
	want, err := os.Stat(MacAppBundleCLIBinary(bundlePath))
	if err != nil {
		return err
	}
	for _, exe := range exes {
		got, err := os.Stat(exe)
		if err != nil {
			return err
		}
		if !os.SameFile(got, want) {
			return fmt.Errorf("%w: %s", ErrUnsafePath, exe)
		}
	}
	return nil
}

func symlinkPointsToBundleBinary(linkPath, rawTarget, bundlePath string) bool {
	if rawTarget == "" {
		return false
	}
	resolvedTarget := rawTarget
	if !filepath.IsAbs(resolvedTarget) {
		resolvedTarget = filepath.Join(filepath.Dir(linkPath), resolvedTarget)
	}
	cleanTarget := filepath.Clean(resolvedTarget)

	wantBin := filepath.Clean(MacAppBundleCLIBinary(bundlePath))
	if sameCleanPath(cleanTarget, wantBin) {
		return true
	}

	// Also handle macOS /var -> /private/var symlinked ancestors on both sides.
	if evalBundle, err := filepath.EvalSymlinks(bundlePath); err == nil {
		wantEval := filepath.Clean(MacAppBundleCLIBinary(evalBundle))
		if sameCleanPath(cleanTarget, wantEval) {
			return true
		}
		if evalTarget, err := filepath.EvalSymlinks(cleanTarget); err == nil {
			if sameCleanPath(evalTarget, wantEval) {
				return true
			}
		}
	}

	// Reject anything outside the bundle's Contents/MacOS/a4sx path.
	return strings.EqualFold(cleanTarget, wantBin) && runtime.GOOS == "windows"
}

// MacUpdateOptions configures post-verification macOS .app bundle swap and LaunchAgent restart.
type MacUpdateOptions struct {
	AppsDir           string            // defaults to ~/Applications
	CLISymlinkPath    string            // defaults to ~/.local/bin/a4sx (unless SkipCLISymlink is true)
	LaunchAgentsDir   string            // defaults to ~/Library/LaunchAgents
	LaunchAgentLabel  string            // defaults to WatchdogLaunchAgentLabel
	SourceExe         string            // verified updated binary path
	Version           string            // verified updated version
	LaunchAgentRunner LaunchAgentRunner // defaults to defaultLaunchAgentRunner()
	SkipCLISymlink    bool
	AgyHomeDir        string // optional override for user home when refreshing Antigravity hooks.json
	AgyPluginRoot     string // optional override for Antigravity plugin dir (tests)
}

// MacUpdateResult summarizes the macOS post-update bundle swap and LaunchAgent restart.
type MacUpdateResult struct {
	BundlePath           string
	BinaryPath           string
	CLISymlinkPath       string
	LaunchAgentRestarted bool
	LaunchAgentPlistPath string
	AgyGuardNoticeFile   string
	AgyGuardNoticeKind   string
}

// ApplyMacOSUpdate atomically swaps ~/Applications/a4sx Mesh.app with the verified updated
// binary via BuildAppBundle and cleanly restarts the com.crossvault.a4sx.watchdog LaunchAgent
// if its plist is installed.
func ApplyMacOSUpdate(opts MacUpdateOptions) (*MacUpdateResult, error) {
	if err := RefuseRootEUID(); err != nil {
		return nil, err
	}

	label := opts.LaunchAgentLabel
	if label == "" {
		label = WatchdogLaunchAgentLabel
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return nil, err
	}

	appsDir := opts.AppsDir
	if appsDir == "" {
		var err error
		appsDir, err = DefaultMacAppsDir()
		if err != nil {
			return nil, err
		}
	}
	if err := validateMacBundleParentDir(appsDir); err != nil {
		return nil, err
	}
	checkPathNotRealForTest("mac apps dir", appsDir)

	cliSymlink := ""
	if !opts.SkipCLISymlink {
		cliSymlink = opts.CLISymlinkPath
		if cliSymlink == "" {
			var err error
			cliSymlink, err = DefaultMacCLISymlinkPath()
			if err != nil {
				return nil, err
			}
		}
	}

	bundlePath, err := MacAppBundlePath(appsDir)
	if err != nil {
		return nil, err
	}
	if cliSymlink != "" {
		if _, err := validateMacCLISymlink(cliSymlink, bundlePath); err != nil {
			return nil, err
		}
	}

	plistDir := opts.LaunchAgentsDir
	if plistDir == "" {
		plistDir, err = DefaultLaunchAgentsDir()
		if err != nil {
			return nil, err
		}
	}
	plistPath, err := LaunchAgentPlistPath(plistDir, label)
	if err != nil {
		return nil, err
	}

	// Validate any existing on-disk LaunchAgent plist BEFORE mutating the .app bundle so a
	// tampered or non-canonical plist fails closed with zero bundle mutation.
	plistExists := false
	if fi, statErr := os.Lstat(plistPath); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(plistPath) || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", ErrUnsafeLaunchAgent, plistPath)
		}
		if err := validateLaunchAgentPlistForBootstrap(plistPath, label); err != nil {
			return nil, err
		}
		plistExists = true
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}

	backupPath := ""
	bundleRes, err := keepDesktopApp(appsDir, cliSymlink)
	if err != nil {
		return nil, err
	}
	if bundleRes == nil {
		bundleRes, backupPath, err = buildAppBundle(AppBundleOptions{
			DestDir:    appsDir,
			AppDirName: DefaultMacAppDirName,
			Spec: BundleSpec{
				BundleName: DefaultMacBundleName,
				BundleID:   DefaultMacBundleID,
				Executable: "a4sx",
				Version:    opts.Version,
			},
			MainBinary:     opts.SourceExe,
			CLISymlinkPath: cliSymlink,
			Overwrite:      true,
			onlyOwn:        true,
		}, plistExists)
		if err != nil {
			return nil, err
		}
	}
	defer func() {
		if backupPath != "" {
			_ = os.RemoveAll(backupPath)
		}
	}()

	res := &MacUpdateResult{
		BundlePath:     bundleRes.BundlePath,
		BinaryPath:     bundleRes.MainBinaryPath,
		CLISymlinkPath: bundleRes.CLISymlinkPath,
	}

	if !plistExists {
		refRes, _ := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{
			HomeDir:      opts.AgyHomeDir,
			PluginRoot:   opts.AgyPluginRoot,
			ExePath:      res.BinaryPath,
			ReplacedExes: []string{opts.SourceExe, res.BinaryPath, cliSymlink},
		})
		res.AgyGuardNoticeFile, res.AgyGuardNoticeKind = agyGuardNoticeFromRefresh(refRes)
		return res, nil
	}

	restoreBundle := func() {
		if backupPath == "" {
			return
		}
		failed, err := moveMacBundleAside(bundleRes.BundlePath, true)
		if err != nil && !os.IsNotExist(err) {
			return // what is there now isn't the bundle this update built
		}
		if err := os.Rename(backupPath, bundleRes.BundlePath); err != nil {
			if failed != "" {
				_ = os.Rename(failed, bundleRes.BundlePath)
			}
			return
		}
		backupPath = ""
		if failed != "" {
			_ = os.RemoveAll(failed)
		}
	}

	if err := BootoutLaunchAgent(label, plistDir, opts.LaunchAgentRunner); err != nil {
		restoreBundle()
		return nil, err
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, opts.LaunchAgentRunner); err != nil {
		restoreBundle()
		// Best-effort re-bootstrap of the restored previous bundle so the watchdog is never left unloaded.
		_ = BootstrapLaunchAgent(plistPath, label, true, opts.LaunchAgentRunner)
		return nil, err
	}
	res.LaunchAgentRestarted = true
	res.LaunchAgentPlistPath = plistPath
	refRes, _ := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{
		HomeDir:      opts.AgyHomeDir,
		PluginRoot:   opts.AgyPluginRoot,
		ExePath:      res.BinaryPath,
		ReplacedExes: []string{opts.SourceExe, res.BinaryPath, cliSymlink},
	})
	res.AgyGuardNoticeFile, res.AgyGuardNoticeKind = agyGuardNoticeFromRefresh(refRes)
	return res, nil
}
