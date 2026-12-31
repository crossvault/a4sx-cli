package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

var (
	uninstallPrevHexRE   = regexp.MustCompile(`\.prev\.[0-9a-f]{16}$`)
	uninstallFailedHexRE = regexp.MustCompile(`\.failed[.-][0-9a-f]{4,16}$`)
)

// UninstallOptions configures manifest-driven uninstallation.
type UninstallOptions struct {
	InstallDir        string
	StartMenuDir      string // optional override matching InstallOptions.StartMenuDir for scope validation
	StateDir          string // optional override matching InstallOptions.StateDir for scope validation
	KeysDir           string
	CellsFile         string
	DeleteKeys        bool                 // defaults to false (keys & cells.json kept)
	ConfirmDeleteKeys func() (bool, error) // required interactive confirmation when DeleteKeys is true
	StopProxies       StopProxiesFunc      // required unless SkipStopProxies is explicitly set
	StopWatchdog      func() error         // optional hook to stop any running watchdog/orchestrator before deleting files
	SkipStopProxies   bool                 // explicit opt-out when caller already stopped proxies
	KeepPlugin        bool                 // keep installed Claude Code plugin files and registration intact
	UnregisterPlugin  UnregisterPluginFunc // optional hook to unregister the Claude Code plugin
	Reg               RegBackend
	TaskRunner        TaskRunner
	SystemdConfigHome string        // optional XDG_CONFIG_HOME override for Linux systemd --user unit cleanup (tests)
	SystemdRunner     SystemdRunner // optional systemctl --user override for Linux unit cleanup (tests)
	AgyHomeDir        string        // optional override for user home when inspecting Antigravity hooks.json
	AgyPluginRoot     string        // optional override for Antigravity plugin dir (tests)
}

// AgyHookRestoreFailedError wraps an uninstall error when the a4sx binary is still on disk
// after uninstall failed AND restoring the removed Antigravity guard hook also failed
// (e.g. concurrent edit or read-only hooks.json).
type AgyHookRestoreFailedError struct {
	File       string
	Cause      error
	RestoreErr error
}

func (e *AgyHookRestoreFailedError) Error() string {
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return "agy_hook_restore_failed"
}

func (e *AgyHookRestoreFailedError) Unwrap() error { return e.Cause }

// UninstallResult summarizes what Uninstall removed or kept.
type UninstallResult struct {
	ProxiesStopped      bool
	PluginUnregistered  bool
	PluginKept          bool
	AgyHookRemoved      bool
	AgyHooksFile        string
	AgyPluginRemoved    bool
	AgyForeignGuardKept bool
	RemovedFiles        []string
	RemovedReg          []RegistryEntry
	RemovedTask         string
	RemovedSystemdUnits []string
	KeptEntries         []KeptEntry // autostart entries of another copy, or that couldn't be told
	KeysDeleted         bool
	KeptInUse           []string
	ManifestKept        bool
	JournalWarning      string
}

// Uninstall stops this host's proxies, validates install-manifest.json against the exact closed
// allowlist of installer-created paths and HKCU Run value, removes ONLY those recorded artifacts
// (an autostart entry only when it starts a program in this folder),
// preserves a reduced manifest if any files remain in use (e.g. uninstall run from the installed
// exe on Windows), and keeps cell keys and cells.json unless DeleteKeys is true AND
// ConfirmDeleteKeys explicitly returns true.
func Uninstall(opts UninstallOptions) (*UninstallResult, error) {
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
	checkPathNotRealForTest("keys dir", opts.KeysDir)
	checkPathNotRealForTest("cells file", opts.CellsFile)
	if isReparseOrSymlink(absDir) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absDir)
	}
	journals, _ := checkJournalsForStateDir(opts.StateDir) // a journal never stops an uninstall

	// S5: Stopping proxies first is required unless caller explicitly opts out.
	if opts.StopProxies == nil && !opts.SkipStopProxies {
		return nil, ErrStopProxiesReq
	}

	// Gate key deletion BEFORE mutating anything: a boolean flag alone never suffices.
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

	manifestPath := filepath.Join(absDir, ManifestFileName)
	m, err := ReadManifest(manifestPath)
	if err != nil {
		return nil, err
	}

	// B1: Strictly validate every manifest entry against the closed allowlist BEFORE touching anything.
	scope := ManifestScope{
		InstallDir:   absDir,
		StartMenuDir: opts.StartMenuDir,
		StateDir:     opts.StateDir,
	}
	if err := ValidateManifestScope(m, scope); err != nil {
		return nil, err
	}

	// Validate companion desktop-install.json (if present) BEFORE mutating anything.
	// Symlinks / reparse points MUST still refuse; damaged JSON or unknown/invalid fields
	// in a regular file are tolerated so the user can always uninstall cleanly.
	desktopPath := filepath.Join(absDir, DesktopInstallFileName)
	var desktop *DesktopInstall
	damagedDesktop := false
	if d, derr := ReadDesktopInstall(desktopPath); derr == nil {
		if err := ValidateDesktopInstallScope(d, absDir); err != nil {
			if errors.Is(err, ErrManifestInvalid) {
				damagedDesktop = true
			} else {
				return nil, err
			}
		} else {
			desktop = d
		}
	} else if errors.Is(derr, ErrManifestMissing) {
		// absent
	} else if errors.Is(derr, ErrManifestInvalid) {
		if fi, lerr := os.Lstat(desktopPath); lerr != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(desktopPath) || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, desktopPath)
		}
		damagedDesktop = true
	} else {
		return nil, derr
	}

	res := &UninstallResult{}

	// Step 1: Run all remaining uninstall precondition checks and stop this host's proxies
	// BEFORE modifying Antigravity hooks.json, so any refusal ("Nothing was removed") leaves
	// the Antigravity guard hook completely untouched.
	if opts.StopProxies != nil {
		if err := opts.StopProxies(); err != nil {
			return nil, err
		}
		res.ProxiesStopped = true
	}

	// Step 1b: Remove our "a4sx-mesh-guard" entry from the current user's Antigravity hooks.json
	// BEFORE deleting registry entries, watchdog tasks, shortcuts, plugins, or any binary/file.
	// If hooks.json exists and cannot be read, parsed, or updated, stop immediately with zero
	// file/binary/task removals so Antigravity is never left running a fail-closed guard pointing
	// at a deleted a4sx binary.
	agyRes, err := agyplugin.RemoveGuardHook(agyplugin.RemoveGuardHookOpts{
		HomeDir:      opts.AgyHomeDir,
		PluginRoot:   opts.AgyPluginRoot,
		UninstallDir: absDir,
	})
	if err != nil {
		return nil, err
	}
	res.AgyHookRemoved = agyRes.Removed
	res.AgyHooksFile = agyRes.HooksFile
	res.AgyForeignGuardKept = agyRes.ForeignGuardKept

	failWithRollback := func(cause error) error {
		if agyRes.Removed && agyRes.Rollback != nil && m.ExePath != "" {
			if _, statErr := os.Stat(m.ExePath); statErr == nil {
				if rbErr := agyRes.Rollback.Restore(); rbErr != nil {
					return &AgyHookRestoreFailedError{File: agyRes.HooksFile, Cause: cause, RestoreErr: rbErr}
				}
			}
		}
		return cause
	}

	// Step 2: Remove recorded registry values (already validated to be {HKCU, RunKeyPath, RunValueName}).
	reg := opts.Reg
	if reg == nil {
		reg = defaultRegBackend()
	}
	for _, entry := range m.RegistryValues {
		if o, dir := runValueOwner(reg, entry.Key, entry.Name, absDir); o == entryOther || o == entryUnknown {
			res.KeptEntries = append(res.KeptEntries, KeptEntry{Kind: EntryRunValue, Name: entry.Name, Dir: dir})
			continue
		}
		if err := reg.DeleteValue(entry.Key, entry.Name); err != nil {
			return nil, failWithRollback(err)
		}
		res.RemovedReg = append(res.RemovedReg, entry)
	}
	// Step 2a: Also remove legacy HKCU\Run\a4sx-mesh (betas 0.1.0-0.1.2) only if it points at a4sx-mesh.exe.
	if val, _, _, exists, supported, rerr := readRegStringEntry(reg, RunKeyPath, DesktopAutostartValueName); rerr != nil {
		return nil, failWithRollback(rerr)
	} else if supported && exists && isLegacyA4sxMeshRunValue(val) {
		if err := reg.DeleteValue(RunKeyPath, DesktopAutostartValueName); err != nil {
			return nil, failWithRollback(err)
		}
		res.RemovedReg = append(res.RemovedReg, RegistryEntry{
			Hive:  "HKCU",
			Key:   RunKeyPath,
			Name:  DesktopAutostartValueName,
			Value: val,
		})
	}

	// Step 2b: Remove recorded per-user Scheduled Task (already allowlist-validated as WatchdogTaskName),
	// disable & remove any Linux systemd --user units managed by a4sx (watchdog + cell units),
	// and stop any running watchdog/orchestrator BEFORE deleting binaries.
	if m.ScheduledTask != "" {
		switch o, dir := taskOwner(m.ScheduledTask, absDir, opts.TaskRunner); o {
		case entryOurs:
			if err := UninstallWatchdogTask(m.ScheduledTask, opts.TaskRunner); err != nil {
				return nil, failWithRollback(err)
			}
			res.RemovedTask = m.ScheduledTask
		case entryOther, entryUnknown:
			res.KeptEntries = append(res.KeptEntries, KeptEntry{Kind: EntryTask, Name: m.ScheduledTask, Dir: dir})
		}
	}
	if removedUnits, err := UninstallAllLinuxUnits(opts.SystemdConfigHome, opts.SystemdRunner); err == nil && len(removedUnits) > 0 {
		res.RemovedSystemdUnits = removedUnits
	}
	if opts.StopWatchdog != nil {
		if err := opts.StopWatchdog(); err != nil {
			return nil, failWithRollback(err)
		}
	}

	// Step 3: Remove recorded Start Menu shortcut.
	if m.ShortcutPath != "" {
		if err := removeSafeFile(m.ShortcutPath, res); err != nil {
			return nil, failWithRollback(err)
		}
	}

	// Step 4: Unregister & remove Claude Code plugin ONLY if this native install created it
	// (PluginPreExisting == false), KeepPlugin is false, and registered it (PluginRegistered == true for unregister).
	if m.MarketplaceDir != "" || m.PluginDir != "" {
		if opts.KeepPlugin || m.PluginPreExisting {
			res.PluginKept = true
		} else {
			mktDir := m.MarketplaceDir
			if mktDir == "" {
				mktDir = filepath.Dir(m.PluginDir)
			}
			if m.PluginRegistered {
				unregFn := opts.UnregisterPlugin
				if unregFn == nil {
					unregFn = func(ctx context.Context, _ string) (bool, error) {
						ok, why := ccplugin.UnregisterFromClaudeCtx(ctx)
						if !ok && why != "" {
							return false, fmt.Errorf("%s", why)
						}
						return ok, nil
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), ccplugin.CellAttachPluginBudget)
				if unregOK, err := unregFn(ctx, mktDir); err == nil && unregOK {
					res.PluginUnregistered = true
				}
				cancel()
			}
			if m.MarketplaceDir != "" {
				if err := removeSafeDir(m.MarketplaceDir); err != nil {
					return nil, failWithRollback(err)
				}
			} else if m.PluginDir != "" {
				if err := removeSafeDir(m.PluginDir); err != nil {
					return nil, failWithRollback(err)
				}
			}
		}
	}

	// Step 5: Re-verify any directory link/junction target & hooks.json right before deleting
	// the first binary file (TOCTOU guard), then remove recorded files and .prev/.failed artifacts.
	if agyRes.Recheck != nil {
		if err := agyRes.Recheck.VerifyUnchanged(); err != nil {
			return nil, err
		}
	}
	closed := false
	removeCopies := func(f string) {
		if !closed { // before the first old copy goes
			closed = true
			closeJournalsForUninstall(journals, absDir)
		}
		removeUninstallSidecars(f, res)
	}
	for _, f := range m.Files {
		if err := removeSafeFile(f, res); err != nil {
			return nil, failWithRollback(err)
		}
		removeCopies(f)
	}
	recoverPath := filepath.Join(absDir, RecoverExeName())
	handledRecover := false
	if desktop != nil {
		for _, f := range desktop.ExtraFiles {
			if sameCleanPath(f, recoverPath) {
				handledRecover = true
			}
			if err := removeSafeFile(f, res); err != nil {
				return nil, failWithRollback(err)
			}
			removeCopies(f)
		}
		if desktop.RecoverFile != "" {
			if sameCleanPath(desktop.RecoverFile, recoverPath) {
				handledRecover = true
			}
			if err := removeSafeFile(desktop.RecoverFile, res); err != nil {
				return nil, failWithRollback(err)
			}
			removeCopies(desktop.RecoverFile)
		}
	} else if damagedDesktop {
		knownProxy := filepath.Join(absDir, ProxyExeName())
		if err := removeSafeFile(knownProxy, res); err != nil {
			return nil, failWithRollback(err)
		}
		removeCopies(knownProxy)
	}
	if !handledRecover {
		if err := removeSafeFile(recoverPath, res); err != nil {
			return nil, failWithRollback(err)
		}
		removeCopies(recoverPath)
	}
	if m.ExePath != "" {
		removeCopies(m.ExePath)
	}
	_ = removeBestEffortFile(filepath.Join(absDir, "update.lock"))

	// Step 5b: Clean up the rest of the Antigravity plugin if installed for this copy and !KeepPlugin.
	// Runs after Step 5 so any earlier failure while a4sx is still on disk can cleanly roll back hooks.json.
	// Never writes or deletes static plugin files behind a junction/link directory (agyRes.BehindLink).
	if !opts.KeepPlugin && !agyRes.OtherInstallKept && !agyRes.ForeignGuardKept && !agyRes.BehindLink {
		if removed, _ := agyplugin.CleanupPluginAfterGuardRemoval(agyplugin.UninstallOpts{
			HomeDir:    opts.AgyHomeDir,
			PluginRoot: opts.AgyPluginRoot,
		}, agyRes.EmptyMatchedRecord, absDir, nil); removed {
			res.AgyPluginRemoved = true
		}
	}

	// Step 5c: Purge durable mcp-attach inbox files under <StateDir>/a4sx/inbox (§41.K.3.2)
	// and agy-attach per-cell message stores under <StateDir>/a4sx/attach/cells.
	if opts.StateDir != "" {
		_ = proxy.PurgeAllMCPInboxes(opts.StateDir)
		brandDir := filepath.Join(opts.StateDir, cli.BrandSlug)
		if fi, err := os.Lstat(brandDir); err == nil && fi.Mode()&os.ModeSymlink == 0 && !isReparseOrSymlink(brandDir) && fi.IsDir() {
			_ = agyattach.PurgeAllStores(filepath.Join(brandDir, "attach"))
		}
		_ = cli.ForgetAllLastStarts(opts.StateDir) // folders and settings of a person who doesn't use a4sx any more
	}

	// Step 5d: Close any pending_verify or rolling_back journal for this InstallDir
	// whose tracked files were all removed by this uninstall or an earlier one, whether rollback
	// journaling is currently on or off. Never creates a journal or lockfile when
	// none existed, leaves unrelated or still-in-use journals intact, and says in
	// JournalWarning what couldn't be done.
	removedInDir := make([]string, 0, len(res.RemovedFiles))
	for _, p := range res.RemovedFiles {
		if rel, ok := relWithinDir(absDir, p); ok && rel != "" && rel != "." {
			removedInDir = append(removedInDir, filepath.ToSlash(rel))
		}
	}
	res.JournalWarning = finishJournalsForStateDir(journals, updatejournal.ClearScope{
		InstallDir:    absDir,
		CoveredFiles:  removedInDir,
		GoneIsCovered: true, // removed by an earlier uninstall that couldn't finish because a program was in use
	})

	// The manifest goes last: while any file stays, the next uninstall needs it. The desktop record is the last file
	// before it, so it is tried first, unless a kept file has to be written into it below.
	if len(res.KeptInUse) == 0 && (desktop != nil || damagedDesktop) {
		if err := removeSafeFile(desktopPath, res); err != nil {
			return nil, failWithRollback(err)
		}
	}

	// S2: If any recorded files could not be removed because they are still running
	// (e.g. uninstall run from the installed a4sx.exe on Windows), keep a reduced manifest
	// (and reduced desktop-install.json if any extra file remains in use) containing only
	// the kept items in their allowlisted fields so a subsequent uninstall finishes cleanly.
	if len(res.KeptInUse) > 0 {
		reduced := &Manifest{
			V:           ManifestVersion,
			InstalledAt: m.InstalledAt,
			InstallDir:  m.InstallDir,
			ExePath:     m.ExePath,
		}
		reducedDesktop := &DesktopInstall{
			V: DesktopInstallVersion,
		}
		wantExe := filepath.Join(absDir, ExeName())
		wantProxyExe := filepath.Join(absDir, ProxyExeName())
		wantRecoverExe := filepath.Join(absDir, RecoverExeName())
		wantTrayExe := filepath.Join(absDir, TrayExeName())
		wantWatchdog := filepath.Join(absDir, WatchdogExeName())
		desktopKept := false
		for _, kept := range res.KeptInUse {
			desktopKept = desktopKept || sameCleanPath(kept, desktopPath)
			// The next uninstall finds a leftover copy (a4sx.exe.prev, ...) through the program it belongs to.
			for _, p := range []string{wantExe, wantProxyExe, wantRecoverExe, wantTrayExe, wantWatchdog} {
				if sameCleanPath(filepath.Dir(kept), absDir) && strings.HasPrefix(strings.ToLower(filepath.Base(kept)), strings.ToLower(filepath.Base(p))+".") {
					kept = p
					break
				}
			}
			if m.ShortcutPath != "" && sameCleanPath(kept, m.ShortcutPath) {
				reduced.ShortcutPath = m.ShortcutPath
			} else if sameCleanPath(kept, wantExe) || sameCleanPath(kept, wantTrayExe) || sameCleanPath(kept, wantWatchdog) {
				reduced.Files = appendUniqueCleanPath(reduced.Files, kept)
			} else if sameCleanPath(kept, wantProxyExe) {
				reducedDesktop.ExtraFiles = appendUniqueCleanPath(reducedDesktop.ExtraFiles, kept)
			} else if sameCleanPath(kept, wantRecoverExe) {
				reducedDesktop.RecoverFile = wantRecoverExe
			}
		}
		if err := WriteManifest(manifestPath, reduced); err != nil {
			return nil, failWithRollback(err)
		}
		if !reducedDesktop.isEmpty() {
			// Held by another program, the old record stays: it names the kept file too.
			if err := WriteDesktopInstall(desktopPath, reducedDesktop); err != nil && isInUseErr(err) {
				res.KeptInUse = appendUniqueCleanPath(res.KeptInUse, desktopPath)
			} else if err != nil {
				return nil, failWithRollback(err)
			}
		} else if !desktopKept && (desktop != nil || damagedDesktop) {
			if err := removeSafeFile(desktopPath, res); err != nil {
				return nil, failWithRollback(err)
			}
		}
		res.ManifestKept = true
	} else {
		if err := removeSafeFile(manifestPath, res); err != nil {
			return nil, failWithRollback(err)
		}
		// Remove installDir only if empty (preserves any unrelated files).
		_ = os.Remove(absDir)
	}

	// Step 6: Delete keys and cells.json ONLY when explicitly requested AND interactively confirmed.
	if opts.DeleteKeys {
		if opts.KeysDir != "" {
			if err := removeSafeDir(opts.KeysDir); err != nil {
				return nil, failWithRollback(err)
			}
		}
		if opts.CellsFile != "" {
			if err := removeSafeFile(opts.CellsFile, res); err != nil {
				return nil, failWithRollback(err)
			}
		}
		res.KeysDeleted = true
	}

	return res, nil
}

func removeSafeFile(path string, res *UninstallResult) error {
	checkPathNotRealForTest("remove file", path)
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(path) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		if isInUseErr(err) {
			res.KeptInUse = append(res.KeptInUse, path)
			return nil
		}
		return err
	}
	res.RemovedFiles = append(res.RemovedFiles, path)
	return nil
}

func removeBestEffortFile(path string) error {
	checkPathNotRealForTest("remove file", path)
	if isReparseOrSymlink(path) {
		return ErrUnsafePath
	}
	err := os.Remove(path)
	if err == nil || os.IsNotExist(err) || isInUseErr(err) {
		return nil
	}
	return err
}

func removeSafeDir(dir string) error {
	checkPathNotRealForTest("remove dir", dir)
	fi, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(dir) || !fi.IsDir() {
		return fmt.Errorf("%w: %s", ErrUnsafePath, dir)
	}
	return os.RemoveAll(dir)
}

// removeUninstallSidecars removes regular non-symlink .prev / .prev-* / .prev.<16-hex>,
// .failed / .failed.<hex>, and .old.<hex> sidecar files left next to an uninstalled
// binary, even if a rollback journal is still pending_verify or rolling_back. One that stays goes into res.KeptInUse.
func removeUninstallSidecars(filePath string, res *UninstallResult) {
	if strings.TrimSpace(filePath) == "" {
		return
	}
	_ = update.CleanupPrevExe(filePath)
	_ = removeBestEffortFile(filePath + ".failed")

	dir := filepath.Dir(filePath)
	base := filepath.Base(filePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prevPrefix := base + ".prev"
	failedPrefix := base + ".failed"
	oldPrefix := base + ".old."
	for _, ent := range entries {
		name := ent.Name()
		isMatch := name == prevPrefix ||
			strings.HasPrefix(name, prevPrefix+"-") ||
			(strings.HasPrefix(name, prevPrefix+".") && uninstallPrevHexRE.MatchString(name)) ||
			name == failedPrefix ||
			((strings.HasPrefix(name, failedPrefix+".") || strings.HasPrefix(name, failedPrefix+"-")) && uninstallFailedHexRE.MatchString(name)) ||
			(strings.HasPrefix(name, oldPrefix) && desktopOldSuffixRE.MatchString(name))
		if !isMatch {
			continue
		}
		full := filepath.Join(dir, name)
		fi, lerr := os.Lstat(full)
		if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(full) || !fi.Mode().IsRegular() {
			continue
		}
		_ = removeBestEffortFile(full)
		if _, lerr := os.Lstat(full); lerr == nil {
			res.KeptInUse = appendUniqueCleanPath(res.KeptInUse, full)
		}
	}
}

func relWithinDir(base, target string) (string, bool) {
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	sep := string(filepath.Separator)
	if runtime.GOOS == "windows" {
		lb := strings.ToLower(cleanBase)
		lt := strings.ToLower(cleanTarget)
		if lb == lt {
			return ".", true
		}
		prefix := lb
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		if strings.HasPrefix(lt, prefix) {
			if len(cleanBase) == len(lb) && len(cleanTarget) == len(lt) {
				return cleanTarget[len(prefix):], true
			}
			rel, err := filepath.Rel(lb, lt)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+sep) {
				return "", false
			}
			return rel, true
		}
		return "", false
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+sep) {
		return "", false
	}
	return rel, true
}
