package install

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

var (
	// ErrDesktopBundleInvalid indicates an extracted desktop archive is missing required
	// executables/metadata or a running bundle path could not be validated.
	ErrDesktopBundleInvalid = errors.New("desktop_bundle_invalid")

	// ErrDesktopSwapFailed indicates an atomic swap failed (after rolling back partial moves).
	ErrDesktopSwapFailed = errors.New("desktop_swap_failed")

	// ErrDesktopRollbackFailed comes with the first error when putting the old version back failed too.
	ErrDesktopRollbackFailed = errors.New("desktop_rollback_failed")

	desktopOldSuffixRE = regexp.MustCompile(`\.old\.[0-9a-f]{8,16}$`)

	// initialDesktopExecPath captures os.Executable() once at process startup so macOS/Linux
	// bundle discovery remains valid even after an in-place swap renames the running binary.
	initialDesktopExecPath string

	// Unexported test seams.
	desktopExecPathFunc           = os.Executable
	desktopRenameFunc             = os.Rename
	desktopDarwinSwapFunc         = desktopDarwinAtomicSwapOS
	desktopDarwinVerifyBundleFunc = verifyDarwinBundlePostSwap
	desktopRemoveStageDirFunc     = os.RemoveAll
)

func init() {
	if p, err := os.Executable(); err == nil && p != "" {
		initialDesktopExecPath = p
	}
}

// InitialDesktopExecPath returns the process executable path captured at startup
// (falling back to os.Executable if unavailable at init).
func InitialDesktopExecPath() (string, error) {
	if initialDesktopExecPath != "" {
		return initialDesktopExecPath, nil
	}
	return desktopExecPathFunc()
}

// ResolveDesktopExecPath returns override if non-empty, otherwise InitialDesktopExecPath.
func ResolveDesktopExecPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return filepath.Abs(override)
	}
	return InitialDesktopExecPath()
}

// ResolveMacAppBundleFromExec resolves the enclosing "<Name>.app" bundle directory from an
// executable path shaped like "<...>/<Name>.app/Contents/MacOS/<exe>".
func ResolveMacAppBundleFromExec(execPath string) (string, error) {
	if strings.TrimSpace(execPath) == "" {
		return "", fmt.Errorf("%w: empty_exec", ErrDesktopBundleInvalid)
	}
	absExec, err := filepath.Abs(execPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDesktopBundleInvalid, err)
	}
	macOSDir := filepath.Dir(absExec)
	contentsDir := filepath.Dir(macOSDir)
	bundleDir := filepath.Dir(contentsDir)
	if filepath.Base(macOSDir) != "MacOS" || filepath.Base(contentsDir) != "Contents" {
		return "", fmt.Errorf("%w: not_in_app_bundle", ErrDesktopBundleInvalid)
	}
	base := filepath.Base(bundleDir)
	if base == "" || base == ".app" || !strings.HasSuffix(base, ".app") {
		return "", fmt.Errorf("%w: bad_bundle_name", ErrDesktopBundleInvalid)
	}
	return bundleDir, nil
}

// DesktopApplyOptions configures OS-specific atomic extraction and swap of a verified
// desktop archive. ExpectedSHA256 (64 lowercase hex) and ExpectedSize (> 0) are required.
type DesktopApplyOptions struct {
	ArchivePath        string // path to verified desktop archive (.zip, .app.tar.gz, .tar.gz)
	TargetPath         string // optional target install dir (Win/Linux), .app bundle (macOS), or binary (Linux)
	TargetIsDir        bool   // Linux hint: treat TargetPath as a directory install target even if not yet present
	ExecPath           string // optional caller-captured InitialExecPath override (e.g. from relaunch.go)
	ExpectedSHA256     string // required 64-lowercase-hex SHA-256 verified on the open archive fd before extraction
	ExpectedSize       int64  // required exact byte size (> 0) verified on the open archive fd before extraction
	JournalPath        string // optional explicit v1 journal path override (default: resolveDesktopJournalPath())
	TargetVersion      string // optional target SemVer being installed (recorded in rollback journal when enabled)
	PrevVersion        string // optional currently installed SemVer (recorded in rollback journal when enabled)
	TargetReleaseFloor string // optional minimum rollback floor SemVer
	AllowBadVersion    bool   // allow retrying a version listed in bad_versions (e.g. manual override / AllowDowngrade)
}

// DesktopApplyResult summarizes an atomically applied desktop update.
type DesktopApplyResult struct {
	TargetPath     string
	RelaunchPath   string
	BackupPaths    []string // any remaining .old.<rand> files (e.g. running Windows exe) for later cleanup
	AppliedFiles   []string
	JournalWarning string
}

func validateDesktopApplyOptions(opts DesktopApplyOptions) error {
	if strings.TrimSpace(opts.ArchivePath) == "" {
		return fmt.Errorf("%w: empty_archive", ErrDesktopArchiveUnsafe)
	}
	return validateDesktopExpectedDigest(opts.ExpectedSize, opts.ExpectedSHA256, true)
}

// ApplyDesktopUpdate atomically extracts and applies a verified desktop archive using the
// current OS's atomic swap strategy, returning the relaunch executable path.
func ApplyDesktopUpdate(opts DesktopApplyOptions) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	return applyDesktopPlatform(opts)
}

// DesktopV2UpdateAndApplyOptions configures the end-to-end §43.3b v2 check, download,
// verification, and OS-specific atomic swap pipeline.
type DesktopV2UpdateAndApplyOptions struct {
	Update DesktopUpdateOptions
	Apply  DesktopApplyOptions
}

// DesktopV2UpdateAndApplyResult combines verified download metadata and atomic apply output.
type DesktopV2UpdateAndApplyResult struct {
	Download *DesktopUpdateResult
	Applied  *DesktopApplyResult
}

// CheckDownloadAndApplyDesktopV2 runs the complete §43.3b schema_version 2 desktop
// auto-update pipeline: verifies release.json + desktop.json RS256 signatures before parse,
// enforces CheckDesktopUpgrade(manifest, InstalledAppVersion), downloads and verifies exact
// size + SHA-256, and atomically extracts and swaps the desktop installation.
func CheckDownloadAndApplyDesktopV2(ctx context.Context, opts DesktopV2UpdateAndApplyOptions) (*DesktopV2UpdateAndApplyResult, error) {
	var applied *DesktopApplyResult
	uopts := opts.Update
	uopts.RequireV2 = true
	userApply := uopts.ApplyFunc
	uopts.ApplyFunc = func(applyCtx context.Context, staged *DesktopUpdateResult) error {
		aopts := opts.Apply
		aopts.ArchivePath = staged.StagedPath
		aopts.ExpectedSHA256 = staged.Artifact.SHA256
		aopts.ExpectedSize = staged.Artifact.Size
		if strings.TrimSpace(aopts.TargetVersion) == "" {
			if v := normalizeJournalVersion(staged.AppVersion); v != "" {
				aopts.TargetVersion = v
			} else if v := normalizeJournalVersion(staged.Version); v != "" {
				aopts.TargetVersion = v
			}
		}
		if strings.TrimSpace(aopts.PrevVersion) == "" {
			if v := normalizeJournalVersion(opts.Update.InstalledAppVersion); v != "" {
				aopts.PrevVersion = v
			} else if v := normalizeJournalVersion(opts.Update.CurrentVersion); v != "" {
				aopts.PrevVersion = v
			}
		}
		if !aopts.AllowBadVersion && opts.Update.AllowDowngrade {
			aopts.AllowBadVersion = true
		}
		res, err := ApplyDesktopUpdate(aopts)
		if err != nil {
			return err
		}
		applied = res
		if userApply != nil {
			return userApply(applyCtx, staged)
		}
		return nil
	}
	dl, err := FetchAndVerifyDesktopUpdate(ctx, uopts)
	if err != nil {
		return nil, err
	}
	return &DesktopV2UpdateAndApplyResult{
		Download: dl,
		Applied:  applied,
	}, nil
}

// CleanupDesktopOldFiles removes leftover "*.old.<hex>" and "*.prev.<16-hex>" move-aside
// backup files or directories inside dir (such as a previously running Windows executable
// after relaunch), refusing symlinks/reparse points and ignoring unrelated files.
// Backup deletion is gated fail-closed on updatejournal.CanCleanupPrev: while a rollback
// journal is pending_verify, rolling_back, or unreadable, backups are left untouched.
func CleanupDesktopOldFiles(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	absDir, err := filepath.Abs(dir)
	if err != nil || isReparseOrSymlink(absDir) {
		return ErrUnsafePath
	}
	checkPathNotRealForTest("desktop dir", absDir)
	entries, err := os.ReadDir(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	candidates := make([]string, 0)
	for _, e := range entries {
		name := e.Name()
		if !desktopOldSuffixRE.MatchString(name) && !desktopPrevSuffixRE.MatchString(name) {
			continue
		}
		candidates = append(candidates, filepath.Join(absDir, name))
	}
	if len(candidates) == 0 {
		return nil
	}
	canClean, jErr := updatejournal.CanCleanupPrev(resolveDesktopJournalPath())
	if jErr != nil {
		return jErr
	}
	if !canClean {
		return nil
	}
	for _, full := range candidates {
		fi, statErr := os.Lstat(full)
		if statErr != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(full) {
			continue
		}
		_ = os.RemoveAll(full)
	}
	return nil
}

func randomHexToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// chooseUniqueBackupToken generates a random 16-hex token whose "<dst>.old.<tok>" path
// does not collide with any existing filesystem entry for any path in targets.
func chooseUniqueBackupToken(targets []string) (string, error) {
	return chooseUniqueBackupTokenWithInfix(targets, ".old.")
}

func chooseUniqueBackupTokenWithInfix(targets []string, infix string) (string, error) {
	for i := 0; i < 16; i++ {
		tok, err := randomHexToken(8)
		if err != nil {
			return "", err
		}
		collision := false
		for _, dst := range targets {
			cand := dst + infix + tok
			if _, statErr := os.Lstat(cand); statErr == nil || !os.IsNotExist(statErr) {
				collision = true
				break
			}
		}
		if !collision {
			return tok, nil
		}
	}
	return "", os.ErrExist
}

func wrapSwapFailure(primaryErr, rollbackErr error) error {
	if rollbackErr != nil {
		return fmt.Errorf("%w: %w; %w: rollback=%v", ErrDesktopSwapFailed, primaryErr, ErrDesktopRollbackFailed, rollbackErr)
	}
	return fmt.Errorf("%w: %w", ErrDesktopSwapFailed, primaryErr)
}

// createPrivateSiblingStageDir creates a brand-new owner-private staging directory directly
// under parentDir (guaranteeing same-filesystem atomic rename) and verifies it via pf.SecureDir.
func createPrivateSiblingStageDir(parentDir, prefix string) (string, error) {
	absParent, err := filepath.Abs(parentDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(absParent) {
		return "", fmt.Errorf("%w: %s", ErrUnsafePath, absParent)
	}
	checkPathNotRealForTest("desktop dir", absParent)
	pfi, err := os.Lstat(absParent)
	if err != nil {
		return "", err
	}
	if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrUnsafePath, absParent)
	}

	for i := 0; i < 16; i++ {
		tok, err := randomHexToken(8)
		if err != nil {
			return "", err
		}
		cand := filepath.Join(absParent, prefix+tok)
		if err := pf.MkdirPrivate(cand); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			// On Windows, ERROR_ALREADY_EXISTS may not always wrap os.ErrExist; check Lstat.
			if _, statErr := os.Lstat(cand); statErr == nil {
				continue
			}
			return "", err
		}
		if err := pf.SecureDir(cand, absParent); err != nil {
			_ = os.RemoveAll(cand)
			return "", err
		}
		return cand, nil
	}
	return "", os.ErrExist
}

func verifyRequiredRegularFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: missing %s", ErrDesktopBundleInvalid, filepath.Base(path))
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(path) || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return fmt.Errorf("%w: invalid %s", ErrDesktopBundleInvalid, filepath.Base(path))
	}
	return nil
}

// applyDesktopWindowsZipCore extracts a verified Windows desktop .zip into an owner-private
// sibling staging dir, verifies expected executables (a4sx-mesh.exe, a4sx.exe, a4sx-ipc-proxy.exe),
// and atomically swaps each entry into targetDir using rename-aside (exe -> exe.old.<rand>,
// staged -> exe) with full rollback on any partial failure.
func applyDesktopWindowsZipCore(opts DesktopApplyOptions, targetDir string) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	parentDir := filepath.Dir(absTarget)
	if isReparseOrSymlink(parentDir) || isReparseOrSymlink(absTarget) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absTarget)
	}
	if fi, statErr := os.Lstat(absTarget); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absTarget)
		}
	} else if os.IsNotExist(statErr) {
		if err := ensurePrivateDir(absTarget); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
		}
	} else {
		return nil, statErr
	}

	archiveFile, archiveSize, err := openAndVerifyDesktopArchive(opts.ArchivePath, opts.ExpectedSize, opts.ExpectedSHA256, true)
	if err != nil {
		return nil, err
	}
	archiveClosed := false
	closeArchive := func() {
		if !archiveClosed {
			archiveClosed = true
			_ = archiveFile.Close()
		}
	}
	defer closeArchive()

	stageDir, err := createPrivateSiblingStageDir(parentDir, ".a4sx-desktop-stage-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	if _, err := ExtractDesktopZipSafeFromReader(archiveFile, archiveSize, stageDir, DesktopExtractOptions{
		AllowIntraRootSymlinks: false,
	}); err != nil {
		return nil, err
	}
	closeArchive()

	requiredWinExes := []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe"}
	for _, exe := range requiredWinExes {
		if err := verifyRequiredRegularFile(filepath.Join(stageDir, exe)); err != nil {
			return nil, err
		}
	}

	topEntries, err := os.ReadDir(stageDir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(topEntries))
	dstPaths := make([]string, 0, len(topEntries))
	for _, e := range topEntries {
		// Self-update safety invariant: ApplyDesktopUpdate never swaps a4sx-recover
		// during routine updates / pending_verify.
		if isRecoverExeName(e.Name()) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	// Pre-validate every destination path BEFORE mutating anything on disk.
	for _, name := range names {
		dst := filepath.Join(absTarget, name)
		if isReparseOrSymlink(dst) {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, dst)
		}
		dstPaths = append(dstPaths, dst)
	}

	journalEnabled, journalWarn, err := prepareApplyJournal(opts.JournalPath)
	if err != nil {
		return nil, err
	}
	backupInfix := desktopBackupInfix(journalEnabled)
	tok, err := chooseUniqueBackupTokenWithInfix(dstPaths, backupInfix)
	if err != nil {
		return nil, err
	}

	var (
		journalArmed bool
		journalPath  string
		targetVer    string
	)
	if journalEnabled {
		journalEntries, jErr := buildDesktopFilesJournalEntries(stageDir, names, dstPaths, "a4sx-mesh.exe", tok)
		if jErr != nil {
			return nil, jErr
		}
		if len(journalEntries) > 0 {
			journalPath = resolveEffectiveJournalPath(opts.JournalPath)
			checkPathNotRealForTest("rollback journal", journalPath)
			prevVer, jErr := wayBackFromHalf(journalPath, absTarget, journalEntries, len(names))
			if jErr != nil {
				return nil, jErr
			}
			if prevVer == "" {
				prevVer = resolveDesktopPrevVersion(opts, absTarget, "")
			}
			targetVer = resolveDesktopTargetVersion(opts, "")
			floorVer := resolveDesktopReleaseFloor(opts.TargetReleaseFloor, prevVer)
			if _, bErr := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
				JournalPath:        journalPath,
				Kind:               updatejournal.KindDesktopFiles,
				InstallDir:         absTarget,
				TargetVersion:      targetVer,
				PrevVersion:        prevVer,
				TargetReleaseFloor: floorVer,
				Files:              journalEntries,
				AllowBadVersion:    opts.AllowBadVersion,
			}); bErr != nil {
				return nil, bErr
			}
			journalArmed = true
		}
	}

	type swapRecord struct {
		staged   string
		dst      string
		old      string
		hadOld   bool
		movedNew bool
	}
	swapped := make([]swapRecord, 0, len(names))

	rollback := func() error {
		var rbErrs []error
		for i := len(swapped) - 1; i >= 0; i-- {
			rec := swapped[i]
			if rec.movedNew {
				if err := desktopRenameFunc(rec.dst, rec.staged); err != nil {
					if remErr := os.RemoveAll(rec.dst); remErr != nil {
						rbErrs = append(rbErrs, err, remErr)
					}
				}
			}
			if rec.hadOld {
				if err := desktopRenameFunc(rec.old, rec.dst); err != nil {
					rbErrs = append(rbErrs, err)
				}
			}
		}
		return errors.Join(rbErrs...)
	}

	abortSwap := func(primaryErr error) (*DesktopApplyResult, error) {
		rbErr := rollback()
		if journalArmed {
			_ = updatejournal.AbortPending(journalPath, targetVer)
		}
		return nil, wrapSwapFailure(primaryErr, rbErr)
	}

	for _, name := range names {
		staged := filepath.Join(stageDir, name)
		dst := filepath.Join(absTarget, name)
		old := dst + backupInfix + tok
		rec := swapRecord{staged: staged, dst: dst, old: old}

		if _, statErr := os.Lstat(dst); statErr == nil {
			if err := desktopRenameFunc(dst, old); err != nil {
				return abortSwap(err)
			}
			rec.hadOld = true
		} else if !os.IsNotExist(statErr) {
			return abortSwap(statErr)
		}

		swapped = append(swapped, rec)
		if err := desktopRenameFunc(staged, dst); err != nil {
			return abortSwap(err)
		}
		swapped[len(swapped)-1].movedNew = true
	}

	var remainingBackups []string
	for _, rec := range swapped {
		if !rec.hadOld {
			continue
		}
		if journalArmed {
			remainingBackups = append(remainingBackups, rec.old)
			continue
		}
		if err := os.RemoveAll(rec.old); err != nil {
			if _, statErr := os.Lstat(rec.old); statErr == nil {
				remainingBackups = append(remainingBackups, rec.old)
			}
		}
	}

	syncDesktopInstallAfterApplyFiles(absTarget, resolveDesktopTargetVersion(opts, ""), names)
	journalWarn = finishApplyJournal(journalArmed, opts.JournalPath, journalWarn, updatejournal.ClearScope{
		InstallDir:   absTarget,
		CoveredFiles: names,
	})

	return &DesktopApplyResult{
		TargetPath:     absTarget,
		RelaunchPath:   filepath.Join(absTarget, "a4sx-mesh.exe"),
		BackupPaths:    remainingBackups,
		AppliedFiles:   names,
		JournalWarning: journalWarn,
	}, nil
}

func fileSHA256HexRegular(path string) (string, error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return "", fmt.Errorf("%w: invalid %s", ErrDesktopBundleInvalid, filepath.Base(path))
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyDarwinBundlePostSwap validates an installed macOS .app bundle in its final location
// after an atomic swap: non-symlink directory, Contents/Info.plist, required regular executable
// binaries, and exact SHA-256 match for Contents/MacOS/a4sx-mesh.
func verifyDarwinBundlePostSwap(bundlePath, expectedMainSHA256 string) error {
	bfi, err := os.Lstat(bundlePath)
	if err != nil || bfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(bundlePath) || !bfi.IsDir() {
		return fmt.Errorf("%w: post_swap_missing_app_dir", ErrDesktopBundleInvalid)
	}
	if err := verifyRequiredRegularFile(filepath.Join(bundlePath, "Contents", "Info.plist")); err != nil {
		return err
	}
	requiredMacBins := []string{DefaultMacExecutable, "a4sx", "a4sx-ipc-proxy"}
	for _, bin := range requiredMacBins {
		p := filepath.Join(bundlePath, "Contents", "MacOS", bin)
		if err := verifyRequiredRegularFile(p); err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			fi, statErr := os.Lstat(p)
			if statErr != nil || fi.Mode().Perm()&0o111 == 0 {
				return fmt.Errorf("%w: non_executable %s", ErrDesktopBundleInvalid, bin)
			}
		}
	}
	if expectedMainSHA256 != "" {
		gotSHA, err := fileSHA256HexRegular(filepath.Join(bundlePath, "Contents", "MacOS", DefaultMacExecutable))
		if err != nil {
			return fmt.Errorf("%w: post_swap_hash %v", ErrDesktopBundleInvalid, err)
		}
		if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(expectedMainSHA256)) != 1 {
			return fmt.Errorf("%w: post_swap_sha256_mismatch", ErrDesktopBundleInvalid)
		}
	}
	return nil
}

// applyDesktopDarwinBundleCore extracts a verified macOS .app.tar.gz into an owner-private
// same-filesystem staging dir beside appPath, verifies Contents/Info.plist and
// Contents/MacOS/{a4sx-mesh,a4sx,a4sx-ipc-proxy}, and performs an atomic same-fs swap via
// renamex_np(..., RENAME_SWAP) on Darwin (verifying the new bundle in place before removing
// the old app, swapping back atomically on post-swap verification failure, and falling back
// unchanged to rename-aside on ENOTSUP/EXDEV/EINVAL).
func applyDesktopDarwinBundleCore(opts DesktopApplyOptions, appPath string) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	absApp, err := filepath.Abs(appPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	base := filepath.Base(absApp)
	if base == "" || base == ".app" || !strings.HasSuffix(base, ".app") {
		return nil, fmt.Errorf("%w: bad_bundle_name", ErrDesktopBundleInvalid)
	}
	parentDir := filepath.Dir(absApp)
	if isReparseOrSymlink(parentDir) || isReparseOrSymlink(absApp) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absApp)
	}
	appExists := false
	if fi, statErr := os.Lstat(absApp); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absApp)
		}
		appExists = true
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}

	archiveFile, _, err := openAndVerifyDesktopArchive(opts.ArchivePath, opts.ExpectedSize, opts.ExpectedSHA256, true)
	if err != nil {
		return nil, err
	}
	archiveClosed := false
	closeArchive := func() {
		if !archiveClosed {
			archiveClosed = true
			_ = archiveFile.Close()
		}
	}
	defer closeArchive()

	stageDir, err := createPrivateSiblingStageDir(parentDir, ".a4sx-desktop-stage-")
	if err != nil {
		return nil, err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = desktopRemoveStageDirFunc(stageDir)
		}
	}()

	extracted, err := ExtractDesktopTarGzSafeFromReader(archiveFile, stageDir, DesktopExtractOptions{
		AllowIntraRootSymlinks: true,
		SymlinkRootPrefix:      DefaultMacAppDirName,
	})
	if err != nil {
		return nil, err
	}
	closeArchive()

	stagedBundle := filepath.Join(stageDir, DefaultMacAppDirName)
	bfi, err := os.Lstat(stagedBundle)
	if err != nil || bfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(stagedBundle) || !bfi.IsDir() {
		return nil, fmt.Errorf("%w: missing_app_dir", ErrDesktopBundleInvalid)
	}

	if err := verifyRequiredRegularFile(filepath.Join(stagedBundle, "Contents", "Info.plist")); err != nil {
		return nil, err
	}
	requiredMacBins := []string{DefaultMacExecutable, "a4sx", "a4sx-ipc-proxy"}
	for _, bin := range requiredMacBins {
		p := filepath.Join(stagedBundle, "Contents", "MacOS", bin)
		if err := verifyRequiredRegularFile(p); err != nil {
			return nil, err
		}
		if err := setExeMode(p); err != nil {
			return nil, err
		}
	}

	expectedMainSHA, err := fileSHA256HexRegular(filepath.Join(stagedBundle, "Contents", "MacOS", DefaultMacExecutable))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDesktopBundleInvalid, err)
	}

	var (
		remainingBackups []string
		journalArmed     bool
	)
	journalEnabled, journalWarn, err := prepareApplyJournal(opts.JournalPath)
	if err != nil {
		return nil, err
	}
	if appExists {
		var (
			journalPath    string
			targetVer      string
			prevBundlePath string
		)
		if journalEnabled {
			tok, tErr := chooseUniqueBackupTokenWithInfix([]string{absApp}, ".prev.")
			if tErr != nil {
				return nil, tErr
			}
			prevBundleName := base + ".prev." + tok
			prevBundlePath = filepath.Join(parentDir, prevBundleName)
			priority := []string{
				"Contents/MacOS/" + DefaultMacExecutable,
				"Contents/MacOS/a4sx",
				"Contents/MacOS/a4sx-ipc-proxy",
				"Contents/MacOS/a4sx-watchdog",
				"Contents/Info.plist",
			}
			journalEntries, jErr := buildDesktopBundleJournalEntries(absApp, stagedBundle, priority, []string{"Contents/MacOS"})
			if jErr != nil {
				return nil, jErr
			}
			if len(journalEntries) > 0 {
				journalPath = resolveEffectiveJournalPath(opts.JournalPath)
				checkPathNotRealForTest("rollback journal", journalPath)
				prevVer := resolveDesktopPrevVersion(opts, parentDir, absApp)
				targetVer = resolveDesktopTargetVersion(opts, stagedBundle)
				floorVer := resolveDesktopReleaseFloor(opts.TargetReleaseFloor, prevVer)
				if _, bErr := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
					JournalPath:        journalPath,
					Kind:               updatejournal.KindDesktopBundle,
					InstallDir:         parentDir,
					TargetVersion:      targetVer,
					PrevVersion:        prevVer,
					TargetReleaseFloor: floorVer,
					TargetBundle:       base,
					PrevBundle:         prevBundleName,
					Files:              journalEntries,
					AllowBadVersion:    opts.AllowBadVersion,
				}); bErr != nil {
					return nil, bErr
				}
				journalArmed = true
			}
		}

		swapErr := desktopDarwinSwapFunc(stagedBundle, absApp)
		if swapErr == nil {
			// Atomic RENAME_SWAP succeeded: NEW app is now at absApp and OLD app is at
			// stagedBundle inside stageDir. Verify the new bundle in place FIRST before
			// moving/removing the old app / staging dir.
			if verifyErr := desktopDarwinVerifyBundleFunc(absApp, expectedMainSHA); verifyErr != nil {
				rbErr := desktopDarwinSwapFunc(stagedBundle, absApp)
				if rbErr != nil {
					// Preserve stageDir (still holding the original old app) if rollback fails.
					cleanupStage = false
				}
				if journalArmed {
					_ = updatejournal.AbortPending(journalPath, targetVer)
				}
				return nil, wrapSwapFailure(verifyErr, rbErr)
			}
			if journalArmed {
				// Retain the swapped-out old bundle at the exact PrevBundle recorded in JournalV2.
				if moveErr := desktopRenameFunc(stagedBundle, prevBundlePath); moveErr != nil {
					rbErr := desktopDarwinSwapFunc(stagedBundle, absApp)
					if rbErr != nil {
						cleanupStage = false
					}
					_ = updatejournal.AbortPending(journalPath, targetVer)
					return nil, wrapSwapFailure(moveErr, rbErr)
				}
				remainingBackups = append(remainingBackups, prevBundlePath)
			}
			// Only remove stageDir after post-swap verification (and PrevBundle retention) succeeds.
			// Failure to remove stageDir is non-fatal; startup recovery cleans leftover stage dirs.
			cleanupStage = false
			_ = desktopRemoveStageDirFunc(stageDir)
		} else if isDarwinAtomicSwapFallbackErr(swapErr) {
			oldApp := prevBundlePath
			if !journalArmed {
				tok, err := chooseUniqueBackupToken([]string{absApp})
				if err != nil {
					return nil, err
				}
				oldApp = absApp + ".old." + tok
			}
			if err := desktopRenameFunc(absApp, oldApp); err != nil {
				if journalArmed {
					_ = updatejournal.AbortPending(journalPath, targetVer)
				}
				return nil, wrapSwapFailure(err, nil)
			}
			if err := desktopRenameFunc(stagedBundle, absApp); err != nil {
				rbErr := desktopRenameFunc(oldApp, absApp)
				if journalArmed {
					_ = updatejournal.AbortPending(journalPath, targetVer)
				}
				return nil, wrapSwapFailure(err, rbErr)
			}
			if journalArmed {
				remainingBackups = append(remainingBackups, oldApp)
			} else {
				_ = os.RemoveAll(oldApp)
			}
		} else {
			if journalArmed {
				_ = updatejournal.AbortPending(journalPath, targetVer)
			}
			return nil, wrapSwapFailure(swapErr, nil)
		}
	} else {
		if err := desktopRenameFunc(stagedBundle, absApp); err != nil {
			return nil, wrapSwapFailure(err, nil)
		}
	}

	journalWarn = finishApplyJournal(journalArmed, opts.JournalPath, journalWarn, updatejournal.ClearScope{
		InstallDir:      absApp,
		AllFilesCovered: true,
	})

	return &DesktopApplyResult{
		TargetPath:     absApp,
		RelaunchPath:   filepath.Join(absApp, "Contents", "MacOS", DefaultMacExecutable),
		BackupPaths:    remainingBackups,
		AppliedFiles:   extracted,
		JournalWarning: journalWarn,
	}, nil
}

// applyDesktopLinuxTarGzCore extracts a verified Linux desktop .tar.gz into an owner-private
// same-filesystem staging dir, verifies the target binary, and atomically swaps over targetPath
// (directory mode or binary/sibling-files mode) with full rollback on error.
func applyDesktopLinuxTarGzCore(opts DesktopApplyOptions, targetPath string) (*DesktopApplyResult, error) {
	if err := validateDesktopApplyOptions(opts); err != nil {
		return nil, err
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(absTarget) || isReparseOrSymlink(filepath.Dir(absTarget)) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absTarget)
	}

	isDirTarget := opts.TargetIsDir
	targetExists := false
	if fi, statErr := os.Lstat(absTarget); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absTarget)
		}
		targetExists = true
		if fi.IsDir() {
			isDirTarget = true
		} else if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absTarget)
		}
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}

	archiveFile, _, err := openAndVerifyDesktopArchive(opts.ArchivePath, opts.ExpectedSize, opts.ExpectedSHA256, true)
	if err != nil {
		return nil, err
	}
	archiveClosed := false
	closeArchive := func() {
		if !archiveClosed {
			archiveClosed = true
			_ = archiveFile.Close()
		}
	}
	defer closeArchive()

	parentDir := filepath.Dir(absTarget)
	stageDir, err := createPrivateSiblingStageDir(parentDir, ".a4sx-desktop-stage-")
	if err != nil {
		return nil, err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	extracted, err := ExtractDesktopTarGzSafeFromReader(archiveFile, stageDir, DesktopExtractOptions{
		AllowIntraRootSymlinks: true,
	})
	if err != nil {
		return nil, err
	}
	closeArchive()

	mainBinName := TrayExeName()
	if runtime.GOOS == "windows" {
		mainBinName = "a4sx-mesh"
	}
	stagedMain := filepath.Join(stageDir, mainBinName)
	if err := verifyRequiredRegularFile(stagedMain); err != nil {
		return nil, err
	}
	if err := setExeMode(stagedMain); err != nil {
		return nil, err
	}
	for _, optBin := range []string{"a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"} {
		p := filepath.Join(stageDir, optBin)
		if fi, statErr := os.Lstat(p); statErr == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
			if err := setExeMode(p); err != nil {
				return nil, err
			}
		}
	}

	if isDirTarget {
		var (
			remainingBackups []string
			journalArmed     bool
		)
		journalEnabled, journalWarn, err := prepareApplyJournal(opts.JournalPath)
		if err != nil {
			return nil, err
		}
		if targetExists {
			backupInfix := desktopBackupInfix(journalEnabled)
			tok, err := chooseUniqueBackupTokenWithInfix([]string{absTarget}, backupInfix)
			if err != nil {
				return nil, err
			}
			oldDir := absTarget + backupInfix + tok
			var (
				journalPath string
				targetVer   string
			)
			if journalEnabled {
				priority := []string{mainBinName, "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"}
				journalEntries, jErr := buildDesktopBundleJournalEntries(absTarget, stageDir, priority, []string{""})
				if jErr != nil {
					return nil, jErr
				}
				if len(journalEntries) > 0 {
					journalPath = resolveEffectiveJournalPath(opts.JournalPath)
					checkPathNotRealForTest("rollback journal", journalPath)
					prevVer := resolveDesktopPrevVersion(opts, absTarget, "")
					targetVer = resolveDesktopTargetVersion(opts, "")
					floorVer := resolveDesktopReleaseFloor(opts.TargetReleaseFloor, prevVer)
					if _, bErr := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
						JournalPath:        journalPath,
						Kind:               updatejournal.KindDesktopBundle,
						InstallDir:         parentDir,
						TargetVersion:      targetVer,
						PrevVersion:        prevVer,
						TargetReleaseFloor: floorVer,
						TargetBundle:       filepath.Base(absTarget),
						PrevBundle:         filepath.Base(oldDir),
						Files:              journalEntries,
						AllowBadVersion:    opts.AllowBadVersion,
					}); bErr != nil {
						return nil, bErr
					}
					journalArmed = true
				}
			}
			if err := desktopRenameFunc(absTarget, oldDir); err != nil {
				if journalArmed {
					_ = updatejournal.AbortPending(journalPath, targetVer)
				}
				return nil, wrapSwapFailure(err, nil)
			}
			if err := desktopRenameFunc(stageDir, absTarget); err != nil {
				rbErr := desktopRenameFunc(oldDir, absTarget)
				if journalArmed {
					_ = updatejournal.AbortPending(journalPath, targetVer)
				}
				return nil, wrapSwapFailure(err, rbErr)
			}
			cleanupStage = false
			if journalArmed {
				remainingBackups = append(remainingBackups, oldDir)
			} else {
				_ = os.RemoveAll(oldDir)
			}
		} else {
			if err := desktopRenameFunc(stageDir, absTarget); err != nil {
				return nil, wrapSwapFailure(err, nil)
			}
			cleanupStage = false
		}
		syncDesktopInstallAfterApplyFiles(absTarget, resolveDesktopTargetVersion(opts, ""), extracted)
		journalWarn = finishApplyJournal(journalArmed, opts.JournalPath, journalWarn, updatejournal.ClearScope{
			InstallDir:      absTarget,
			AllFilesCovered: true,
		})
		return &DesktopApplyResult{
			TargetPath:     absTarget,
			RelaunchPath:   filepath.Join(absTarget, mainBinName),
			BackupPaths:    remainingBackups,
			AppliedFiles:   extracted,
			JournalWarning: journalWarn,
		}, nil
	}

	// File/binary target mode: atomically replace absTarget (and any sibling files in archive)
	// in parentDir with hardlink/copy or move-aside backup + rollback on partial failure.
	topEntries, err := os.ReadDir(stageDir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(topEntries))
	for _, e := range topEntries {
		// Self-update safety invariant: ApplyDesktopUpdate never swaps a4sx-recover
		// during routine updates / pending_verify.
		if isRecoverExeName(e.Name()) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	dstPaths := make([]string, 0, len(names))
	for _, name := range names {
		dst := filepath.Join(parentDir, name)
		if name == mainBinName {
			dst = absTarget
		}
		if isReparseOrSymlink(dst) {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, dst)
		}
		dstPaths = append(dstPaths, dst)
	}

	journalEnabled, journalWarn, err := prepareApplyJournal(opts.JournalPath)
	if err != nil {
		return nil, err
	}
	backupInfix := desktopBackupInfix(journalEnabled)
	tok, err := chooseUniqueBackupTokenWithInfix(dstPaths, backupInfix)
	if err != nil {
		return nil, err
	}

	var (
		journalArmed bool
		journalPath  string
		targetVer    string
	)
	if journalEnabled {
		journalEntries, jErr := buildDesktopFilesJournalEntries(stageDir, names, dstPaths, filepath.Base(absTarget), tok)
		if jErr != nil {
			return nil, jErr
		}
		if len(journalEntries) > 0 {
			journalPath = resolveEffectiveJournalPath(opts.JournalPath)
			checkPathNotRealForTest("rollback journal", journalPath)
			prevVer, jErr := wayBackFromHalf(journalPath, parentDir, journalEntries, len(names))
			if jErr != nil {
				return nil, jErr
			}
			if prevVer == "" {
				prevVer = resolveDesktopPrevVersion(opts, parentDir, "")
			}
			targetVer = resolveDesktopTargetVersion(opts, "")
			floorVer := resolveDesktopReleaseFloor(opts.TargetReleaseFloor, prevVer)
			if _, bErr := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
				JournalPath:        journalPath,
				Kind:               updatejournal.KindDesktopFiles,
				InstallDir:         parentDir,
				TargetVersion:      targetVer,
				PrevVersion:        prevVer,
				TargetReleaseFloor: floorVer,
				Files:              journalEntries,
				AllowBadVersion:    opts.AllowBadVersion,
			}); bErr != nil {
				return nil, bErr
			}
			journalArmed = true
		}
	}

	type fileSwap struct {
		staged   string
		dst      string
		backup   string
		hadOld   bool
		movedOld bool
		replaced bool
	}
	swaps := make([]fileSwap, 0, len(names))
	for i, name := range names {
		dst := dstPaths[i]
		swaps = append(swaps, fileSwap{
			staged: filepath.Join(stageDir, name),
			dst:    dst,
			backup: dst + backupInfix + tok,
		})
	}

	rollback := func() error {
		var rbErrs []error
		for i := len(swaps) - 1; i >= 0; i-- {
			s := swaps[i]
			if s.replaced {
				if s.hadOld {
					if s.movedOld {
						if err := desktopRenameFunc(s.dst, s.staged); err != nil {
							if remErr := os.RemoveAll(s.dst); remErr != nil {
								rbErrs = append(rbErrs, err, remErr)
							}
						}
					}
					if err := desktopRenameFunc(s.backup, s.dst); err != nil {
						rbErrs = append(rbErrs, err)
					}
				} else {
					if err := os.RemoveAll(s.dst); err != nil {
						rbErrs = append(rbErrs, err)
					}
				}
			} else if s.movedOld {
				// Original target was moved aside to s.backup and replacement never succeeded:
				// MUST restore s.backup -> s.dst (never delete s.backup).
				if err := desktopRenameFunc(s.backup, s.dst); err != nil {
					rbErrs = append(rbErrs, err)
				}
			} else if s.hadOld {
				// Original target is still intact at s.dst; remove only the extra backup copy/link.
				if err := os.RemoveAll(s.backup); err != nil {
					rbErrs = append(rbErrs, err)
				}
			}
		}
		return errors.Join(rbErrs...)
	}

	abortSwap := func(primaryErr error) (*DesktopApplyResult, error) {
		rbErr := rollback()
		if journalArmed {
			_ = updatejournal.AbortPending(journalPath, targetVer)
		}
		return nil, wrapSwapFailure(primaryErr, rbErr)
	}

	for i := range swaps {
		s := &swaps[i]
		if fi, statErr := os.Lstat(s.dst); statErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(s.dst) {
				rbErr := rollback()
				if journalArmed {
					_ = updatejournal.AbortPending(journalPath, targetVer)
				}
				if rbErr != nil {
					return nil, fmt.Errorf("%w: %s; %w: rollback=%v", ErrUnsafePath, s.dst, ErrDesktopRollbackFailed, rbErr)
				}
				return nil, fmt.Errorf("%w: %s", ErrUnsafePath, s.dst)
			}
			if fi.IsDir() || runtime.GOOS == "windows" {
				if err := desktopRenameFunc(s.dst, s.backup); err != nil {
					return abortSwap(err)
				}
				s.movedOld = true
			} else {
				if err := backupRegularFile(s.dst, s.backup, fi.Mode().Perm()); err != nil {
					return abortSwap(err)
				}
			}
			s.hadOld = true
		} else if !os.IsNotExist(statErr) {
			return abortSwap(statErr)
		}

		if err := desktopRenameFunc(s.staged, s.dst); err != nil {
			return abortSwap(err)
		}
		s.replaced = true
	}

	var remainingBackups []string
	for _, s := range swaps {
		if !s.hadOld {
			continue
		}
		if journalArmed {
			remainingBackups = append(remainingBackups, s.backup)
			continue
		}
		_ = os.RemoveAll(s.backup)
	}

	syncDesktopInstallAfterApplyFiles(parentDir, resolveDesktopTargetVersion(opts, ""), names)
	journalWarn = finishApplyJournal(journalArmed, opts.JournalPath, journalWarn, updatejournal.ClearScope{
		InstallDir:   parentDir,
		CoveredFiles: names,
	})

	return &DesktopApplyResult{
		TargetPath:     absTarget,
		RelaunchPath:   absTarget,
		BackupPaths:    remainingBackups,
		AppliedFiles:   names,
		JournalWarning: journalWarn,
	}, nil
}

func backupRegularFile(src, backup string, perm os.FileMode) (retErr error) {
	if err := os.Link(src, backup); err == nil {
		return nil
	}
	in, err := pf.OpenRegularRead(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if perm == 0 {
		perm = 0o755
	}
	out, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = out.Close()
		}
		if retErr != nil {
			_ = os.Remove(backup)
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	closed = true
	return out.Close()
}
