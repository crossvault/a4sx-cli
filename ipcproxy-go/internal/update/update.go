package update

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// MaxBinaryBytes caps downloaded binary payloads (256 MiB, matching release.MaxArtifactBytes).
	MaxBinaryBytes = release.MaxArtifactBytes

	// DefaultHTTPTimeout is the default timeout for small metadata fetches (version, manifests, sigs).
	DefaultHTTPTimeout = 30 * time.Second

	// DefaultBinaryDownloadTimeout is the per-request deadline for large binary downloads (10 min, matching Python).
	DefaultBinaryDownloadTimeout = 10 * time.Minute

	// VersionPath resolves the current release version before fetching versioned manifests.
	VersionPath = "/cli/version"

	// MaxVersionBytes bounds the /cli/version JSON response body (matches Python UPDATE_NOTICE_BODY_MAX).
	MaxVersionBytes = 512
)

var (
	ErrInsecureURL     = errors.New("insecure_url")
	ErrInvalidBaseURL  = errors.New("invalid_base_url")
	ErrRedirectRefused = errors.New("redirect_refused")
	ErrUpdateLocked    = errors.New("update_locked")
	ErrUnsafePath      = errors.New("unsafe_path")
	ErrHTTPStatus      = errors.New("http_status")
	ErrBinaryTooLarge  = errors.New("binary_too_large")
	ErrSelfCheckFailed = errors.New("self_check_failed")
)

// Options configures a verified atomic binary self-update.
type Options struct {
	BaseURL             string
	ExePath             string
	CurrentVersion      string
	TargetVersion       string
	AllowDowngrade      bool
	AllowInsecureHTTP   bool // honored only when built with -tags a4sx_testkeys
	TrustKeys           []release.TrustKey
	GOOS                string
	GOARCH              string
	HTTPClient          *http.Client
	SelfCheck           SelfCheckFunc
	SelfCheckTimeout    time.Duration
	QueryWatchdogSHA256 WatchdogSHA256QueryFunc
	UserAgent           string
	AgyHomeDir          string       // optional override for user home when refreshing Antigravity hooks.json
	AgyPluginRoot       string       // optional override for Antigravity plugin dir (tests)
	BeforeStart         func() error // asked before anything is locked, fetched or changed; an error stops the update
	JournalPath         string       // optional override for update-state.json path (tests)
	Automatic           bool         // false (manual a4sx update) sets AllowBadVersion=true; true enforces bad_versions
}

// Result describes a completed verified self-update.
type Result struct {
	Version            string
	ExePath            string
	PrevPath           string
	Artifact           release.BinaryArtifact
	Manifest           *release.ReleaseManifest
	Binaries           *release.BinariesManifest
	AgyGuardNoticeFile string
	AgyGuardNoticeKind string
	JournalWarning     string
}

// ValidateBaseURL enforces HTTPS-only update URLs in production builds.
func ValidateBaseURL(raw string, allowInsecure bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInvalidBaseURL
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, ErrInvalidBaseURL
		}
	}
	cleaned := strings.TrimRight(trimmed, "/")
	if strings.ContainsAny(cleaned, "?#") {
		return nil, ErrInvalidBaseURL
	}
	u, err := url.Parse(cleaned)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, ErrInvalidBaseURL
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if allowInsecure && allowInsecureHTTPBuild {
			return u, nil
		}
		return nil, ErrInsecureURL
	default:
		return nil, ErrInsecureURL
	}
}

// Run executes the full verified atomic self-update workflow:
//  1. Enforce HTTPS-only base URL.
//  2. Validate install directory and target executable (refusing symlinks/reparse points).
//  3. Acquire exclusive update.lock in installDir.
//  4. Fetch and verify release.json + .sig BEFORE JSON parsing.
//  5. Enforce ReleaseFloor and downgrade policy BEFORE downloading binaries.
//  6. Fetch and verify binaries.json + .sig bound to sha256(release.json) and version.
//  7. Download target binary, verify exact size and SHA-256 into a private temp file.
//  8. Atomically rename-aside replace, run clean-env self-check, rollback on failure.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	// No Go binary archive is served yet on any platform
	// (windows, linux, darwin), and binaries.json cannot yet declare impl:go. Refuse ALL
	// platforms up front BEFORE acquiring the lock, cleaning .part, or making any HTTP call,
	// unless allowUnservedForTest is enabled by a white-box unit test in package update.
	if !allowUnservedForTest || goos == "windows" {
		return nil, ErrPlatformNotServed
	}
	if opts.BeforeStart != nil {
		if err := opts.BeforeStart(); err != nil {
			return nil, err
		}
	}

	base, err := ValidateBaseURL(opts.BaseURL, opts.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	lockDir, currentLink, realExe, err := resolveInstallLayout(opts.ExePath)
	if err != nil {
		return nil, err
	}
	origRealExe := realExe

	lock, err := AcquireLock(lockDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Release() }()
	cleanupStalePartDirs(lockDir, filepath.Base(realExe))

	// Early version gate if the caller pinned a specific target version.
	if opts.TargetVersion != "" {
		if err := release.CheckVersionPolicy(opts.CurrentVersion, opts.TargetVersion, opts.AllowDowngrade); err != nil {
			return nil, err
		}
	}

	// Always copy the HTTP client and refuse ALL redirects (spec §43.3a, Python UPDATE_TEXT_REDIRECT).
	// Also clear whole-request Client.Timeout on the clone so per-request context deadlines govern
	// metadata (30s) vs large binary downloads (10m) independently.
	var client http.Client
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
	}
	client.Timeout = 0
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// Resolve target version from /cli/version JSON ({"cli":"X.Y.Z"}) when not explicitly pinned,
	// matching the server and Python's _update_resolve so every subsequent
	// manifest fetch uses /cli/<v>/... and cannot straddle a release rollover.
	resolvedVersion := opts.TargetVersion
	if resolvedVersion == "" {
		verRaw, err := fetchBoundedWithTimeout(ctx, &client, DefaultHTTPTimeout, base.String()+VersionPath, opts.UserAgent, MaxVersionBytes)
		if err != nil {
			return nil, err
		}
		v, err := parseVersionResponse(verRaw)
		if err != nil {
			return nil, err
		}
		resolvedVersion = v
		if err := release.CheckVersionPolicy(opts.CurrentVersion, resolvedVersion, opts.AllowDowngrade); err != nil {
			return nil, err
		}
	}

	prefix := "/cli/" + resolvedVersion
	relPath := prefix + "/release.json"
	relSigPath := prefix + "/release.json.sig"
	binPath := prefix + "/binaries.json"
	binSigPath := prefix + "/binaries.json.sig"

	// Step 1: Fetch & verify release.json + .sig BEFORE parsing JSON.
	relRaw, err := fetchBoundedWithTimeout(ctx, &client, DefaultHTTPTimeout, base.String()+relPath, opts.UserAgent, release.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	relSig, err := fetchBoundedWithTimeout(ctx, &client, DefaultHTTPTimeout, base.String()+relSigPath, opts.UserAgent, release.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	relManifest, err := verifyReleaseFunc(relRaw, relSig, opts.TrustKeys)
	if err != nil {
		return nil, err
	}
	if relManifest.Version != resolvedVersion {
		return nil, fmt.Errorf("%w: %s != %s", release.ErrVersionMismatch, relManifest.Version, resolvedVersion)
	}

	// Step 2: Downgrade & ReleaseFloor checks BEFORE downloading binaries.json or any binary.
	if err := release.CheckVersionPolicy(opts.CurrentVersion, relManifest.Version, opts.AllowDowngrade); err != nil {
		return nil, err
	}
	if opts.Automatic {
		journalPath := resolveEffectiveCLIJournalPath(opts.JournalPath)
		if rollbackJournalEnabledForPath(journalPath) {
			if bad, bErr := updatejournal.IsBadVersion(journalPath, relManifest.Version); bErr == nil && bad {
				return nil, fmt.Errorf("%w: %s", updatejournal.ErrBadVersion, relManifest.Version)
			}
		}
	}

	// Step 3: Fetch & verify binaries.json + .sig bound to verified release.json.
	binRaw, err := fetchBoundedWithTimeout(ctx, &client, DefaultHTTPTimeout, base.String()+binPath, opts.UserAgent, release.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	binSig, err := fetchBoundedWithTimeout(ctx, &client, DefaultHTTPTimeout, base.String()+binSigPath, opts.UserAgent, release.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	binManifest, err := verifyBinariesFunc(binRaw, binSig, relRaw, relManifest.Version, opts.TrustKeys)
	if err != nil {
		return nil, err
	}

	art, err := binManifest.Artifact(goos, goarch)
	if err != nil {
		return nil, err
	}
	if art.Size < 1 || art.Size > MaxBinaryBytes {
		return nil, fmt.Errorf("%w: %d", ErrBinaryTooLarge, art.Size)
	}
	wantPrefix := "/cli/" + relManifest.Version + "/"
	if !strings.HasPrefix(art.URLPath, wantPrefix) || strings.Contains(art.URLPath, "..") || strings.Contains(art.URLPath, "://") {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, art.URLPath)
	}

	// Step 4: Stream archive from validated same-origin art.URLPath into a private temp file
	// with streaming deadline and exact signed art.Size cap, verifying exact size + SHA-256
	// BEFORE opening gzip/tar (B-5: O(1) RAM instead of buffering up to 256 MiB in memory).
	// Keep the open *os.File handle across pass 1 (validate) and pass 2 (unpack) so the
	// file cannot be swapped between download, validation, and extraction.
	if !strings.HasSuffix(art.URLPath, ".tar.gz") {
		return nil, ErrPlatformNotServed
	}
	artURL := base.String() + art.URLPath
	af, gotSize, gotSHA, err := fetchToPrivateFileWithTimeout(ctx, &client, DefaultBinaryDownloadTimeout, artURL, opts.UserAgent, art.Size, lockDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		name := af.Name()
		_ = af.Close()
		_ = os.Remove(name)
	}()
	if gotSize != art.Size || subtle.ConstantTimeCompare([]byte(gotSHA), []byte(art.SHA256)) != 1 {
		return nil, release.ErrArtifactMismatch
	}

	// Step 5: Strictly validate (pass 1) & stream-unpack (pass 2) verified .tar.gz archive
	// from the SAME open fd into a private .part dir, re-verifying exact size + SHA-256
	// during pass 2 before promoting any staged binary.
	exeName := filepath.Base(realExe)
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	members, buildID, err := validateTarGzStream(af, exeName)
	if err != nil {
		return nil, err
	}

	shortSHA := art.SHA256
	if len(shortSHA) > 8 {
		shortSHA = shortSHA[:8]
	}
	stageName := fmt.Sprintf("%s-%s.part", relManifest.Version, shortSHA)
	stageDir := filepath.Join(lockDir, stageName)
	_ = os.RemoveAll(stageDir)
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		return nil, err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := unpackTarGzReaderIntoDir(af, stageDir, members, art.Size, art.SHA256); err != nil {
		return nil, err
	}

	stagedExe := filepath.Join(stageDir, exeName)
	if err := prepareExecutable(stagedExe); err != nil {
		return nil, err
	}

	// Step 6: Run clean-env self-check (verifying expected version AND `impl:go` marker)
	// on the staged binary BEFORE flipping any live symlink or replacing the live exe!
	selfCheck := opts.SelfCheck
	if selfCheck == nil {
		expectedVer := relManifest.Version
		selfCheck = func(cctx context.Context, path string) error {
			return DefaultSelfCheckVersion(cctx, path, expectedVer)
		}
	}
	timeout := opts.SelfCheckTimeout
	if timeout <= 0 {
		timeout = DefaultSelfCheckTimeout
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, timeout)
	checkErr := selfCheck(checkCtx, stagedExe)
	checkCancel()
	if checkErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrSelfCheckFailed, checkErr)
	}

	// Step 7: Flip live state atomically.
	// If the verified archive contains a4sx-watchdog[.exe], verify its SHA-256
	// against the build-time SHA-256 embedded in the verified staged a4sx binary
	// BEFORE touching any live files. On mismatch, install nothing and keep the
	// old pair intact.
	queryWatchdogSHA := opts.QueryWatchdogSHA256
	if queryWatchdogSHA == nil {
		queryWatchdogSHA = DefaultQueryWatchdogSHA256
	}
	verifyStagedWatchdog := func(stagedWatchdog string) error {
		wdCtx, wdCancel := context.WithTimeout(ctx, timeout)
		expectedWDSHA, qerr := queryWatchdogSHA(wdCtx, stagedExe)
		wdCancel()
		if qerr != nil {
			return fmt.Errorf("%w: %v", ErrSelfCheckFailed, qerr)
		}
		if err := verifyFileSHA256(stagedWatchdog, expectedWDSHA); err != nil {
			return fmt.Errorf("%w: %v", ErrSelfCheckFailed, err)
		}
		return prepareExecutable(stagedWatchdog)
	}

	var prevPath string
	// Before the first file is touched: a damaged journal is set aside (without the switch only after the update); one of a newer a4sx is left alone, and then
	// this update can't be taken back; one that another program holds stops the update when it is needed.
	journalPath := resolveEffectiveCLIJournalPath(opts.JournalPath)
	journalOn := rollbackJournalEnabledForPath(journalPath)
	getReady := updatejournal.Check
	if journalOn {
		getReady = updatejournal.Prepare
	}
	journalWarn, err := getReady(journalPath)
	if err != nil {
		if journalOn {
			return nil, err
		}
		journalWarn = updatejournal.WarningFor(err)
	}
	closeJournal := func(cliFiles []string) {
		journalWarn = updatejournal.Finish(journalPath, journalWarn, updatejournal.ClearScope{
			InstallDir:   lockDir,
			CoveredFiles: cliFiles,
		})
	}
	if currentLink != "" {
		// Python / install.sh `current` symlink layout:
		// rename <app>/<ver>-<shortsha>.part -> <app>/<ver>-<shortsha> (or buildID),
		// then atomically swap <app>/current via temp symlink + os.Rename.
		stagedWatchdog := filepath.Join(stageDir, watchdogNameForExe(exeName))
		if _, wdErr := os.Lstat(stagedWatchdog); wdErr == nil {
			if err := verifyStagedWatchdog(stagedWatchdog); err != nil {
				return nil, err
			}
		}
		prevTarget, _ := os.Readlink(currentLink)
		if prevTarget != "" {
			prevPath = filepath.Join(lockDir, prevTarget)
		}
		destName := buildID
		if destName == "" {
			destName = fmt.Sprintf("%s-%s", relManifest.Version, shortSHA)
		}
		destDir := filepath.Join(lockDir, destName)
		oldAside := ""
		if _, statErr := os.Lstat(destDir); statErr == nil {
			var rbuf [4]byte
			_, _ = rand.Read(rbuf[:])
			oldAside = filepath.Join(lockDir, ".old."+destName+"."+hex.EncodeToString(rbuf[:]))
			if err := os.Rename(destDir, oldAside); err != nil {
				return nil, err
			}
		}
		restoreOld := func() {
			if oldAside != "" {
				_ = os.RemoveAll(destDir)
				_ = os.Rename(oldAside, destDir)
			}
		}
		if err := os.Rename(stageDir, destDir); err != nil {
			restoreOld()
			return nil, err
		}
		cleanupStage = false
		cleanupDest := func() {
			if oldAside != "" {
				restoreOld()
				return
			}
			_ = os.RemoveAll(destDir)
		}

		var sbuf [6]byte
		_, _ = rand.Read(sbuf[:])
		tmpLink := filepath.Join(lockDir, ".current."+hex.EncodeToString(sbuf[:]))
		if err := os.Symlink(destName, tmpLink); err != nil {
			cleanupDest()
			return nil, err
		}
		if err := os.Rename(tmpLink, currentLink); err != nil {
			_ = os.Remove(tmpLink)
			cleanupDest()
			return nil, err
		}
		if oldAside != "" {
			removeUnused([]string{oldAside}, exeName) // the same build again: a running a4sx may still use it
		}
		realExe = filepath.Join(currentLink, exeName)
		if !journalOn {
			cliFiles := []string{exeName}
			if _, stErr := os.Lstat(filepath.Join(destDir, watchdogNameForExe(exeName))); stErr == nil {
				cliFiles = append(cliFiles, watchdogNameForExe(exeName))
			}
			closeJournal(cliFiles)
		}
	} else {
		// Direct layout (<installDir>/a4sx): move contents folder beside exe, replace NOTICE,
		// atomically swap sibling a4sx-watchdog[.exe] when present (or refuse stale mismatch),
		// and atomically swap exe using ReplaceAndVerify (which has already passed selfCheck above,
		// so run selfCheck once more on the live path for rollback safety).
		watchdogName := watchdogNameForExe(exeName)
		stagedWatchdog := filepath.Join(stageDir, watchdogName)
		liveWatchdog := filepath.Join(lockDir, watchdogName)
		_, stagedWDErr := os.Lstat(stagedWatchdog)
		hasStagedWD := stagedWDErr == nil
		_, liveWDErr := os.Lstat(liveWatchdog)
		hasLiveWD := liveWDErr == nil

		if hasStagedWD {
			if err := verifyStagedWatchdog(stagedWatchdog); err != nil {
				return nil, err
			}
		}

		journalArmed := journalOn && updatejournal.Usable(journalWarn)
		var exePrevPath, wdPrevPath string
		if journalArmed {
			jEntries, jErr := buildCLIJournalEntries(
				lockDir, exeName, stagedExe, watchdogName, liveWatchdog, stagedWatchdog, hasStagedWD, hasLiveWD,
			)
			if jErr != nil {
				return nil, jErr
			}
			if _, bErr := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
				JournalPath:        journalPath,
				Kind:               updatejournal.KindCLI,
				InstallDir:         lockDir,
				TargetVersion:      relManifest.Version,
				PrevVersion:        normalizeCLIJournalVersion(opts.CurrentVersion),
				TargetReleaseFloor: release.ReleaseFloor,
				Files:              jEntries,
				AllowBadVersion:    !opts.Automatic,
			}); bErr != nil {
				return nil, bErr
			}
			exePrevPath = filepath.Join(lockDir, jEntries[0].PrevRelPath)
			if len(jEntries) > 1 {
				wdPrevPath = filepath.Join(lockDir, jEntries[1].PrevRelPath)
			}
		}
		abortJournal := func() {
			if journalArmed {
				_ = updatejournal.AbortPending(journalPath, relManifest.Version)
			}
		}

		contentsName := "_a4sx-" + buildID
		stagedContents := filepath.Join(stageDir, contentsName)
		destContents := filepath.Join(lockDir, contentsName)
		oldContents := ""
		if _, statErr := os.Lstat(destContents); statErr == nil {
			var rbuf [4]byte
			_, _ = rand.Read(rbuf[:])
			oldContents = filepath.Join(lockDir, ".old."+contentsName+"."+hex.EncodeToString(rbuf[:]))
			if err := os.Rename(destContents, oldContents); err != nil {
				abortJournal()
				return nil, err
			}
		}
		contentsPlaced := false
		restoreContents := func() {
			if oldContents != "" {
				_ = os.RemoveAll(destContents)
				_ = os.Rename(oldContents, destContents)
				oldContents = ""
				contentsPlaced = false
				return
			}
			if contentsPlaced {
				_ = os.RemoveAll(destContents)
				contentsPlaced = false
			}
		}
		if err := os.Rename(stagedContents, destContents); err != nil {
			restoreContents()
			abortJournal()
			return nil, err
		}
		contentsPlaced = true
		stagedNotice := filepath.Join(stageDir, binNoticeName)
		destNotice := filepath.Join(lockDir, binNoticeName)
		oldNotice := ""
		hadNotice := false
		if _, statErr := os.Lstat(destNotice); statErr == nil {
			hadNotice = true
			var rbuf [4]byte
			_, _ = rand.Read(rbuf[:])
			cand := filepath.Join(lockDir, ".old."+binNoticeName+"."+hex.EncodeToString(rbuf[:]))
			if rerr := os.Rename(destNotice, cand); rerr == nil {
				oldNotice = cand
			}
		} else if !os.IsNotExist(statErr) {
			hadNotice = true
		}
		noticePlaced := false
		if !hadNotice || oldNotice != "" {
			if rerr := os.Rename(stagedNotice, destNotice); rerr == nil {
				noticePlaced = true
			} else if oldNotice != "" {
				if rr := os.Rename(oldNotice, destNotice); rr == nil {
					oldNotice = ""
				} else {
					fmt.Fprintf(os.Stderr, "a4sx update: failed to restore %s from %s: %v\n", destNotice, oldNotice, rr)
				}
			}
		}
		restoreNotice := func() {
			if oldNotice != "" {
				if rerr := os.Rename(oldNotice, destNotice); rerr != nil {
					_ = os.Remove(destNotice)
					if rerr = os.Rename(oldNotice, destNotice); rerr != nil {
						fmt.Fprintf(os.Stderr, "a4sx update: failed to restore %s from %s: %v\n", destNotice, oldNotice, rerr)
					}
				}
				oldNotice = ""
				noticePlaced = false
				return
			}
			if noticePlaced {
				_ = os.Remove(destNotice)
				noticePlaced = false
			}
		}

		var prevWatchdog string
		if hasStagedWD {
			if !journalArmed {
				_ = CleanupPrevExeWithJournal(liveWatchdog, journalPath)
			}
			if hasLiveWD {
				if journalArmed && wdPrevPath != "" {
					if err = swapExecutableToPrev(liveWatchdog, stagedWatchdog, wdPrevPath); err == nil {
						prevWatchdog = wdPrevPath
					}
				} else {
					prevWatchdog, err = swapExecutables(liveWatchdog, stagedWatchdog)
				}
			} else {
				err = os.Rename(stagedWatchdog, liveWatchdog)
			}
			if err != nil {
				restoreNotice()
				restoreContents()
				abortJournal()
				return nil, err
			}
		}
		restoreWatchdog := func() {
			if !hasStagedWD {
				return
			}
			restoreSwappedWatchdog(liveWatchdog, prevWatchdog)
		}

		prevPath, err = replaceAndVerifyWithPrev(realExe, stagedExe, exePrevPath, journalPath, selfCheck, timeout)
		if err != nil {
			restoreWatchdog()
			restoreNotice()
			restoreContents()
			abortJournal()
			return nil, err
		}
		if oldNotice != "" && noticePlaced {
			_ = os.Remove(oldNotice)
		}
		if oldContents != "" {
			removeUnused([]string{oldContents}, exeName)
		}
		if !journalArmed {
			cliFiles := []string{exeName}
			if hasStagedWD {
				cliFiles = append(cliFiles, watchdogName)
			}
			closeJournal(cliFiles)
		}
		journalWarn = updatejournal.Settle(journalPath, journalWarn)
	}

	// Best-effort refresh of an existing Antigravity hooks.json "a4sx-mesh-guard" and
	// mcp_config.json "a4sx-mesh" entry when missing or pointing to the previous binary
	// being updated (never hijacking another living a4sx installation).
	replacedExes := []string{opts.ExePath, origRealExe}
	if prevPath != "" {
		replacedExes = append(replacedExes, prevPath, filepath.Join(prevPath, exeName))
	}
	refRes, _ := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{
		HomeDir:      opts.AgyHomeDir,
		PluginRoot:   opts.AgyPluginRoot,
		ExePath:      realExe,
		ReplacedExes: replacedExes,
	})
	noticeFile, noticeKind := "", ""
	switch {
	case refRes.LegacyGuardBehindLink:
		noticeFile, noticeKind = refRes.HooksFile, "behind_link"
	case refRes.LegacyGuardReadOnly:
		noticeFile, noticeKind = refRes.HooksFile, "read_only"
	}

	return &Result{
		Version:            relManifest.Version,
		ExePath:            realExe,
		PrevPath:           prevPath,
		Artifact:           art,
		Manifest:           relManifest,
		Binaries:           binManifest,
		AgyGuardNoticeFile: noticeFile,
		AgyGuardNoticeKind: noticeKind,
		JournalWarning:     journalWarn,
	}, nil
}

func fetchToPrivateFileWithTimeout(ctx context.Context, client *http.Client, timeout time.Duration, targetURL, userAgent string, maxBytes int64, dir string) (*os.File, int64, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, "", err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, 0, "", fmt.Errorf("%w: %d", ErrRedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, "", fmt.Errorf("%w: %d", ErrHTTPStatus, resp.StatusCode)
	}
	tmp, err := createPrivateTemp(dir)
	if err != nil {
		return nil, 0, "", err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBytes+1))
	if copyErr != nil {
		return nil, 0, "", copyErr
	}
	if n > maxBytes {
		return nil, 0, "", ErrBinaryTooLarge
	}
	if err := tmp.Sync(); err != nil {
		return nil, 0, "", err
	}
	keep = true
	return tmp, n, hex.EncodeToString(h.Sum(nil)), nil
}

func fetchBoundedWithTimeout(ctx context.Context, client *http.Client, timeout time.Duration, targetURL, userAgent string, maxBytes int64) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return fetchBounded(reqCtx, client, targetURL, userAgent, maxBytes)
}

func fetchBounded(ctx context.Context, client *http.Client, targetURL, userAgent string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: %d", ErrRedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %d", ErrHTTPStatus, resp.StatusCode)
	}
	lr := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrBinaryTooLarge
	}
	return data, nil
}

// verifyReleaseFunc, verifyBinariesFunc, and allowUnservedForTest are unexported package vars.
// In production builds, verify* default to release.Verify* (pinned keys only) and
// allowUnservedForTest is always false so Run refuses all platforms up front before any network
// call until Go archives are published. Overridden ONLY inside package-local tests.
var (
	verifyReleaseFunc    = release.VerifyReleaseManifest
	verifyBinariesFunc   = release.VerifyBinariesManifest
	allowUnservedForTest = false
)

type versionResponse struct {
	CLI string `json:"cli"`
}

func parseVersionResponse(raw []byte) (string, error) {
	var vr versionResponse
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&vr); err != nil {
		return "", fmt.Errorf("%w: %v", release.ErrInvalidVersion, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", release.ErrInvalidVersion
	}
	v := strings.TrimSpace(vr.CLI)
	if _, err := release.ParseSemver(v); err != nil {
		return "", err
	}
	return v, nil
}
