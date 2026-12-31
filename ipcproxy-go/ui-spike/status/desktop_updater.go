package status

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// DefaultDesktopApplyTimeout bounds the end-to-end signed desktop download + verify + swap flow.
	DefaultDesktopApplyTimeout = 10 * time.Minute

	// MaxDesktopNotesBytes caps the raw size of optional /cli/<version>/desktop-notes.txt fetched after RS256 verification.
	MaxDesktopNotesBytes = 512

	// MaxDesktopNotesRunes caps the displayed plain-text "What's new" summary.
	MaxDesktopNotesRunes = 280

	selfUpdateReasonSharedFolder = MsgSelfUpdateSharedFolder

	// pending text approval
	selfUpdateReasonAppImage = "This app can't update itself when running as an AppImage."
)

type desktopFeedConfig struct {
	baseURL      string
	allowedHosts []string
}

// DesktopCheckResult is the verified result returned by DesktopUpdater's check hook.
type DesktopCheckResult struct {
	Available         bool
	LatestVersion     string
	WhatsNew          string
	ArtifactSHA256    string
	HasPlatformBundle bool
	SchemaVersion     int
}

type checkedDesktopExpectation struct {
	hasCheck       bool
	appVersion     string
	artifactSHA256 string
}

// UpdateProgress reports the live phase and download byte progress of an in-flight desktop update.
type UpdateProgress struct {
	Active bool   `json:"active"`
	Phase  string `json:"phase,omitempty"` // "checking" | "downloading" | "verifying" | "installing" | "restarting"
	Label  string `json:"label,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	Total  int64  `json:"total,omitempty"`
}

// ErrDesktopManifestChanged is returned when the verified release manifest or artifact SHA-256
// changed between CheckForUpdates and UpdateAndRestart, refusing silent installation so the
// user can review the updated version and trigger install explicitly.
var ErrDesktopManifestChanged = errors.New("desktop_manifest_changed")

// ErrDesktopArchiveDisallowedEntry is returned when a verified desktop archive contains any
// top-level entry outside the fixed per-OS allowlist (preventing overwrites of unrelated files
// in shared directories like Downloads or Desktop).
var ErrDesktopArchiveDisallowedEntry = errors.New("desktop_archive_disallowed_entry")

// DesktopUpdater wires the desktop app's check and update-and-restart flows to the
// cryptographically verified §43.3b desktop v2 updater in internal/install and internal/release.
//
// The UI decides NOTHING about trust: Check verifies signed release.json + desktop.json
// manifests without downloading any archive, and Apply independently re-verifies signatures,
// SemVer 2.0.0 upgrade policy, exact archive size, and SHA-256 right before atomic swap.
type DesktopUpdater struct {
	AppVersionFn    func() string
	Runner          *ActionRunner
	GOOS            string
	GOARCH          string
	ExecPathFn      func() (string, error)
	AppImagePathFn  func() string
	WritableCheckFn func(dir string) bool
	TrustedDirFn    func(dir string) bool
	StateDir        string
	TargetPath      string        // optional override for isolated tests; empty in production
	ReleaseFloor    string        // optional explicit minimum rollback floor forwarded to ApplyDesktopUpdate
	Automatic       bool          // false (manual Update and restart) sets AllowBadVersion=true; true enforces bad_versions
	ChannelFn       func() string // optional release channel selector (nil or "" -> stable)

	// Optional overrides for Go tests (left nil in production so build-tag defaults apply).
	BaseURL      string
	AllowedHosts []string
	TrustKeys    []release.TrustKey
	HTTPClient   *http.Client
	Now          func() time.Time
	ApplyTimeout time.Duration

	// Optional test hooks bypassing network/filesystem I/O in fast unit tests.
	CheckFunc func(ctx context.Context) (DesktopCheckResult, error)
	ApplyFunc func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error)

	checkMu     sync.Mutex
	lastChecked checkedDesktopExpectation

	expProbeMu  sync.Mutex
	expProbeAt  time.Time
	expProbeOK  bool
	expProbeSet bool

	progressMu sync.Mutex
	progress   UpdateProgress
}

// ExperimentalProbeTTL bounds how often Settings probes the server for a valid
// experimental desktop manifest.
const ExperimentalProbeTTL = time.Hour

// Progress returns a snapshot of the live update phase and byte progress.
func (d *DesktopUpdater) Progress() UpdateProgress {
	if d == nil {
		return UpdateProgress{}
	}
	d.progressMu.Lock()
	defer d.progressMu.Unlock()
	return d.progress
}

// SetProgressPhase updates the active phase label (used by the UI service for the "restarting" step).
func (d *DesktopUpdater) SetProgressPhase(phase, label string) {
	if d == nil {
		return
	}
	d.progressMu.Lock()
	d.progress = UpdateProgress{
		Active: phase != "",
		Phase:  phase,
		Label:  label,
	}
	d.progressMu.Unlock()
}

func (d *DesktopUpdater) setProgress(p UpdateProgress) {
	if d == nil {
		return
	}
	d.progressMu.Lock()
	d.progress = p
	d.progressMu.Unlock()
}

func (d *DesktopUpdater) clearProgress() {
	if d == nil {
		return
	}
	d.progressMu.Lock()
	d.progress = UpdateProgress{}
	d.progressMu.Unlock()
}

// NewDesktopUpdater creates a production DesktopUpdater using compiled-in release origins
// and pinned trust keys (or -tags a4sx_testkeys build-time variables in E2E test builds).
func NewDesktopUpdater(appVersionFn func() string, runner *ActionRunner) *DesktopUpdater {
	return &DesktopUpdater{
		AppVersionFn: appVersionFn,
		Runner:       runner,
		ApplyTimeout: DefaultDesktopApplyTimeout,
	}
}

func (d *DesktopUpdater) goos() string {
	if d != nil && strings.TrimSpace(d.GOOS) != "" {
		return strings.TrimSpace(d.GOOS)
	}
	return runtime.GOOS
}

func (d *DesktopUpdater) goarch() string {
	if d != nil && strings.TrimSpace(d.GOARCH) != "" {
		return strings.TrimSpace(d.GOARCH)
	}
	return runtime.GOARCH
}

func (d *DesktopUpdater) now() time.Time {
	if d != nil && d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *DesktopUpdater) appVersion() string {
	if d == nil || d.AppVersionFn == nil {
		return "dev"
	}
	v := strings.TrimPrefix(strings.TrimSpace(d.AppVersionFn()), "v")
	if v == "" {
		return "dev"
	}
	return v
}

func isDevAppVersion(v string) bool {
	trimmed := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if trimmed == "" || strings.EqualFold(trimmed, "dev") || strings.EqualFold(trimmed, "0.0.0-dev") {
		return true
	}
	_, err := release.ParseAppVersion(trimmed)
	return err != nil
}

func (d *DesktopUpdater) execPath() (string, error) {
	if d != nil && d.ExecPathFn != nil {
		return d.ExecPathFn()
	}
	return install.InitialDesktopExecPath()
}

func (d *DesktopUpdater) appImagePath() string {
	if d != nil && d.AppImagePathFn != nil {
		return d.AppImagePathFn()
	}
	return install.AppImagePath()
}

func (d *DesktopUpdater) stateDir() string {
	if d != nil && strings.TrimSpace(d.StateDir) != "" {
		return strings.TrimSpace(d.StateDir)
	}
	return A4SX()
}

func (d *DesktopUpdater) journalPath() string {
	if d != nil && strings.TrimSpace(d.StateDir) != "" {
		return DesktopJournalPath(strings.TrimSpace(d.StateDir))
	}
	return install.ResolveDesktopJournalPath()
}

// isBadVersion reports whether ver is recorded in the rollback journal's bad_versions list.
// When neither v1 nor v2 journal file exists on disk, returns false without touching the filesystem.
func (d *DesktopUpdater) isBadVersion(ver string) bool {
	norm := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(ver), "v"), "V")
	if norm == "" {
		return false
	}
	jPath := d.journalPath()
	if strings.TrimSpace(jPath) == "" {
		return false
	}
	_, err2 := os.Lstat(updatejournal.V2Path(jPath))
	_, err1 := os.Lstat(jPath)
	if errors.Is(err2, os.ErrNotExist) && errors.Is(err1, os.ErrNotExist) {
		return false
	}
	bad, err := updatejournal.IsBadVersion(jPath, norm)
	return err == nil && bad
}

func (d *DesktopUpdater) effectiveFeedConfig() desktopFeedConfig {
	cfg := defaultDesktopFeedConfig()
	if d != nil && strings.TrimSpace(d.BaseURL) != "" {
		cfg.baseURL = strings.TrimSpace(d.BaseURL)
	}
	if d != nil && len(d.AllowedHosts) > 0 {
		cfg.allowedHosts = append([]string(nil), d.AllowedHosts...)
	}
	return cfg
}

func (d *DesktopUpdater) effectiveTrustKeys() []release.TrustKey {
	if d != nil && len(d.TrustKeys) > 0 {
		out := make([]release.TrustKey, len(d.TrustKeys))
		copy(out, d.TrustKeys)
		return out
	}
	return desktopTrustKeysFromBuild()
}

func (d *DesktopUpdater) effectiveHTTPClient() *http.Client {
	if d != nil && d.HTTPClient != nil {
		return d.HTTPClient
	}
	return desktopHTTPClientFromBuild()
}

func (d *DesktopUpdater) isWritableDir(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	if d != nil && d.WritableCheckFn != nil {
		return d.WritableCheckFn(dir)
	}
	return defaultWritableDirCheck(dir)
}

func (d *DesktopUpdater) isTrustedAppDir(dir string, isMacAppsParent bool) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	if d != nil && d.TrustedDirFn != nil {
		return d.TrustedDirFn(dir)
	}
	if isMacAppsParent {
		return isTrustedMacApplicationsDir(dir)
	}
	return isTrustedExecutableDir(dir)
}

func defaultWritableDirCheck(dir string) bool {
	f, err := os.CreateTemp(dir, ".a4sx-write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// SelfUpdateCapability reports honestly whether the currently running desktop app can
// self-update in place, returning a clear user-facing reason when it cannot.
func (d *DesktopUpdater) SelfUpdateCapability() (bool, string) {
	appVer := d.appVersion()
	if isDevAppVersion(appVer) {
		return false, selfUpdateReasonUnsupported
	}

	goos := d.goos()
	goarch := d.goarch()
	if _, err := install.DesktopArtifactKeysForPlatform(goos, goarch); err != nil {
		return false, selfUpdateReasonUnsupported
	}

	targetPath := ""
	if d != nil {
		targetPath = strings.TrimSpace(d.TargetPath)
	}

	var dirsToCheck []string
	switch goos {
	case "darwin":
		bundlePath := targetPath
		if bundlePath == "" {
			execPath, err := d.execPath()
			if err != nil || strings.TrimSpace(execPath) == "" {
				return false, selfUpdateReasonMoveToApps
			}
			if isMacMoveToAppsPath(execPath) {
				return false, selfUpdateReasonMoveToApps
			}
			var rerr error
			bundlePath, rerr = install.ResolveMacAppBundleFromExec(execPath)
			if rerr != nil {
				return false, selfUpdateReasonMoveToApps
			}
		} else if !strings.HasSuffix(filepath.Base(bundlePath), ".app") {
			return false, selfUpdateReasonMoveToApps
		}
		if isMacMoveToAppsPath(bundlePath) {
			return false, selfUpdateReasonMoveToApps
		}
		parentDir := filepath.Dir(bundlePath)
		// Refuse self-update if other users can change the enclosing folder or the .app bundle itself.
		if !d.isTrustedAppDir(parentDir, filepath.Clean(parentDir) == "/Applications") {
			return false, selfUpdateReasonSharedFolder
		}
		if !d.isTrustedAppDir(bundlePath, false) {
			return false, selfUpdateReasonSharedFolder
		}
		dirsToCheck = []string{parentDir}
	case "windows":
		targetDir := targetPath
		if targetDir == "" {
			execPath, err := d.execPath()
			if err != nil || strings.TrimSpace(execPath) == "" {
				return false, selfUpdateReasonUnsupported
			}
			targetDir = filepath.Dir(execPath)
		}
		// Refuse self-update before touching the folder if other users can change it.
		if !d.isTrustedAppDir(targetDir, false) {
			return false, selfUpdateReasonSharedFolder
		}
		parentDir := filepath.Dir(targetDir)
		dirsToCheck = []string{targetDir}
		if parentDir != "" && parentDir != targetDir {
			dirsToCheck = append(dirsToCheck, parentDir)
		}
	default:
		if goos == "linux" && d.appImagePath() != "" {
			return false, selfUpdateReasonAppImage
		}
		checkDir := ""
		if targetPath != "" {
			checkDir = filepath.Dir(targetPath)
		} else {
			execPath, err := d.execPath()
			if err != nil || strings.TrimSpace(execPath) == "" {
				return false, selfUpdateReasonUnsupported
			}
			checkDir = filepath.Dir(execPath)
		}
		// On Linux, if `a4sx` beside the app binary is a symlink (separately installed CLI),
		// refuse self-update so we never clobber an external CLI symlink.
		if fi, lerr := os.Lstat(filepath.Join(checkDir, "a4sx")); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return false, selfUpdateReasonUnsupported
		}
		// Refuse self-update before touching the folder if other users can change it.
		if !d.isTrustedAppDir(checkDir, false) {
			return false, selfUpdateReasonSharedFolder
		}
		dirsToCheck = []string{checkDir}
	}

	for _, dir := range dirsToCheck {
		if !d.isWritableDir(dir) {
			return false, selfUpdateReasonNotWritable
		}
	}
	return true, ""
}

// RunsFromDiskImage: the app at p was opened inside a mounted .dmg, or macOS runs it from a temporary copy.
func RunsFromDiskImage(p string) bool { return isMacMoveToAppsPath(p) }

func isMacMoveToAppsPath(p string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	low := strings.ToLower(norm)
	return strings.HasPrefix(low, "/volumes/") || strings.Contains(low, "/apptranslocation/")
}

// Check verifies the signed desktop release manifest (NEVER downloading the archive) and
// returns running desktop + CLI versions, update availability, and self-update capability.
//
// Background checks skip versions listed in the rollback journal's bad_versions so a rolled-back
// installation never loops back onto a known-broken release. Explicit user-initiated checks
// should call CheckManual to allow viewing and retrying a version.
//
// When the live feed serves a validly signed schema v1 desktop.json (which does not carry
// app_version), Check returns Available: false with no error ("Up to date").
func (d *DesktopUpdater) Check(ctx context.Context) UpdateState {
	return d.check(ctx, false)
}

// CheckManual runs an explicit user-triggered update check that surfaces the latest signed
// release even if it appears in the rollback journal's bad_versions list, allowing explicit
// manual retry via Apply.
func (d *DesktopUpdater) CheckManual(ctx context.Context) UpdateState {
	return d.check(ctx, true)
}

func (d *DesktopUpdater) check(ctx context.Context, manual bool) UpdateState {
	if ctx == nil {
		ctx = context.Background()
	}
	appVer := d.appVersion()
	st := UpdateState{
		AppVersion:  appVer,
		DownloadURL: DefaultDownloadPageURL,
		CheckedAt:   d.now().Format(time.RFC3339),
		TestBuild:   IsTestBuild(),
	}

	if d != nil && d.Runner != nil {
		applyCLIResolutionToUpdateState(&st, d.Runner.CLI)
		if cliVer := d.Runner.ProbeCLIVersion(ctx); cliVer != "" {
			st.CLIVersion = cliVer
			st.CurrentVersion = cliVer
		}
		// Refresh resolution info in case ProbeCLIVersion detected a post-start sibling tamper.
		applyCLIResolutionToUpdateState(&st, d.Runner.CLI)
	}

	supported, reason := d.SelfUpdateCapability()
	st.SelfUpdateSupported = supported
	st.SelfUpdateReason = reason

	var (
		res DesktopCheckResult
		err error
	)
	if d != nil && d.CheckFunc != nil {
		res, err = d.CheckFunc(ctx)
	} else {
		res, err = d.checkSignedManifest(ctx, appVer)
	}
	if err != nil {
		st.Available = false
		f := faultOf(err)
		st.Error, st.FailedCheck = f.sentence(), f.failedCheck
		return st
	}

	st.LatestVersion = strings.TrimPrefix(strings.TrimSpace(res.LatestVersion), "v")
	if res.Available {
		if !manual && st.LatestVersion != "" && d.isBadVersion(st.LatestVersion) {
			st.Available = false
			d.setLastChecked(checkedDesktopExpectation{})
			return st
		}
		st.Available = true
		st.WhatsNew = sanitizeWhatsNew([]byte(res.WhatsNew))
		if !res.HasPlatformBundle && st.SelfUpdateSupported {
			st.SelfUpdateSupported = false
			st.SelfUpdateReason = selfUpdateReasonUnsupported
		}
		d.setLastChecked(checkedDesktopExpectation{
			hasCheck:       st.LatestVersion != "",
			appVersion:     st.LatestVersion,
			artifactSHA256: strings.ToLower(strings.TrimSpace(res.ArtifactSHA256)),
		})
	} else {
		d.setLastChecked(checkedDesktopExpectation{})
	}
	return st
}

func (d *DesktopUpdater) channel() string {
	if d != nil && d.ChannelFn != nil {
		if ch := strings.TrimSpace(d.ChannelFn()); ch != "" {
			return ch
		}
	}
	return install.DesktopChannelStable
}

// ResetLastChecked clears the cached manifest expectation (e.g. after switching update channel).
func (d *DesktopUpdater) ResetLastChecked() {
	d.setLastChecked(checkedDesktopExpectation{})
}

// ProbeExperimentalAvailable quietly checks (at most once per ExperimentalProbeTTL) whether
// the server currently serves a valid experimental desktop manifest signed under the
// experimental signature domain, bound to a verified release.json, and within date limits.
// It never touches lastChecked, never downloads an artifact, and never logs errors.
func (d *DesktopUpdater) ProbeExperimentalAvailable(ctx context.Context) bool {
	if d == nil {
		return false
	}
	now := d.now()
	d.expProbeMu.Lock()
	if d.expProbeSet && now.Sub(d.expProbeAt) < ExperimentalProbeTTL && !now.Before(d.expProbeAt) {
		ok := d.expProbeOK
		d.expProbeMu.Unlock()
		return ok
	}
	d.expProbeMu.Unlock()

	ok := d.runExperimentalProbe(ctx, now)

	d.expProbeMu.Lock()
	d.expProbeAt = now
	d.expProbeOK = ok
	d.expProbeSet = true
	d.expProbeMu.Unlock()
	return ok
}

func (d *DesktopUpdater) runExperimentalProbe(ctx context.Context, now time.Time) bool {
	cfg := d.effectiveFeedConfig()
	base, err := install.ValidateDesktopOriginURL(cfg.baseURL, cfg.allowedHosts)
	if err != nil {
		return false
	}

	var client http.Client
	if hc := d.effectiveHTTPClient(); hc != nil {
		client = *hc
	} else {
		client.Transport = desktopDefaultTransport()
	}
	client.Timeout = 0
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	installedAppVersion := ""
	if d.AppVersionFn != nil {
		installedAppVersion = strings.TrimSpace(d.AppVersionFn())
	}
	ua := "a4sx-mesh/" + installedAppVersion
	trustKeys := d.effectiveTrustKeys()

	verRaw, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+install.DesktopVersionPath, ua, install.MaxDesktopVersionBytes)
	if err != nil {
		return false
	}
	resolvedVersion, err := parseStrictVersionJSON(verRaw)
	if err != nil {
		return false
	}
	floorCmp, err := release.CompareSemver(resolvedVersion, release.ReleaseFloor)
	if err != nil || floorCmp < 0 {
		return false
	}

	prefix := "/cli/" + resolvedVersion
	relRaw, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/release.json", ua, release.MaxManifestBytes)
	if err != nil {
		return false
	}
	relSig, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/release.json.sig", ua, release.MaxManifestBytes)
	if err != nil {
		return false
	}
	relManifest, err := release.VerifyReleaseManifestAt(relRaw, relSig, now, trustKeys)
	if err != nil || relManifest.Version != resolvedVersion {
		return false
	}

	expQuery := install.DesktopChannelQuery(install.DesktopChannelExperimental)
	expRaw, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop.json"+expQuery, ua, release.MaxManifestBytes)
	if err != nil {
		return false
	}
	expSig, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop.json.sig"+expQuery, ua, release.MaxManifestBytes)
	if err != nil {
		return false
	}
	var expOpts []release.DesktopVerifyOption
	if len(trustKeys) > 0 {
		expOpts = append(expOpts, release.WithDesktopTrustKeys(trustKeys))
	}
	expOpts = append(expOpts, release.WithDesktopSigDomain(release.DesktopExperimentalSigDomain))
	_, err = release.VerifyDesktopManifest(expRaw, expSig, relRaw, relManifest.Version, now, expOpts...)
	return err == nil
}

func (d *DesktopUpdater) setLastChecked(exp checkedDesktopExpectation) {
	if d == nil {
		return
	}
	d.checkMu.Lock()
	d.lastChecked = exp
	d.checkMu.Unlock()
}

func (d *DesktopUpdater) snapshotLastChecked() checkedDesktopExpectation {
	if d == nil {
		return checkedDesktopExpectation{}
	}
	d.checkMu.Lock()
	defer d.checkMu.Unlock()
	return d.lastChecked
}

// checkSignedManifest fetches /cli/version, verifies release.json + release.json.sig,
// and verifies desktop.json + desktop.json.sig bound to verified release bytes WITHOUT
// downloading any artifact archive.
func desktopDefaultTransport() http.RoundTripper {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		tr := dt.Clone()
		tr.Proxy = cli.ProxyFromEnvironmentOrSystem
		return tr
	}
	return &http.Transport{Proxy: cli.ProxyFromEnvironmentOrSystem}
}

func (d *DesktopUpdater) checkSignedManifest(ctx context.Context, installedAppVersion string) (DesktopCheckResult, error) {
	cfg := d.effectiveFeedConfig()
	base, err := install.ValidateDesktopOriginURL(cfg.baseURL, cfg.allowedHosts)
	if err != nil {
		return DesktopCheckResult{}, err
	}

	var client http.Client
	if hc := d.effectiveHTTPClient(); hc != nil {
		client = *hc
	} else {
		client.Transport = desktopDefaultTransport()
	}
	client.Timeout = 0
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	ua := "a4sx-mesh/" + installedAppVersion
	now := d.now()
	trustKeys := d.effectiveTrustKeys()

	verRaw, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+install.DesktopVersionPath, ua, install.MaxDesktopVersionBytes)
	if err != nil {
		return DesktopCheckResult{}, err
	}
	resolvedVersion, err := parseStrictVersionJSON(verRaw)
	if err != nil {
		return DesktopCheckResult{}, err
	}
	floorCmp, err := release.CompareSemver(resolvedVersion, release.ReleaseFloor)
	if err != nil {
		return DesktopCheckResult{}, err
	}
	if floorCmp < 0 {
		return DesktopCheckResult{}, fmt.Errorf("%w: %s < %s", release.ErrBelowFloor, resolvedVersion, release.ReleaseFloor)
	}

	ch, err := install.NormalizeDesktopChannel(d.channel())
	if err != nil {
		return DesktopCheckResult{}, err
	}

	prefix := "/cli/" + resolvedVersion
	relRaw, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/release.json", ua, release.MaxManifestBytes)
	if err != nil {
		return DesktopCheckResult{}, err
	}
	relSig, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/release.json.sig", ua, release.MaxManifestBytes)
	if err != nil {
		return DesktopCheckResult{}, err
	}
	relManifest, err := release.VerifyReleaseManifestAt(relRaw, relSig, now, trustKeys)
	if err != nil {
		return DesktopCheckResult{}, err
	}
	if relManifest.Version != resolvedVersion {
		return DesktopCheckResult{}, fmt.Errorf("%w: %s != %s", release.ErrVersionMismatch, relManifest.Version, resolvedVersion)
	}

	var deskManifest *release.DesktopManifest
	if ch == install.DesktopChannelExperimental {
		expQuery := install.DesktopChannelQuery(install.DesktopChannelExperimental)
		needFallback := false
		var expSig []byte
		expRaw, expErr := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop.json"+expQuery, ua, release.MaxManifestBytes)
		if expErr != nil {
			if isDesktopHTTP404Error(expErr) {
				needFallback = true
			} else {
				return DesktopCheckResult{}, expErr
			}
		} else {
			var sigErr error
			expSig, sigErr = fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop.json.sig"+expQuery, ua, release.MaxManifestBytes)
			if sigErr != nil {
				if isDesktopHTTP404Error(sigErr) {
					needFallback = true
				} else {
					return DesktopCheckResult{}, sigErr
				}
			} else {
				var expOpts []release.DesktopVerifyOption
				if len(trustKeys) > 0 {
					expOpts = append(expOpts, release.WithDesktopTrustKeys(trustKeys))
				}
				expOpts = append(expOpts, release.WithDesktopSigDomain(release.DesktopExperimentalSigDomain))
				dm, vErr := release.VerifyDesktopManifest(expRaw, expSig, relRaw, relManifest.Version, now, expOpts...)
				if vErr != nil {
					needFallback = true
				} else {
					deskManifest = dm
				}
			}
		}
		if needFallback {
			// Explicitly drop any experimental response bytes before starting ordinary check.
			expRaw = nil
			expSig = nil
			_ = expRaw
			_ = expSig
		}
	}
	if deskManifest == nil {
		deskRaw, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop.json", ua, release.MaxManifestBytes)
		if err != nil {
			// When a CLI-only release ships without desktop.json (HTTP 404 after verified release.json),
			// treat cleanly as "Up to date" with no error. Any non-404 status remains an error.
			if isDesktopHTTP404Error(err) {
				return DesktopCheckResult{
					Available:     false,
					SchemaVersion: 0,
				}, nil
			}
			return DesktopCheckResult{}, err
		}
		deskSig, err := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop.json.sig", ua, release.MaxManifestBytes)
		if err != nil {
			return DesktopCheckResult{}, err
		}
		var deskOpts []release.DesktopVerifyOption
		if len(trustKeys) > 0 {
			deskOpts = append(deskOpts, release.WithDesktopTrustKeys(trustKeys))
		}
		deskOpts = append(deskOpts, release.WithDesktopSigDomain(release.DesktopSigDomain))
		deskManifest, err = release.VerifyDesktopManifest(deskRaw, deskSig, relRaw, relManifest.Version, now, deskOpts...)
		if err != nil {
			return DesktopCheckResult{}, err
		}
	}

	// Schema v1 manifests (0.1.3-beta ships with schema v1; first prod v2 manifest is 0.1.4-beta)
	// do not carry app_version; treat cleanly as "Up to date" with no error.
	if deskManifest.SchemaVersion == release.DesktopSchemaVersion {
		return DesktopCheckResult{
			Available:     false,
			SchemaVersion: deskManifest.SchemaVersion,
		}, nil
	}
	if deskManifest.SchemaVersion != release.DesktopSchemaVersionV2 {
		return DesktopCheckResult{}, fmt.Errorf("%w: schema_version=%d", release.ErrInvalidManifest, deskManifest.SchemaVersion)
	}

	// Development builds cannot be compared with CheckDesktopUpgrade; report up to date cleanly.
	if isDevAppVersion(installedAppVersion) {
		return DesktopCheckResult{
			Available:     false,
			LatestVersion: deskManifest.AppVersion,
			SchemaVersion: deskManifest.SchemaVersion,
		}, nil
	}

	if err := release.CheckDesktopUpgrade(deskManifest, installedAppVersion); err != nil {
		if errors.Is(err, release.ErrAlreadyCurrent) || errors.Is(err, release.ErrDowngrade) {
			return DesktopCheckResult{
				Available:     false,
				LatestVersion: deskManifest.AppVersion,
				SchemaVersion: deskManifest.SchemaVersion,
			}, nil
		}
		return DesktopCheckResult{}, err
	}

	hasBundle := false
	artifactSHA := ""
	if candidateKeys, kerr := install.DesktopArtifactKeysForPlatform(d.goos(), d.goarch()); kerr == nil {
		for _, k := range candidateKeys {
			art, selErr := deskManifest.SelectArtifact(k)
			if selErr != nil {
				continue
			}
			if art.Size < 1 || art.Size > release.MaxDesktopArtifactBytes {
				return DesktopCheckResult{}, fmt.Errorf("%w: %d", install.ErrDesktopArtifactTooLarge, art.Size)
			}
			if _, uerr := install.BuildVerifiedDesktopArtifactURL(base, cfg.allowedHosts, art.URLPath, deskManifest.Version); uerr != nil {
				return DesktopCheckResult{}, uerr
			}
			hasBundle = true
			artifactSHA = art.SHA256
			break
		}
	}

	whatsNew := ""
	if notesRaw, nerr := fetchBoundedGET(ctx, &client, install.DefaultDesktopHTTPTimeout, base.String()+prefix+"/desktop-notes.txt", ua, MaxDesktopNotesBytes); nerr == nil {
		whatsNew = sanitizeWhatsNew(notesRaw)
	}

	return DesktopCheckResult{
		Available:         true,
		LatestVersion:     deskManifest.AppVersion,
		WhatsNew:          whatsNew,
		ArtifactSHA256:    artifactSHA,
		HasPlatformBundle: hasBundle,
		SchemaVersion:     deskManifest.SchemaVersion,
	}, nil
}

func isBidiControl(r rune) bool {
	return r == 0x200E || r == 0x200F || r == 0x061C ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

// takeMaxSentences keeps at most max sentences, splitting only on '.', '!', or '?' followed
// by whitespace or EOF so dotted tokens like version numbers (e.g. 0.1.7) stay intact.
func takeMaxSentences(s string, max int) string {
	if max <= 0 {
		return ""
	}
	count := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		end := i + size
		if r == '.' || r == '!' || r == '?' {
			if end == len(s) {
				count++
				if count >= max {
					return strings.TrimSpace(s[:end])
				}
			} else if next, _ := utf8.DecodeRuneInString(s[end:]); next == ' ' {
				count++
				if count >= max {
					return strings.TrimSpace(s[:end])
				}
			}
		}
		i = end
	}
	return s
}

// sanitizeWhatsNew validates and normalizes optional plain-text release notes from
// /cli/<version>/desktop-notes.txt. Returns "" on empty, oversized (>512 B), or invalid UTF-8 input.
func sanitizeWhatsNew(raw []byte) string {
	if len(raw) == 0 || len(raw) > MaxDesktopNotesBytes || !utf8.Valid(raw) {
		return ""
	}
	var b strings.Builder
	lastSpace := true
	for _, r := range string(raw) {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' || unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) || isBidiControl(r) {
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return ""
	}
	s = takeMaxSentences(s, 2)
	runes := []rune(s)
	if len(runes) > MaxDesktopNotesRunes {
		cut := string(runes[:MaxDesktopNotesRunes-1])
		if sp := strings.LastIndexByte(cut, ' '); sp > len(cut)/2 {
			cut = cut[:sp]
		}
		s = strings.TrimRight(cut, " ,;:") + "…"
	}
	return s
}

// Apply runs the full signed §43.3b desktop v2 check, download, verification, and atomic swap
// pipeline via install.CheckDownloadAndApplyDesktopV2, using a fresh unique user-private
// staging directory per run. It NEVER trusts cached check state.
func (d *DesktopUpdater) Apply(ctx context.Context) ActionResult {
	t0 := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	res := ActionResult{
		Action: "update",
	}

	supported, reason := d.SelfUpdateCapability()
	if !supported {
		res.OK = false
		res.Status = ActionStatusNotServed
		res.Unavailable = true
		if reason == selfUpdateReasonSharedFolder {
			res.Summary = reason
			res.Error = reason
		} else {
			res.Summary = "Self-update is unavailable"
			res.Error = fmt.Sprintf(TextDownloadTheLatestVersionFrom, reason, DefaultDownloadPageURL)
		}
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	stageDir, err := createPrivateUpdateStageDir(d.stateDir())
	if err != nil {
		res.OK = false
		res.Status = ActionStatusError
		res.Summary = TextUpdateFailedYourCurrentVersionIs
		faultOf(err).put(&res)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	timeout := DefaultDesktopApplyTimeout
	if d != nil && d.ApplyTimeout > 0 {
		timeout = d.ApplyTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d.setProgress(UpdateProgress{Active: true, Phase: "checking", Label: "Checking the update…"})
	defer d.clearProgress()

	var (
		applyRes      *install.DesktopV2UpdateAndApplyResult
		applyErr      error
		statusTracker *desktopStatusTrackingTransport
	)
	expected := d.snapshotLastChecked()
	if d != nil && d.ApplyFunc != nil {
		applyRes, applyErr = d.ApplyFunc(runCtx, stageDir)
	} else {
		cfg := d.effectiveFeedConfig()
		appVer := d.appVersion()
		execPath, _ := d.execPath()
		targetPath := ""
		if d != nil {
			targetPath = strings.TrimSpace(d.TargetPath)
		}
		var baseClient http.Client
		if hc := d.effectiveHTTPClient(); hc != nil {
			baseClient = *hc
		}
		baseRT := baseClient.Transport
		if baseRT == nil {
			baseRT = desktopDefaultTransport()
		}
		statusTracker = &desktopStatusTrackingTransport{
			base: baseRT,
			onProgress: func(bytesRead, totalBytes int64) {
				d.setProgress(UpdateProgress{
					Active: true,
					Phase:  "downloading",
					Label:  "Downloading update…",
					Bytes:  bytesRead,
					Total:  totalBytes,
				})
			},
		}
		baseClient.Transport = statusTracker

		automatic := d != nil && d.Automatic
		uopts := install.DesktopUpdateOptions{
			BaseURL:             cfg.baseURL,
			AllowedHosts:        cfg.allowedHosts,
			InstalledAppVersion: appVer,
			RequireV2:           true,
			Channel:             d.channel(),
			GOOS:                d.goos(),
			GOARCH:              d.goarch(),
			DestDir:             stageDir,
			TrustKeys:           d.effectiveTrustKeys(),
			HTTPClient:          &baseClient,
			UserAgent:           "a4sx-mesh/" + appVer,
			Now:                 d.now(),
		}
		if automatic {
			uopts.BeforeDownload = func(_ context.Context, dm *release.DesktopManifest) error {
				if dm == nil {
					return nil
				}
				targetVer := strings.TrimPrefix(strings.TrimSpace(dm.AppVersion), "v")
				if targetVer == "" {
					targetVer = strings.TrimPrefix(strings.TrimSpace(dm.Version), "v")
				}
				if targetVer != "" && d.isBadVersion(targetVer) {
					return fmt.Errorf("%w: %s", updatejournal.ErrBadVersion, targetVer)
				}
				return nil
			}
		}
		// Always gate ApplyDesktopUpdate behind:
		//  1. Manifest-changed check (when a prior CheckForUpdates recorded expected version/SHA),
		//     never mutating lastChecked inside Apply.
		//  2. Strict fixed per-OS top-level archive allowlist check before extraction/swap.
		var applied *install.DesktopApplyResult
		goos := d.goos()
		uopts.ApplyFunc = func(_ context.Context, staged *install.DesktopUpdateResult) error {
			d.setProgress(UpdateProgress{Active: true, Phase: "verifying", Label: TextUpdateVerifyingProgress})
			if expected.hasCheck {
				gotVer := strings.TrimPrefix(strings.TrimSpace(staged.AppVersion), "v")
				gotSHA := strings.ToLower(strings.TrimSpace(staged.Artifact.SHA256))
				if gotVer != expected.appVersion || (expected.artifactSHA256 != "" && gotSHA != expected.artifactSHA256) {
					return fmt.Errorf("%w: expected v%s, now v%s", ErrDesktopManifestChanged, expected.appVersion, gotVer)
				}
			}
			if err := ValidateDesktopArchiveTopLevel(staged.StagedPath, goos); err != nil {
				return err
			}
			d.setProgress(UpdateProgress{Active: true, Phase: "installing", Label: "Replacing app files…"})
			ao := d.buildApplyOptions(targetPath, execPath, appVer, staged)
			ares, aerr := install.ApplyDesktopUpdate(ao)
			if aerr != nil {
				return aerr
			}
			applied = ares
			return nil
		}
		dl, derr := install.FetchAndVerifyDesktopUpdate(runCtx, uopts)
		if derr != nil {
			applyErr = derr
		} else {
			applyRes = &install.DesktopV2UpdateAndApplyResult{Download: dl, Applied: applied}
		}
	}

	res.TookMS = time.Since(t0).Milliseconds()
	if applyErr != nil {
		if statusTracker != nil && statusTracker.isDesktopJSONNotFoundAfterRelease() && isDesktopHTTP404Error(applyErr) {
			res.OK = true
			res.Status = ActionStatusUpToDate
			res.Summary = TextAlreadyUpToDate
			return res
		}
		return classifyDesktopApplyError(res, runCtx, applyErr)
	}
	if applyRes == nil || applyRes.Download == nil || !applyRes.Download.Applied || applyRes.Applied == nil {
		res.OK = true
		res.Status = ActionStatusUpToDate
		res.Summary = TextAlreadyUpToDate
		return res
	}

	newVer := strings.TrimPrefix(strings.TrimSpace(applyRes.Download.AppVersion), "v")
	if newVer != "" {
		installDir := resolveAppliedInstallDir(applyRes.Applied)
		if installDir != "" {
			_ = install.UpdateDesktopInstallAppVersion(installDir, newVer)
		}
	}
	res.OK = true
	res.Status = ActionStatusOK
	if newVer != "" {
		res.Summary = fmt.Sprintf("Updated to v%s", newVer)
	} else {
		res.Summary = "Update completed"
	}
	res.Data = map[string]any{
		"app_version":     newVer,
		"release_version": applyRes.Download.Version,
	}
	return res
}

func (d *DesktopUpdater) buildApplyOptions(targetPath, execPath, appVer string, staged *install.DesktopUpdateResult) install.DesktopApplyOptions {
	automatic := d != nil && d.Automatic
	releaseFloor := ""
	if d != nil {
		releaseFloor = strings.TrimSpace(d.ReleaseFloor)
	}
	prevVer := strings.TrimPrefix(strings.TrimSpace(appVer), "v")
	ao := install.DesktopApplyOptions{
		TargetPath:         targetPath,
		ExecPath:           execPath,
		JournalPath:        d.journalPath(),
		PrevVersion:        prevVer,
		TargetReleaseFloor: releaseFloor,
		AllowBadVersion:    !automatic,
	}
	if staged != nil {
		ao.ArchivePath = staged.StagedPath
		ao.ExpectedSHA256 = staged.Artifact.SHA256
		ao.ExpectedSize = staged.Artifact.Size
		if v := strings.TrimPrefix(strings.TrimSpace(staged.AppVersion), "v"); v != "" {
			ao.TargetVersion = v
		} else {
			ao.TargetVersion = strings.TrimPrefix(strings.TrimSpace(staged.Version), "v")
		}
	}
	return ao
}

func resolveAppliedInstallDir(applied *install.DesktopApplyResult) string {
	if applied == nil {
		return ""
	}
	if tp := strings.TrimSpace(applied.TargetPath); tp != "" {
		if fi, err := os.Lstat(tp); err == nil && fi.IsDir() {
			return tp
		}
		return filepath.Dir(tp)
	}
	if rp := strings.TrimSpace(applied.RelaunchPath); rp != "" {
		return filepath.Dir(rp)
	}
	return ""
}

func isSchemaV1DesktopError(err error) bool {
	return errors.Is(err, release.ErrInvalidManifest) && strings.Contains(err.Error(), "schema_version=1")
}

func classifyDesktopApplyError(res ActionResult, ctx context.Context, err error) ActionResult {
	// A check that failed stays a failed check, even if the time ran out right after it.
	f := faultOf(err)
	outOfTime := ctx != nil && (!f.failedCheck || f.text == TextTheUpdateCouldntBeFinished)
	switch {
	case errors.Is(err, release.ErrAlreadyCurrent), isSchemaV1DesktopError(err):
		res.OK = true
		res.Status = ActionStatusUpToDate
		res.Summary = TextAlreadyUpToDate
		return res
	case errors.Is(err, ErrDesktopManifestChanged):
		res.OK = false
		res.Status = ActionStatusError
		res.Summary = TextTheUpdateChangedSinceYouLast
		res.Error = faultOf(err).sentence()
		res.Data = map[string]any{"manifest_changed": true}
		return res
	case errors.Is(err, release.ErrDowngrade):
		res.OK = false
		res.Status = ActionStatusError
		res.Summary = TextUpdateRefusedYourCurrentVersionIs
		faultOf(err).put(&res)
		return res
	case errors.Is(err, release.ErrTargetNotFound):
		res.OK = false
		res.Status = ActionStatusNotServed
		res.Unavailable = true
		res.Summary = "Self-update is unavailable"
		res.Error = faultOf(err).sentence()
		return res
	case errors.Is(err, context.DeadlineExceeded) || (outOfTime && errors.Is(ctx.Err(), context.DeadlineExceeded)):
		res.OK = false
		res.Status = ActionStatusTimeout
		res.Summary = TextUpdateTimedOutYourCurrentVersion
		res.Error = fmt.Sprintf(TextYouCanDownloadTheLatest, DefaultDownloadPageURL)
		return res
	case errors.Is(err, context.Canceled) || (outOfTime && errors.Is(ctx.Err(), context.Canceled)):
		res.OK = false
		res.Status = ActionStatusCancelled
		res.Summary = TextUpdateCancelledYourCurrentVersionIs
		res.Error = fmt.Sprintf(TextTheUpdateWasCancelledYouCan, DefaultDownloadPageURL)
		return res
	default:
		res.OK = false
		res.Status = ActionStatusError
		res.Summary = TextUpdateFailedYourCurrentVersionIs
		faultOf(err).put(&res)
		return res
	}
}

func isDesktopHTTP404Error(err error) bool {
	return errors.Is(err, install.ErrDesktopHTTPStatus) && strings.HasSuffix(strings.TrimSpace(err.Error()), ": 404")
}

// desktopStatusTrackingTransport records whether /cli/<ver>/release.json + .sig succeeded
// and /cli/<ver>/desktop.json specifically returned HTTP 404 (CLI-only release).
// When onProgress is set, it also reports download byte progress for the desktop archive body.
type desktopStatusTrackingTransport struct {
	base           http.RoundTripper
	onProgress     func(bytesRead, totalBytes int64)
	mu             sync.Mutex
	releaseJSONOK  bool
	releaseSigOK   bool
	desktopJSON404 bool
	other404       bool
}

type progressReadCloser struct {
	rc         io.ReadCloser
	total      int64
	read       int64
	lastReport time.Time
	onProgress func(bytesRead, totalBytes int64)
}

func (p *progressReadCloser) Read(b []byte) (int, error) {
	n, err := p.rc.Read(b)
	if n > 0 {
		p.read += int64(n)
	}
	if n > 0 || err == io.EOF {
		now := time.Now()
		if p.lastReport.IsZero() || now.Sub(p.lastReport) >= 100*time.Millisecond || err == io.EOF {
			p.lastReport = now
			p.onProgress(p.read, p.total)
		}
	}
	return n, err
}

func (p *progressReadCloser) Close() error {
	return p.rc.Close()
}

func isDesktopArchiveURLPath(p string) bool {
	if p == "" || p == install.DesktopVersionPath {
		return false
	}
	low := strings.ToLower(p)
	return !strings.HasSuffix(low, ".json") &&
		!strings.HasSuffix(low, ".sig") &&
		!strings.HasSuffix(low, ".txt")
}

func (t *desktopStatusTrackingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || req == nil || req.URL == nil {
		return resp, err
	}
	p := req.URL.Path
	t.mu.Lock()
	switch {
	case strings.HasSuffix(p, "/release.json") && resp.StatusCode == http.StatusOK:
		t.releaseJSONOK = true
	case strings.HasSuffix(p, "/release.json.sig") && resp.StatusCode == http.StatusOK:
		t.releaseSigOK = true
	case strings.HasSuffix(p, "/desktop.json") && resp.StatusCode == http.StatusNotFound:
		t.desktopJSON404 = true
	case resp.StatusCode == http.StatusNotFound:
		t.other404 = true
	}
	t.mu.Unlock()
	if t.onProgress != nil && resp.StatusCode == http.StatusOK && resp.Body != nil && isDesktopArchiveURLPath(p) {
		total := resp.ContentLength
		if total < 0 {
			total = 0
		}
		t.onProgress(0, total)
		resp.Body = &progressReadCloser{
			rc:         resp.Body,
			total:      total,
			onProgress: t.onProgress,
		}
	}
	return resp, nil
}

func (t *desktopStatusTrackingTransport) isDesktopJSONNotFoundAfterRelease() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.releaseJSONOK && t.releaseSigOK && t.desktopJSON404 && !t.other404
}

func isDiskFullError(err error) bool {
	if err == nil {
		return false
	}
	if isPlatformDiskFullError(err) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, needle := range []string{
		"no space left",
		"not enough space",
		"disk full",
		"insufficient disk space",
		"nicht genügend speicherplatz",
		"datenträger ist voll",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

// isLocalFileError: a file or folder on this computer couldn't be read, written or moved.
func isLocalFileError(err error) bool {
	var pe *os.PathError
	var le *os.LinkError
	return errors.As(err, &pe) || errors.As(err, &le)
}

func isNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if _, plain := netErr.(syscall.Errno); !plain { // every system error number looks like a net.Error
			return true
		}
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	return false
}

// isCertificateError: the server couldn't prove who it is, or didn't speak TLS.
func isCertificateError(err error) bool {
	var verify *tls.CertificateVerificationError
	if errors.As(err, &verify) {
		return true
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return true
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return true
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return true
	}
	var recErr tls.RecordHeaderError
	return errors.As(err, &recErr)
}

// desktopUpdateFault is what a person reads about a failed update, and whether it failed a check.
type desktopUpdateFault struct {
	text        string
	failedCheck bool
}

// faultOf is the one place that decides by the kind of fault. After a failed check nobody is sent to
// a download by hand; a kind not named here counts as a failed check.
func faultOf(err error) desktopUpdateFault {
	is := func(kinds ...error) bool {
		for _, k := range kinds {
			if errors.Is(err, k) {
				return true
			}
		}
		return false
	}
	switch {
	case is(release.ErrBadSignature, release.ErrInvalidSig, release.ErrUnknownKey, release.ErrTestKeyRefused):
		return desktopUpdateFault{TextUpdateSignatureNotValid, true}
	case is(release.ErrDowngrade):
		return desktopUpdateFault{TextServerVersionIsOlder, true}
	case is(release.ErrArtifactMismatch, release.ErrManifestHashMismatch, release.ErrVersionMismatch,
		release.ErrInvalidManifest, release.ErrStaleManifest, release.ErrBelowFloor, release.ErrMissingInput,
		release.ErrOversized, release.ErrInvalidVersion, install.ErrDesktopArchiveUnsafe,
		install.ErrDesktopDigestRequired, install.ErrDesktopInvalidChannel, ErrDesktopArchiveDisallowedEntry):
		return desktopUpdateFault{TextUpdateDidntPassTheCheck, true}
	case is(install.ErrDesktopRedirectRefused):
		return desktopUpdateFault{TextUpdateServerUnexpectedAnswer, true}
	case is(install.ErrDesktopHostNotAllowed, install.ErrDesktopInsecureURL, install.ErrDesktopInvalidURLPath):
		return desktopUpdateFault{TextUpdateAddressNotAccepted, true}
	case is(install.ErrDesktopArtifactTooLarge):
		return desktopUpdateFault{TextUpdateLargerThanAllowed, true}
	case is(install.ErrDesktopRollbackFailed): // the old version isn't fully back: never "nothing was changed"
		return desktopUpdateFault{TextNewVersionWasntInstalled, true}
	case isDiskFullError(err):
		return desktopUpdateFault{TextThereIsntEnoughFreeSpaceFor, false}
	case is(install.ErrDesktopBundleInvalid, install.ErrUnsafePath):
		return desktopUpdateFault{TextUpdateDidntPassTheCheck, true}
	case is(install.ErrDesktopSwapFailed):
		return desktopUpdateFault{TextCouldntReplaceTheOldVersion, true}
	case is(ErrDesktopManifestChanged): // both versions passed every check; only the version differs from the one seen
		return desktopUpdateFault{TextCheckTheNewVersionThenInstall, false}
	case is(release.ErrTargetNotFound):
		return desktopUpdateFault{selfUpdateReasonUnsupported, false}
	case is(install.ErrDesktopHTTPStatus):
		return desktopUpdateFault{TextUpdateServerHasAProblem, false}
	case is(context.DeadlineExceeded):
		return desktopUpdateFault{TextUpdateCheckTimedOutSentence, false}
	case is(context.Canceled):
		return desktopUpdateFault{TextUpdateCheckWasCancelled, false}
	case isCertificateError(err):
		return desktopUpdateFault{TextCouldntReachTheUpdateServer, true}
	case isLocalFileError(err):
		return desktopUpdateFault{TextTheUpdateCouldntBeFinished, false}
	case isNetworkError(err):
		return desktopUpdateFault{TextCouldntReachTheUpdateServer, false}
	default:
		return desktopUpdateFault{TextTheUpdateCouldntBeFinished, true}
	}
}

func (f desktopUpdateFault) sentence() string {
	if f.failedCheck {
		return f.text + " " + TextCurrentVersionKeepsRunning
	}
	return fmt.Sprintf(TextDownloadTheLatestVersionFrom, f.text, DefaultDownloadPageURL)
}

// put fills in the line below the headline; failed_check tells the window not to offer the download page.
func (f desktopUpdateFault) put(res *ActionResult) {
	res.Error = f.sentence()
	if f.failedCheck {
		res.Data = map[string]any{"failed_check": true}
	}
}

// createPrivateUpdateStageDir creates a brand-new unique, owner-private staging directory
// under <stateDir>/desktop-update-stage/run-<16hex>, refusing symlinks/reparse points.
func createPrivateUpdateStageDir(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		return "", install.ErrUnsafePath
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", install.ErrUnsafePath, err)
	}
	if err := os.MkdirAll(absState, 0o700); err != nil {
		return "", err
	}
	stageRoot := filepath.Join(absState, "desktop-update-stage")
	if err := pf.SecureDir(stageRoot, absState); err != nil {
		return "", fmt.Errorf("%w: %v", install.ErrUnsafePath, err)
	}
	for i := 0; i < 16; i++ {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", err
		}
		runDir := filepath.Join(stageRoot, "run-"+hex.EncodeToString(buf[:]))
		if err := pf.MkdirPrivate(runDir); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			if _, statErr := os.Lstat(runDir); statErr == nil {
				continue
			}
			return "", err
		}
		if err := pf.SecureDir(runDir, stageRoot); err != nil {
			_ = os.RemoveAll(runDir)
			return "", fmt.Errorf("%w: %v", install.ErrUnsafePath, err)
		}
		return runDir, nil
	}
	return "", os.ErrExist
}

// CleanupStaleDesktopStageDir removes leftover partial staging directories ("run-*") under
// <stateDir>/desktop-update-stage from any prior run interrupted mid-download, refusing
// symlinks/reparse points and ignoring unrelated entries.
func CleanupStaleDesktopStageDir(stateDir string) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	absState, err := filepath.Abs(stateDir)
	if err != nil {
		return install.ErrUnsafePath
	}
	stageRoot := filepath.Join(absState, "desktop-update-stage")
	fi, err := os.Lstat(stageRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return install.ErrUnsafePath
	}
	if err := pf.SecureDir(stageRoot, absState); err != nil {
		return install.ErrUnsafePath
	}
	entries, err := os.ReadDir(stageRoot)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "run-") {
			continue
		}
		full := filepath.Join(stageRoot, name)
		efi, statErr := os.Lstat(full)
		if statErr != nil || efi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		_ = os.RemoveAll(full)
	}
	return nil
}

func isExact16LowerHex(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := 0; i < 16; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isSafeSingleSegmentName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	return filepath.Base(name) == name
}

// RecoverAndCleanupDesktopOldFiles safely recovers or cleans up ONLY exact desktop updater
// move-aside backups matching `<allowed-prefix>.old.<16-lowercase-hex>` created by
// internal/install's ApplyDesktopUpdate:
//   - Step A (Crash recovery before deletion): if an allowed `<name>` is missing on disk and
//     EXACTLY ONE `<name>.old.<16-hex>` exists, renames it back to `<name>`. If >1 exist,
//     deletes NOTHING so manual recovery stays possible.
//   - Step B (Cleanup only when original exists): removes `<name>.old.<16-hex>` ONLY when
//     `<name>` already exists on disk. Never touches 8-hex dates, arbitrary filenames, or
//     symlinks/reparse points.
func RecoverAndCleanupDesktopOldFiles(execPath, goos string) error {
	if strings.TrimSpace(execPath) == "" {
		return nil
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	cleanExec := filepath.Clean(execPath)
	execDir := filepath.Dir(cleanExec)
	execBase := filepath.Base(cleanExec)

	if goos == "darwin" {
		if bundlePath, err := install.ResolveMacAppBundleFromExec(cleanExec); err == nil {
			bundleParent := filepath.Dir(bundlePath)
			bundlePrefixes := []string{filepath.Base(bundlePath)}
			if filepath.Base(bundlePath) != install.DefaultMacAppDirName {
				bundlePrefixes = append(bundlePrefixes, install.DefaultMacAppDirName)
			}
			err1 := RecoverAndCleanupOldFilesInDir(bundleParent, bundlePrefixes, true, false)
			err2 := CleanupStaleDesktopStageArtifacts(bundleParent)
			return errors.Join(err1, err2)
		}
		prefixes := []string{"a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"}
		if isSafeSingleSegmentName(execBase) {
			prefixes = append(prefixes, execBase)
		}
		err1 := RecoverAndCleanupOldFilesInDir(execDir, prefixes, false, false)
		err2 := CleanupStaleDesktopStageArtifacts(execDir)
		return errors.Join(err1, err2)
	}

	if goos == "windows" {
		prefixes := []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe"}
		if isSafeSingleSegmentName(execBase) && strings.EqualFold(filepath.Ext(execBase), ".exe") {
			prefixes = append(prefixes, execBase)
		}
		err1 := RecoverAndCleanupOldFilesInDir(execDir, prefixes, false, true)
		err2 := CleanupStaleDesktopStageArtifacts(execDir)
		parentDir := filepath.Dir(execDir)
		var err3 error
		if parentDir != "" && parentDir != execDir {
			err3 = CleanupStaleDesktopStageArtifacts(parentDir)
		}
		return errors.Join(err1, err2, err3)
	}

	prefixes := []string{"a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"}
	if isSafeSingleSegmentName(execBase) {
		prefixes = append(prefixes, execBase)
	}
	err1 := RecoverAndCleanupOldFilesInDir(execDir, prefixes, false, false)
	err2 := CleanupStaleDesktopStageArtifacts(execDir)
	return errors.Join(err1, err2)
}

// ValidateDesktopArchiveTopLevel inspects a verified desktop archive BEFORE ApplyDesktopUpdate
// and refuses any archive containing a top-level entry outside the fixed per-OS allowlist:
//   - windows: a4sx-mesh.exe, a4sx.exe, a4sx-ipc-proxy.exe, a4sx-watchdog.exe
//   - darwin:  a4sx Mesh.app (single .app bundle directory)
//   - linux:   a4sx-mesh, a4sx, a4sx-ipc-proxy, a4sx-watchdog
func ValidateDesktopArchiveTopLevel(archivePath, goos string) error {
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		allowed := map[string]bool{
			"a4sx-mesh.exe":      true,
			"a4sx.exe":           true,
			"a4sx-ipc-proxy.exe": true,
			"a4sx-watchdog.exe":  true,
			"a4sx-recover.exe":   true,
		}
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrDesktopArchiveDisallowedEntry, err)
		}
		defer func() { _ = zr.Close() }()
		if len(zr.File) == 0 {
			return fmt.Errorf("%w: empty_archive", ErrDesktopArchiveDisallowedEntry)
		}
		for _, f := range zr.File {
			raw := f.Name
			if strings.Contains(raw, `\`) || strings.HasPrefix(raw, "/") || strings.Contains(raw, "..") {
				return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, raw)
			}
			clean := path.Clean(strings.TrimPrefix(raw, "./"))
			if clean == "." || clean == "" || strings.Contains(clean, "/") || f.FileInfo().IsDir() {
				return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, raw)
			}
			if !allowed[clean] {
				return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, clean)
			}
		}
		return nil

	case "darwin":
		return validateTarGzTopLevel(archivePath, map[string]bool{
			install.DefaultMacAppDirName: true,
		}, true)

	default: // linux
		return validateTarGzTopLevel(archivePath, map[string]bool{
			"a4sx-mesh":      true,
			"a4sx":           true,
			"a4sx-ipc-proxy": true,
			"a4sx-watchdog":  true,
			"a4sx-recover":   true,
		}, false)
	}
}

func validateTarGzTopLevel(archivePath string, allowedTop map[string]bool, allowNested bool) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDesktopArchiveDisallowedEntry, err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDesktopArchiveDisallowedEntry, err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	count := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrDesktopArchiveDisallowedEntry, err)
		}
		raw := hdr.Name
		if strings.Contains(raw, `\`) || strings.HasPrefix(raw, "/") {
			return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, raw)
		}
		trimmed := strings.TrimPrefix(raw, "./")
		trimmed = strings.TrimSuffix(trimmed, "/")
		if trimmed == "" || trimmed == "." {
			continue
		}
		clean := path.Clean(trimmed)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, raw)
		}
		parts := strings.Split(clean, "/")
		top := parts[0]
		if !allowedTop[top] {
			return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, top)
		}
		if !allowNested && (len(parts) > 1 || hdr.Typeflag == tar.TypeDir) {
			return fmt.Errorf("%w: %q", ErrDesktopArchiveDisallowedEntry, raw)
		}
		count++
	}
	if count == 0 {
		return fmt.Errorf("%w: empty_archive", ErrDesktopArchiveDisallowedEntry)
	}
	return nil
}

// CleanupStaleDesktopStageArtifacts removes leftover crash artifacts directly inside dir:
//   - `.a4sx-desktop-stage-<16-lowercase-hex>` directories (from interrupted atomic swaps)
//   - `.a4sx-write-probe-*` regular files (from interrupted writability probes)
//
// Refuses symlinks/reparse points and must ONLY be called after SingleInstance confirms this
// is the sole primary instance.
func CleanupStaleDesktopStageArtifacts(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	install.CheckPathInTests("desktop dir", dir)
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return install.ErrUnsafePath
	}
	dfi, err := os.Lstat(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !dfi.IsDir() || dfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(absDir) {
		return install.ErrUnsafePath
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return err
	}
	const stagePrefix = ".a4sx-desktop-stage-"
	const probePrefix = ".a4sx-write-probe-"
	for _, e := range entries {
		name := e.Name()
		full := filepath.Join(absDir, name)
		switch {
		case strings.HasPrefix(name, stagePrefix) && isExact16LowerHex(strings.TrimPrefix(name, stagePrefix)):
			fi, statErr := os.Lstat(full)
			if statErr != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(full) {
				continue
			}
			_ = os.RemoveAll(full)
		case strings.HasPrefix(name, probePrefix) && len(name) > len(probePrefix):
			fi, statErr := os.Lstat(full)
			if statErr != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(full) {
				continue
			}
			_ = os.Remove(full)
		}
	}
	return nil
}

// RecoverAndCleanupOldFilesInDir performs crash recovery and safe cleanup of direct children
// in dir strictly matching `<allowed-prefix>.old.<16-lowercase-hex>`.
func RecoverAndCleanupOldFilesInDir(dir string, allowedPrefixes []string, allowDirBackup, caseInsensitivePrefix bool) error {
	if strings.TrimSpace(dir) == "" || len(allowedPrefixes) == 0 {
		return nil
	}
	install.CheckPathInTests("desktop dir", dir)
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return install.ErrUnsafePath
	}
	dfi, err := os.Lstat(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !dfi.IsDir() || dfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(absDir) {
		return install.ErrUnsafePath
	}

	// Build normalized map from match key -> canonical original filename.
	prefixByKey := make(map[string]string, len(allowedPrefixes))
	var orderedKeys []string
	for _, raw := range allowedPrefixes {
		p := strings.TrimSpace(raw)
		if !isSafeSingleSegmentName(p) {
			continue
		}
		key := p
		if caseInsensitivePrefix {
			key = strings.ToLower(p)
		}
		if _, exists := prefixByKey[key]; !exists {
			prefixByKey[key] = p
			orderedKeys = append(orderedKeys, key)
		}
	}
	if len(orderedKeys) == 0 {
		return nil
	}

	entries, err := os.ReadDir(absDir)
	if err != nil {
		return err
	}

	const oldMarker = ".old."
	const prevMarker = ".prev."
	const oldSuffixLen = len(oldMarker) + 16   // ".old." + exactly 16 lowercase hex digits
	const prevSuffixLen = len(prevMarker) + 16 // ".prev." + exactly 16 lowercase hex digits
	oldBackupsByKey := make(map[string][]string)
	prevBackupsByKey := make(map[string][]string)
	hasAnyBackup := false

	for _, e := range entries {
		name := e.Name()
		var (
			prefix string
			isPrev bool
		)
		if len(name) > prevSuffixLen {
			tail := name[len(name)-prevSuffixLen:]
			if strings.HasPrefix(tail, prevMarker) && isExact16LowerHex(tail[len(prevMarker):]) {
				prefix = name[:len(name)-prevSuffixLen]
				isPrev = true
			}
		}
		if prefix == "" && len(name) > oldSuffixLen {
			tail := name[len(name)-oldSuffixLen:]
			if strings.HasPrefix(tail, oldMarker) && isExact16LowerHex(tail[len(oldMarker):]) {
				prefix = name[:len(name)-oldSuffixLen]
			}
		}
		if prefix == "" {
			continue
		}
		key := prefix
		if caseInsensitivePrefix {
			key = strings.ToLower(prefix)
		}
		if _, allowed := prefixByKey[key]; !allowed {
			continue
		}
		full := filepath.Join(absDir, name)
		fi, statErr := os.Lstat(full)
		if statErr != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(full) {
			continue
		}
		if allowDirBackup {
			if !fi.IsDir() {
				continue
			}
			// On macOS, only treat `<App>.app.{old,prev}.<16-hex>` as a managed app bundle backup if it
			// contains `Contents/MacOS/a4sx-mesh` as a regular non-symlink file.
			innerExe := filepath.Join(full, "Contents", "MacOS", install.DefaultMacExecutable)
			ifi, ierr := os.Lstat(innerExe)
			if ierr != nil || !ifi.Mode().IsRegular() || ifi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(innerExe) {
				continue
			}
		} else if !fi.Mode().IsRegular() {
			continue
		}
		hasAnyBackup = true
		if isPrev {
			prevBackupsByKey[key] = append(prevBackupsByKey[key], full)
		} else {
			oldBackupsByKey[key] = append(oldBackupsByKey[key], full)
		}
	}

	if !hasAnyBackup {
		return nil
	}

	// Gate backup cleanup fail-closed on updatejournal.CanCleanupPrev: while pending_verify,
	// rolling_back, or unreadable/corrupt journal, leave ALL .prev.<16-hex> and .old.<16-hex>
	// backups untouched so verified rollback remains possible.
	canClean, jErr := updatejournal.CanCleanupPrev(install.ResolveDesktopJournalPath())
	if jErr != nil {
		return jErr
	}
	if !canClean {
		return nil
	}

	for _, key := range orderedKeys {
		oldBackups := oldBackupsByKey[key]
		prevBackups := prevBackupsByKey[key]
		if len(oldBackups) == 0 && len(prevBackups) == 0 {
			continue
		}
		origPath := filepath.Join(absDir, prefixByKey[key])
		origInfo, statErr := os.Lstat(origPath)
		if os.IsNotExist(statErr) {
			// Step A: Original is missing. Recover ONLY from unambiguous single .old.<16-hex> backup.
			// Never auto-rename .prev.<16-hex> (verified rollback is owned by updatejournal.ExecuteRollback).
			if len(oldBackups) == 1 && len(prevBackups) == 0 {
				_ = os.Rename(oldBackups[0], origPath)
			}
			continue
		}
		if statErr != nil {
			// Failed to stat original safely: delete nothing.
			continue
		}
		if origInfo.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(origPath) {
			continue
		}
		if allowDirBackup {
			if !origInfo.IsDir() {
				continue
			}
		} else if !origInfo.Mode().IsRegular() {
			continue
		}

		// Step B: Original already exists on disk and CanCleanupPrev == true; safe to remove stale backup(s).
		for _, b := range append(oldBackups, prevBackups...) {
			if isReparseOrSymlink(b) {
				continue
			}
			if allowDirBackup {
				_ = os.RemoveAll(b)
			} else {
				_ = os.Remove(b)
			}
		}
	}
	return nil
}

func fetchBoundedGET(ctx context.Context, client *http.Client, timeout time.Duration, targetURL, userAgent string, maxBytes int64) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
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
		return nil, fmt.Errorf("%w: %d", install.ErrDesktopRedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %d", install.ErrDesktopHTTPStatus, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, install.ErrDesktopArtifactTooLarge
	}
	return data, nil
}

func parseStrictVersionJSON(raw []byte) (string, error) {
	var vr struct {
		CLI string `json:"cli"`
	}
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
