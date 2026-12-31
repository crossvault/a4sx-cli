package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const (
	// DesktopVersionPath resolves the current release version before fetching versioned manifests.
	DesktopVersionPath = "/cli/version"

	// DesktopChannelStable is the default release channel (the regular signed desktop manifest).
	DesktopChannelStable = "stable"

	// DesktopChannelExperimental is the opt-in second signed desktop release list.
	DesktopChannelExperimental = "experimental"

	// MaxDesktopVersionBytes bounds the /cli/version JSON response body.
	MaxDesktopVersionBytes = 512

	// DefaultDesktopHTTPTimeout is the default timeout for small manifest/version fetches.
	DefaultDesktopHTTPTimeout = 30 * time.Second

	// DefaultDesktopDownloadTimeout is the per-request deadline for desktop artifact downloads.
	DefaultDesktopDownloadTimeout = 10 * time.Minute

	// DesktopKeyLinuxX64AppTar is the §43.3b Linux x64 desktop .tar.gz artifact key.
	DesktopKeyLinuxX64AppTar = "linux-x64-app-tar"

	// DesktopKeyLinuxArm64AppTar is the §43.3b Linux arm64 desktop .tar.gz artifact key.
	DesktopKeyLinuxArm64AppTar = "linux-arm64-app-tar"
)

var (
	// ErrDesktopInsecureURL indicates a non-HTTPS or malformed release origin URL.
	ErrDesktopInsecureURL = errors.New("desktop_insecure_url")

	// ErrDesktopHostNotAllowed indicates the release origin host is not on the HTTPS host allowlist.
	ErrDesktopHostNotAllowed = errors.New("desktop_host_not_allowed")

	// ErrDesktopRedirectRefused indicates an HTTP 3xx redirect was returned and refused fail-closed.
	ErrDesktopRedirectRefused = errors.New("desktop_redirect_refused")

	// ErrDesktopHTTPStatus indicates a non-200 HTTP status from the release origin.
	ErrDesktopHTTPStatus = errors.New("desktop_http_status")

	// ErrDesktopArtifactTooLarge indicates a desktop artifact exceeded its signed size or 512 MiB cap.
	ErrDesktopArtifactTooLarge = errors.New("desktop_artifact_too_large")

	// ErrDesktopInvalidChannel indicates an unknown release channel was requested.
	ErrDesktopInvalidChannel = errors.New("desktop_invalid_channel")

	// ErrDesktopInvalidURLPath indicates a desktop artifact url_path failed §43.3b validation.
	ErrDesktopInvalidURLPath = errors.New("desktop_invalid_url_path")

	defaultDesktopReleaseHosts = []string{
		cli.PublicDomain,
		cli.LegacyPublicDomain,
	}
)

// DefaultDesktopReleaseHosts returns a defensive copy of the default HTTPS release host allowlist.
func DefaultDesktopReleaseHosts() []string {
	out := make([]string, len(defaultDesktopReleaseHosts))
	copy(out, defaultDesktopReleaseHosts)
	return out
}

// NormalizeDesktopChannel validates a desktop release channel name.
// Empty string defaults to DesktopChannelStable; unknown values fail closed.
func NormalizeDesktopChannel(channel string) (string, error) {
	switch strings.TrimSpace(channel) {
	case "", DesktopChannelStable:
		return DesktopChannelStable, nil
	case DesktopChannelExperimental:
		return DesktopChannelExperimental, nil
	default:
		return "", fmt.Errorf("%w: unknown channel %q", ErrDesktopInvalidChannel, strings.TrimSpace(channel))
	}
}

// DesktopChannelQuery returns "" for the default stable channel and "?channel=experimental"
// for the opt-in experimental channel.
func DesktopChannelQuery(channel string) string {
	if strings.TrimSpace(channel) == DesktopChannelExperimental {
		return "?channel=" + DesktopChannelExperimental
	}
	return ""
}

// DesktopSigDomainForChannel returns the RS256 signature domain prefix for the given channel.
func DesktopSigDomainForChannel(channel string) string {
	if strings.TrimSpace(channel) == DesktopChannelExperimental {
		return release.DesktopExperimentalSigDomain
	}
	return release.DesktopSigDomain
}

func isDesktopHTTP404(err error) bool {
	return errors.Is(err, ErrDesktopHTTPStatus) && strings.HasSuffix(strings.TrimSpace(err.Error()), ": 404")
}

// DesktopUpdateOptions configures §43.3b verified desktop manifest fetching,
// CheckVersionPolicy / CheckDesktopUpgrade enforcement, and artifact download + SHA-256/size verification.
type DesktopUpdateOptions struct {
	BaseURL             string             // HTTPS release origin (must be in AllowedHosts or DefaultDesktopReleaseHosts)
	AllowedHosts        []string           // optional HTTPS host allowlist; defaults to DefaultDesktopReleaseHosts
	CurrentVersion      string             // currently installed CLI SemVer (required unless InstalledAppVersion is set)
	InstalledAppVersion string             // currently installed desktop SemVer 2.0.0; when set, enforces release.CheckDesktopUpgrade (v2 only)
	RequireV2           bool               // require schema_version == 2 and InstalledAppVersion upgrade check fail-closed
	TargetVersion       string             // optional pinned target SemVer; if empty, resolved via /cli/version
	Channel             string             // optional release channel ("" / "stable" default, or "experimental")
	MinVersion          string             // optional extra minimum supported SemVer floor (in addition to release.ReleaseFloor)
	AllowDowngrade      bool               // defaults to false (refuse target < CurrentVersion)
	GOOS                string             // defaults to runtime.GOOS
	GOARCH              string             // defaults to runtime.GOARCH
	ArtifactKey         string             // optional explicit §43.3b key; defaults via DesktopArtifactKeysForPlatform
	DestDir             string             // private staging directory for the verified artifact
	TrustKeys           []release.TrustKey // production builds refuse non-empty TrustKeys fail-closed (ErrTestKeyRefused)
	HTTPClient          *http.Client       // optional HTTP client (cloned; redirects always refused)
	UserAgent           string
	Now                 time.Time // optional reference clock; defaults to time.Now().UTC()
	// BeforeDownload is invoked after release.json, desktop.json, and version/upgrade policy
	// are verified and BEFORE downloading any artifact archive.
	BeforeDownload func(ctx context.Context, desktop *release.DesktopManifest) error
	// ApplyFunc is invoked ONLY AFTER release.json, desktop.json, version/upgrade policy,
	// and the downloaded artifact's exact size and SHA-256 are all verified.
	ApplyFunc func(ctx context.Context, staged *DesktopUpdateResult) error
}

// DesktopUpdateResult describes a cryptographically verified and staged desktop artifact.
type DesktopUpdateResult struct {
	Version     string
	AppVersion  string
	ArtifactKey string
	Artifact    release.DesktopArtifact
	ArtifactURL string
	StagedPath  string
	Release     *release.ReleaseManifest
	Desktop     *release.DesktopManifest
	Applied     bool
}

// DesktopArtifactKeysForPlatform returns the ordered §43.3b artifact lookup keys
// for the given OS/arch pair (Windows x64 .zip, macOS universal .app.tar.gz,
// Linux x64/arm64 .tar.gz). Unsupported platforms fail closed with ErrTargetNotFound.
func DesktopArtifactKeysForPlatform(goos, goarch string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "darwin", "macos":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "arm64", "amd64", "x64", "universal":
			return []string{release.DesktopKeyMacOSUniversalAppTar, "darwin-universal"}, nil
		}
	case "windows":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64", "x64":
			return []string{release.DesktopKeyWindowsX64AppZip, "windows-x64"}, nil
		}
	case "linux":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64", "x64":
			return []string{DesktopKeyLinuxX64AppTar, "linux-x64"}, nil
		case "arm64":
			return []string{DesktopKeyLinuxArm64AppTar, "linux-arm64"}, nil
		}
	}
	return nil, fmt.Errorf("%w: %s/%s", release.ErrTargetNotFound, goos, goarch)
}

// ValidateDesktopOriginURL enforces HTTPS-only release origins with no userinfo,
// query, fragment, or non-root path, and requires the host to match allowedHosts
// (defaulting to DefaultDesktopReleaseHosts when allowedHosts is empty).
func ValidateDesktopOriginURL(rawBaseURL string, allowedHosts []string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawBaseURL)
	if trimmed == "" {
		return nil, ErrDesktopInsecureURL
	}
	u, err := url.Parse(strings.TrimRight(trimmed, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, ErrDesktopInsecureURL
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, ErrDesktopInsecureURL
	}
	u.Scheme = "https"

	hosts := allowedHosts
	if len(hosts) == 0 {
		hosts = defaultDesktopReleaseHosts
	}
	if !hostAllowed(u, hosts) {
		return nil, fmt.Errorf("%w: %s", ErrDesktopHostNotAllowed, u.Host)
	}
	return u, nil
}

func hostAllowed(u *url.URL, allowedHosts []string) bool {
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return false
	}
	port := u.Port()
	fullHost := strings.ToLower(u.Host)
	for _, raw := range allowedHosts {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(entry); err == nil {
			if fullHost == entry {
				return true
			}
			continue
		}
		// Hostname-only allowlist entry permits only default HTTPS port (omitted or 443).
		if hostname == entry && (port == "" || port == "443") {
			return true
		}
	}
	return false
}

// BuildVerifiedDesktopArtifactURL validates base against HTTPS + allowedHosts and
// validates urlPath against release.ValidateDesktopURLPath(urlPath, version) (N3),
// returning the canonical same-origin HTTPS artifact URL.
func BuildVerifiedDesktopArtifactURL(base *url.URL, allowedHosts []string, urlPath, version string) (string, error) {
	if base == nil {
		return "", ErrDesktopInsecureURL
	}
	validBase, err := ValidateDesktopOriginURL(base.String(), allowedHosts)
	if err != nil {
		return "", err
	}
	if !release.ValidateDesktopURLPath(urlPath, version) {
		return "", fmt.Errorf("%w: %s", ErrDesktopInvalidURLPath, urlPath)
	}
	full := validBase.String() + urlPath
	parsed, err := url.Parse(full)
	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Host != validBase.Host ||
		parsed.Path != urlPath ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return "", fmt.Errorf("%w: %s", ErrDesktopInvalidURLPath, urlPath)
	}
	return full, nil
}

func checkDesktopVersionPolicy(currentVersion, targetVersion, minVersion string, allowDowngrade bool) error {
	if currentVersion != "" {
		if err := release.CheckVersionPolicy(currentVersion, targetVersion, allowDowngrade); err != nil {
			return err
		}
	} else {
		tgt, err := release.ParseSemver(targetVersion)
		if err != nil {
			return err
		}
		floor, err := release.ParseSemver(release.ReleaseFloor)
		if err != nil {
			return err
		}
		if tgt.Compare(floor) < 0 {
			return fmt.Errorf("%w: %s < %s", release.ErrBelowFloor, targetVersion, release.ReleaseFloor)
		}
	}
	if minVersion != "" {
		cmp, err := release.CompareSemver(targetVersion, minVersion)
		if err != nil {
			return err
		}
		if cmp < 0 {
			return fmt.Errorf("%w: %s < %s", release.ErrBelowFloor, targetVersion, minVersion)
		}
	}
	return nil
}

// CheckAndDownloadDesktopV2 fetches and verifies a §43.3b schema_version 2 desktop update,
// enforcing release.CheckDesktopUpgrade(manifest, opts.InstalledAppVersion) fail-closed
// before downloading and SHA-256-verifying the current platform's archive.
func CheckAndDownloadDesktopV2(ctx context.Context, opts DesktopUpdateOptions) (*DesktopUpdateResult, error) {
	opts.RequireV2 = true
	return FetchAndVerifyDesktopUpdate(ctx, opts)
}

// FetchAndVerifyDesktopUpdate executes the §43.3b verified desktop update pipeline:
//  1. Enforce HTTPS-only origin and host allowlist.
//  2. Validate CurrentVersion, optional MinVersion, target ArtifactKey, and DestDir.
//  3. Resolve target version (or use pinned TargetVersion) and enforce CheckVersionPolicy.
//  4. Fetch and verify release.json + release.json.sig BEFORE parsing JSON.
//  5. Enforce CheckVersionPolicy on the verified release version.
//  6. Fetch and verify desktop.json + desktop.json.sig bound to verified releaseRaw bytes (N1)
//     and enforce CheckVersionPolicy (N2).
//  7. Select the target desktop artifact (ignoring well-formed unknown keys) and validate
//     its url_path via ValidateDesktopURLPath (N3) + HTTPS host allowlist.
//  8. Stream-download the artifact to a private temp file, verify exact size and SHA-256
//     before promoting to DestDir and invoking optional ApplyFunc.
func FetchAndVerifyDesktopUpdate(ctx context.Context, opts DesktopUpdateOptions) (*DesktopUpdateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base, err := ValidateDesktopOriginURL(opts.BaseURL, opts.AllowedHosts)
	if err != nil {
		return nil, err
	}
	if opts.RequireV2 && opts.InstalledAppVersion == "" {
		return nil, release.ErrInvalidVersion
	}
	if opts.InstalledAppVersion != "" {
		if _, err := release.ParseAppVersion(opts.InstalledAppVersion); err != nil {
			return nil, err
		}
	}
	if opts.CurrentVersion != "" {
		if _, err := release.ParseSemver(opts.CurrentVersion); err != nil {
			return nil, err
		}
	} else if opts.InstalledAppVersion == "" {
		return nil, release.ErrInvalidVersion
	}
	if opts.MinVersion != "" {
		if _, err := release.ParseSemver(opts.MinVersion); err != nil {
			return nil, err
		}
	}

	var candidateKeys []string
	if opts.ArtifactKey != "" {
		candidateKeys = []string{opts.ArtifactKey}
	} else {
		goos := opts.GOOS
		if goos == "" {
			goos = runtime.GOOS
		}
		goarch := opts.GOARCH
		if goarch == "" {
			goarch = runtime.GOARCH
		}
		candidateKeys, err = DesktopArtifactKeysForPlatform(goos, goarch)
		if err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(opts.DestDir) == "" {
		return nil, ErrUnsafePath
	}
	absDest, err := filepath.Abs(opts.DestDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(absDest) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, absDest)
	}
	if err := ensurePrivateDir(absDest); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}

	// Early version gate when target version is pinned.
	if opts.TargetVersion != "" {
		if err := checkDesktopVersionPolicy(opts.CurrentVersion, opts.TargetVersion, opts.MinVersion, opts.AllowDowngrade); err != nil {
			return nil, err
		}
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Clone HTTP client and refuse ALL redirects fail-closed.
	var client http.Client
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
	}
	client.Timeout = 0
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resolvedVersion := opts.TargetVersion
	if resolvedVersion == "" {
		verRaw, err := fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+DesktopVersionPath, opts.UserAgent, MaxDesktopVersionBytes)
		if err != nil {
			return nil, err
		}
		v, err := parseDesktopVersionResponse(verRaw)
		if err != nil {
			return nil, err
		}
		resolvedVersion = v
		if err := checkDesktopVersionPolicy(opts.CurrentVersion, resolvedVersion, opts.MinVersion, opts.AllowDowngrade); err != nil {
			return nil, err
		}
	}

	ch, err := NormalizeDesktopChannel(opts.Channel)
	if err != nil {
		return nil, err
	}

	prefix := "/cli/" + resolvedVersion
	relPath := prefix + "/release.json"
	relSigPath := prefix + "/release.json.sig"
	deskBasePath := prefix + "/desktop.json"
	deskBaseSigPath := prefix + "/desktop.json.sig"

	// Step 1: Fetch and verify release.json + release.json.sig FIRST.
	relRaw, err := fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+relPath, opts.UserAgent, release.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	relSig, err := fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+relSigPath, opts.UserAgent, release.MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	relManifest, err := verifyDesktopBaseReleaseFunc(relRaw, relSig, now, opts.TrustKeys)
	if err != nil {
		return nil, err
	}
	if relManifest.Version != resolvedVersion {
		return nil, fmt.Errorf("%w: %s != %s", release.ErrVersionMismatch, relManifest.Version, resolvedVersion)
	}

	// Step 2: Enforce CheckVersionPolicy (N2) BEFORE fetching desktop.json or any artifact.
	if err := checkDesktopVersionPolicy(opts.CurrentVersion, relManifest.Version, opts.MinVersion, opts.AllowDowngrade); err != nil {
		return nil, err
	}

	// Step 3: Fetch and verify desktop.json + desktop.json.sig bound to verified relRaw (N1).
	// When experimental is requested, verify ONLY under the experimental signature domain.
	// On HTTP 404 or any failed validation/verification check of the experimental list
	// (expired list, wrong release/product binding, malformed JSON, bad signature,
	// version/date-limit check failure), drop the experimental response bytes completely
	// and perform a full ordinary check from scratch without any query string.
	// Network / non-404 HTTP errors on the experimental request return directly with no second round.
	acceptedCh := ch
	var deskManifest *release.DesktopManifest
	if ch == DesktopChannelExperimental {
		expQuery := DesktopChannelQuery(DesktopChannelExperimental)
		needFallback := false
		var expSig []byte
		expRaw, expErr := fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+deskBasePath+expQuery, opts.UserAgent, release.MaxManifestBytes)
		if expErr != nil {
			if isDesktopHTTP404(expErr) {
				needFallback = true
			} else {
				return nil, expErr
			}
		} else {
			var sigErr error
			expSig, sigErr = fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+deskBaseSigPath+expQuery, opts.UserAgent, release.MaxManifestBytes)
			if sigErr != nil {
				if isDesktopHTTP404(sigErr) {
					needFallback = true
				} else {
					return nil, sigErr
				}
			} else {
				dm, vErr := verifyDesktopManifestWithDomainFunc(expRaw, expSig, relRaw, relManifest.Version, now, opts.TrustKeys, release.DesktopExperimentalSigDomain)
				if vErr != nil {
					needFallback = true
				} else if pErr := checkDesktopVersionPolicy(opts.CurrentVersion, dm.Version, opts.MinVersion, opts.AllowDowngrade); pErr != nil {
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
			acceptedCh = DesktopChannelStable
		}
	}
	if deskManifest == nil {
		deskRaw, err := fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+deskBasePath, opts.UserAgent, release.MaxManifestBytes)
		if err != nil {
			return nil, err
		}
		deskSig, err := fetchDesktopBounded(ctx, &client, DefaultDesktopHTTPTimeout, base.String()+deskBaseSigPath, opts.UserAgent, release.MaxManifestBytes)
		if err != nil {
			return nil, err
		}
		deskManifest, err = verifyDesktopManifestFunc(deskRaw, deskSig, relRaw, relManifest.Version, now, opts.TrustKeys)
		if err != nil {
			return nil, err
		}
	}

	// Defense-in-depth CheckVersionPolicy check on verified desktop manifest version.
	if err := checkDesktopVersionPolicy(opts.CurrentVersion, deskManifest.Version, opts.MinVersion, opts.AllowDowngrade); err != nil {
		return nil, err
	}

	// Enforce §43.3b v2 app_version anti-downgrade policy fail-closed BEFORE downloading any artifact.
	if opts.RequireV2 || opts.InstalledAppVersion != "" {
		if err := release.CheckDesktopUpgrade(deskManifest, opts.InstalledAppVersion); err != nil {
			return nil, err
		}
	}
	if opts.BeforeDownload != nil {
		if err := opts.BeforeDownload(ctx, deskManifest); err != nil {
			return nil, err
		}
	}

	// Step 4: Select only the known target artifact (unknown well-formed keys are ignored).
	var (
		artifactKey string
		art         release.DesktopArtifact
		foundArt    bool
	)
	for _, k := range candidateKeys {
		a, selErr := deskManifest.SelectArtifact(k)
		if selErr == nil {
			artifactKey = k
			art = a
			foundArt = true
			break
		}
	}
	if !foundArt {
		return nil, fmt.Errorf("%w: %s", release.ErrTargetNotFound, strings.Join(candidateKeys, ","))
	}
	if art.Size < 1 || art.Size > release.MaxDesktopArtifactBytes {
		return nil, fmt.Errorf("%w: %d", ErrDesktopArtifactTooLarge, art.Size)
	}

	// Step 5: Validate artifact URL with ValidateDesktopURLPath (N3) + HTTPS host allowlist.
	artURL, err := BuildVerifiedDesktopArtifactURL(base, opts.AllowedHosts, art.URLPath, deskManifest.Version)
	if err != nil {
		return nil, err
	}
	artURL += DesktopChannelQuery(acceptedCh)

	// Step 6: Stream download to private temp file and verify exact size + SHA-256 before staging.
	tmpPath, gotSize, gotSHA, err := downloadDesktopArtifactToTemp(ctx, &client, DefaultDesktopDownloadTimeout, artURL, opts.UserAgent, art.Size, absDest)
	if err != nil {
		return nil, err
	}
	keepTmp := false
	defer func() {
		if !keepTmp && tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if gotSize != art.Size || subtle.ConstantTimeCompare([]byte(gotSHA), []byte(art.SHA256)) != 1 {
		return nil, release.ErrArtifactMismatch
	}

	// Promote verified artifact into DestDir under its validated basename.
	artName := path.Base(art.URLPath)
	stagedPath := filepath.Join(absDest, artName)
	if isReparseOrSymlink(stagedPath) {
		return nil, fmt.Errorf("%w: %s", ErrUnsafePath, stagedPath)
	}
	if err := replaceStagedFile(tmpPath, stagedPath); err != nil {
		return nil, err
	}
	keepTmp = true

	res := &DesktopUpdateResult{
		Version:     deskManifest.Version,
		AppVersion:  deskManifest.AppVersion,
		ArtifactKey: artifactKey,
		Artifact:    art,
		ArtifactURL: artURL,
		StagedPath:  stagedPath,
		Release:     relManifest,
		Desktop:     deskManifest,
	}

	// Step 7: Invoke optional swap/install callback ONLY AFTER full verification.
	if opts.ApplyFunc != nil {
		if err := opts.ApplyFunc(ctx, res); err != nil {
			_ = os.Remove(stagedPath)
			return nil, err
		}
		res.Applied = true
	}
	return res, nil
}

func replaceStagedFile(tmpPath, stagedPath string) error {
	if fi, statErr := os.Lstat(stagedPath); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(stagedPath) || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrUnsafePath, stagedPath)
		}
	}
	return pf.Replace(tmpPath, stagedPath)
}

func fetchDesktopBounded(ctx context.Context, client *http.Client, timeout time.Duration, targetURL, userAgent string, maxBytes int64) ([]byte, error) {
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
		return nil, fmt.Errorf("%w: %d", ErrDesktopRedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %d", ErrDesktopHTTPStatus, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrDesktopArtifactTooLarge
	}
	return data, nil
}

func downloadDesktopArtifactToTemp(ctx context.Context, client *http.Client, timeout time.Duration, targetURL, userAgent string, expectedSize int64, dir string) (string, int64, string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, "", err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", 0, "", fmt.Errorf("%w: %d", ErrDesktopRedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, "", fmt.Errorf("%w: %d", ErrDesktopHTTPStatus, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, ".desktop-update-*.part")
	if err != nil {
		return "", 0, "", err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			return "", 0, "", err
		}
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, expectedSize+1))
	if copyErr != nil {
		return "", 0, "", copyErr
	}
	if n > expectedSize {
		return "", 0, "", release.ErrArtifactMismatch
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, "", err
	}
	keep = true
	return tmpPath, n, hex.EncodeToString(h.Sum(nil)), nil
}

type desktopVersionResponse struct {
	CLI string `json:"cli"`
}

func parseDesktopVersionResponse(raw []byte) (string, error) {
	var vr desktopVersionResponse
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

// Unexported verification seams for white-box unit tests in default builds (without -tags a4sx_testkeys).
// In production builds these always call release.VerifyReleaseManifestAt and release.VerifyDesktopManifest.
var (
	verifyDesktopBaseReleaseFunc        = release.VerifyReleaseManifestAt
	verifyDesktopManifestFunc           = defaultVerifyDesktopManifest
	verifyDesktopManifestWithDomainFunc = defaultVerifyDesktopManifestWithDomain
)

func defaultVerifyDesktopManifest(manifestBytes, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []release.TrustKey) (*release.DesktopManifest, error) {
	return defaultVerifyDesktopManifestWithDomain(manifestBytes, sigBytes, verifiedReleaseRaw, expectedVersion, now, keys, release.DesktopSigDomain)
}

func defaultVerifyDesktopManifestWithDomain(manifestBytes, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []release.TrustKey, sigDomain string) (*release.DesktopManifest, error) {
	if expectedVersion == "" {
		return nil, release.ErrMissingInput
	}
	var opts []release.DesktopVerifyOption
	if len(keys) > 0 {
		opts = append(opts, release.WithDesktopTrustKeys(keys))
	}
	if sigDomain != "" {
		opts = append(opts, release.WithDesktopSigDomain(sigDomain))
	}
	return release.VerifyDesktopManifest(manifestBytes, sigBytes, verifiedReleaseRaw, expectedVersion, now, opts...)
}
