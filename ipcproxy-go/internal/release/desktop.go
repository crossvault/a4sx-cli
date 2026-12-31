package release

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DesktopSigDomain is the §43.3b domain prefix for signed desktop release manifests.
	// Strictly distinct from ReleaseSigDomain, BinariesSigDomain, and DesktopExperimentalSigDomain
	// so signatures cannot be replayed across manifest types or channels.
	DesktopSigDomain = "a4sx-desktop-release/v1\n"

	// DesktopExperimentalSigDomain is the domain prefix for signed experimental desktop release
	// manifests (?channel=experimental). Strictly distinct from DesktopSigDomain so ordinary and
	// experimental lists cannot be substituted for one another.
	DesktopExperimentalSigDomain = "a4sx-desktop-release-experimental/v1\n"

	// DesktopSchemaVersion is the v1 schema_version for §43.3b legacy 0.1.x desktop manifests
	// (exact 7-key top-level object, no app_version).
	DesktopSchemaVersion = 1

	// DesktopSchemaVersionV2 is the v2 schema_version for §43.3b v0.12.37 desktop manifests
	// (exact 8-key top-level object with required signed SemVer 2.0.0 app_version).
	DesktopSchemaVersionV2 = 2

	// MaxAppVersionLen bounds strict ASCII SemVer 2.0.0 app_version strings.
	MaxAppVersionLen = 128

	// MaxDesktopArtifactBytes is the §43.3b maximum desktop artifact size (512 MiB).
	MaxDesktopArtifactBytes = 512 * 1024 * 1024

	// MaxDesktopEntries is the §43.3b maximum number of artifact entries in desktop.json (1..8).
	MaxDesktopEntries = 8

	// Well-known §43.3b v0.12.35 desktop artifact keys.
	DesktopKeyMacOSUniversalAppTar = "macos-universal-app-tar"
	DesktopKeyMacOSUniversalDMG    = "macos-universal-dmg"
	DesktopKeyWindowsX64AppZip     = "windows-x64-app-zip"
)

var (
	desktopArtifactKeyRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+){1,5}$`)
	desktopFilenameRE    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	appSemverRE          = regexp.MustCompile(
		`\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
			`(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?` +
			`(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\z`,
	)
)

// AppVersion is a parsed strict ASCII Semantic Versioning 2.0.0 version
// (MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]).
type AppVersion struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	PreRelease []string
	Build      string
	Raw        string
}

// ParseAppVersion parses a strict ASCII Semantic Versioning 2.0.0 string.
// It rejects empty strings, whitespace, non-ASCII characters, leading "v",
// leading zeros on major/minor/patch or numeric pre-release identifiers,
// empty dot-separated identifiers, and strings exceeding MaxAppVersionLen bytes.
func ParseAppVersion(v string) (AppVersion, error) {
	if len(v) == 0 || len(v) > MaxAppVersionLen {
		return AppVersion{}, fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return AppVersion{}, fmt.Errorf("%w: %q", ErrInvalidVersion, v)
		}
	}
	m := appSemverRE.FindStringSubmatch(v)
	if m == nil {
		return AppVersion{}, fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	maj, err1 := strconv.ParseUint(m[1], 10, 64)
	min, err2 := strconv.ParseUint(m[2], 10, 64)
	pat, err3 := strconv.ParseUint(m[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return AppVersion{}, fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	var pre []string
	if m[4] != "" {
		pre = strings.Split(m[4], ".")
	}
	return AppVersion{
		Major:      maj,
		Minor:      min,
		Patch:      pat,
		PreRelease: pre,
		Build:      m[5],
		Raw:        v,
	}, nil
}

func isASCIIAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareNumericIdent(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// Compare returns -1 if v < other, 0 if v == other, or +1 if v > other
// according to Semantic Versioning 2.0.0 §11 precedence (build metadata ignored).
func (v AppVersion) Compare(other AppVersion) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	if len(v.PreRelease) == 0 && len(other.PreRelease) == 0 {
		return 0
	}
	if len(v.PreRelease) == 0 {
		return 1
	}
	if len(other.PreRelease) == 0 {
		return -1
	}
	n := len(v.PreRelease)
	if len(other.PreRelease) < n {
		n = len(other.PreRelease)
	}
	for i := 0; i < n; i++ {
		a, b := v.PreRelease[i], other.PreRelease[i]
		if a == b {
			continue
		}
		aNum := isASCIIAllDigits(a)
		bNum := isASCIIAllDigits(b)
		switch {
		case aNum && bNum:
			return compareNumericIdent(a, b)
		case aNum && !bNum:
			return -1
		case !aNum && bNum:
			return 1
		default:
			return strings.Compare(a, b)
		}
	}
	if len(v.PreRelease) < len(other.PreRelease) {
		return -1
	}
	if len(v.PreRelease) > len(other.PreRelease) {
		return 1
	}
	return 0
}

// CompareAppVersion parses and compares two strict SemVer 2.0.0 app version strings,
// returning -1 if a < b, 0 if a == b, or +1 if a > b (ignoring build metadata).
func CompareAppVersion(a, b string) (int, error) {
	va, err := ParseAppVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseAppVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// DesktopArtifact describes one desktop bundle entry inside desktop.json (§43.3b).
// Field order matches canonical JSON key sorting (sha256, size, url_path).
type DesktopArtifact struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	URLPath string `json:"url_path"`
}

// DesktopManifest is the verified contents of desktop.json (§43.3b).
// Field order matches canonical JSON key sorting (alg, app_version [v2 only],
// artifacts, issued_at, key_id, release_manifest_sha256, schema_version, version).
type DesktopManifest struct {
	Alg                   string                     `json:"alg"`
	AppVersion            string                     `json:"app_version,omitempty"`
	Artifacts             map[string]DesktopArtifact `json:"artifacts"`
	IssuedAt              string                     `json:"issued_at"`
	KeyID                 string                     `json:"key_id"`
	ReleaseManifestSHA256 string                     `json:"release_manifest_sha256"`
	SchemaVersion         int                        `json:"schema_version"`
	Version               string                     `json:"version"`
}

// DesktopVerifyOption configures optional parameters for VerifyDesktopManifest.
type DesktopVerifyOption func(*desktopVerifyConfig)

type desktopVerifyConfig struct {
	keys      []TrustKey
	hasKeys   bool
	sigDomain string
}

// WithDesktopSigDomain selects the RS256 signature domain prefix verified by
// VerifyDesktopManifest. An empty domain defaults to DesktopSigDomain; callers
// verifying the experimental channel pass DesktopExperimentalSigDomain.
func WithDesktopSigDomain(domain string) DesktopVerifyOption {
	return func(cfg *desktopVerifyConfig) {
		cfg.sigDomain = domain
	}
}

// WithDesktopTrustKeys supplies an explicit trust key set for VerifyDesktopManifest.
// In production builds (without -tags a4sx_testkeys), supplying this option is refused
// fail-closed with ErrTestKeyRefused, enforcing compiled-in pinned keys only.
// In test builds (-tags a4sx_testkeys), an empty key slice fails closed with ErrUnknownKey.
func WithDesktopTrustKeys(keys []TrustKey) DesktopVerifyOption {
	return func(cfg *desktopVerifyConfig) {
		cfg.hasKeys = true
		cfg.keys = keys
	}
}

// ValidateDesktopURLPath checks §43.3b strict same-origin url_path rules:
// version must be valid SemVer (<X.Y.Z>) and urlPath must match
// ^/cli/<version>/[A-Za-z0-9._-]+$ with no ".." or "." segment, no backslashes,
// no query string, no fragment, no URL scheme, and no authority/host.
func ValidateDesktopURLPath(urlPath, version string) bool {
	if _, err := ParseSemver(version); err != nil {
		return false
	}
	if strings.Contains(urlPath, "..") {
		return false
	}
	prefix := "/cli/" + version + "/"
	if !strings.HasPrefix(urlPath, prefix) {
		return false
	}
	rest := urlPath[len(prefix):]
	return rest != "" && rest != "." && desktopFilenameRE.MatchString(rest)
}

// SelectArtifact returns the verified DesktopArtifact for a known artifact key.
// Well-formed unknown keys present in the manifest are ignored by callers selecting
// only keys they recognize (§43.3b forward compatibility).
func (m *DesktopManifest) SelectArtifact(knownKey string) (DesktopArtifact, error) {
	if m == nil || m.Artifacts == nil || !desktopArtifactKeyRE.MatchString(knownKey) {
		return DesktopArtifact{}, ErrTargetNotFound
	}
	art, ok := m.Artifacts[knownKey]
	if !ok {
		return DesktopArtifact{}, fmt.Errorf("%w: %s", ErrTargetNotFound, knownKey)
	}
	return art, nil
}

// extractBaseReleaseVersion reads the SemVer "version" field from already-verified
// base release manifest bytes so desktop.json is cryptographically bound to both
// sha256(verifiedReleaseRaw) and the base release manifest's version (§43.3b).
func extractBaseReleaseVersion(verifiedReleaseRaw []byte) (string, error) {
	if len(verifiedReleaseRaw) == 0 {
		return "", ErrMissingInput
	}
	if len(verifiedReleaseRaw) > MaxManifestBytes {
		return "", ErrOversized
	}
	var head struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(verifiedReleaseRaw, &head); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if _, err := ParseSemver(head.Version); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	return head.Version, nil
}

// VerifyDesktopManifest verifies a §43.3b signed desktop release manifest (desktop.json +
// desktop.json.sig) bound to the already-verified base release manifest bytes
// (verifiedReleaseRaw). It derives both the expected release_manifest_sha256 and base
// release version directly from verifiedReleaseRaw (never trusting a caller-supplied hash
// string); if expectedVersion is non-empty it is also cross-checked against the base
// release version and desktop.json version.
//
// It verifies the detached RS256 signature over DesktopSigDomain + manifestBytes against
// the pinned production release keys BEFORE parsing any JSON of desktop.json, then enforces
// canonical ASCII JSON, closed top-level and descriptor schemas, schema_version == 1 (exact
// 7 keys, AppVersion == "") or schema_version == 2 (exact 8 keys, required strict SemVer
// 2.0.0 AppVersion), version binding, release_manifest_sha256 binding, issued_at freshness
// (180d past / 24h future relative to now), 1..8 entries matching
// ^[a-z0-9]+(-[a-z0-9]+){1,5}$, 1..512 MiB size, 64-hex sha256, and strict same-origin
// /cli/<version>/[A-Za-z0-9._-]+ url_path without "..".
func VerifyDesktopManifest(
	manifestBytes, sigBytes, verifiedReleaseRaw []byte,
	expectedVersion string,
	now time.Time,
	opts ...DesktopVerifyOption,
) (*DesktopManifest, error) {
	var cfg desktopVerifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.hasKeys {
		if !testKeysAllowed {
			return nil, ErrTestKeyRefused
		}
		if len(cfg.keys) == 0 {
			return nil, ErrUnknownKey
		}
	}
	baseVersion, err := extractBaseReleaseVersion(verifiedReleaseRaw)
	if err != nil {
		return nil, err
	}
	if expectedVersion != "" {
		if _, err := ParseSemver(expectedVersion); err != nil {
			return nil, err
		}
		if baseVersion != expectedVersion {
			return nil, fmt.Errorf("%w: %s != %s", ErrVersionMismatch, baseVersion, expectedVersion)
		}
	} else {
		expectedVersion = baseVersion
	}
	sigDomain := cfg.sigDomain
	if sigDomain == "" {
		sigDomain = DesktopSigDomain
	}
	matched, err := verifyRS256BeforeParse(sigDomain, manifestBytes, sigBytes, cfg.keys)
	if err != nil {
		return nil, err
	}
	return parseAndValidateDesktopManifest(manifestBytes, verifiedReleaseRaw, expectedVersion, matched, now)
}

func verifyDesktopManifestWithKeys(
	manifestBytes, sigBytes, verifiedReleaseRaw []byte,
	expectedVersion string,
	now time.Time,
	keys []TrustKey,
) (*DesktopManifest, error) {
	baseVersion, err := extractBaseReleaseVersion(verifiedReleaseRaw)
	if err != nil {
		return nil, err
	}
	if expectedVersion != "" {
		if _, err := ParseSemver(expectedVersion); err != nil {
			return nil, err
		}
		if baseVersion != expectedVersion {
			return nil, fmt.Errorf("%w: %s != %s", ErrVersionMismatch, baseVersion, expectedVersion)
		}
	} else {
		expectedVersion = baseVersion
	}
	matched, err := verifyRS256WithKeys(DesktopSigDomain, manifestBytes, sigBytes, keys)
	if err != nil {
		return nil, err
	}
	return parseAndValidateDesktopManifest(manifestBytes, verifiedReleaseRaw, expectedVersion, matched, now)
}

func parseAndValidateDesktopManifest(
	manifestBytes, verifiedReleaseRaw []byte,
	expectedVersion string,
	matched TrustKey,
	now time.Time,
) (*DesktopManifest, error) {
	var m DesktopManifest
	if err := decodeStrictJSON(manifestBytes, &m); err != nil {
		return nil, err
	}
	if err := verifyCanonicalJSON(manifestBytes, &m); err != nil {
		return nil, err
	}
	switch m.SchemaVersion {
	case DesktopSchemaVersion:
		if m.AppVersion != "" {
			return nil, ErrInvalidManifest
		}
	case DesktopSchemaVersionV2:
		if _, err := ParseAppVersion(m.AppVersion); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
		}
	default:
		return nil, ErrInvalidManifest
	}
	if !keyIDRE.MatchString(m.KeyID) || m.KeyID != matched.KeyID {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, m.KeyID)
	}
	if m.Alg != SigAlgRS256 || m.Alg != matched.Alg {
		return nil, ErrInvalidManifest
	}
	if err := validateIssuedAt(m.IssuedAt, now); err != nil {
		return nil, err
	}
	if _, err := ParseSemver(m.Version); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if m.Version != expectedVersion {
		return nil, fmt.Errorf("%w: %s != %s", ErrVersionMismatch, m.Version, expectedVersion)
	}
	if !hexSHA256RE.MatchString(m.ReleaseManifestSHA256) {
		return nil, ErrInvalidManifest
	}
	wantRelSHA := sha256Hex(verifiedReleaseRaw)
	if subtle.ConstantTimeCompare([]byte(m.ReleaseManifestSHA256), []byte(wantRelSHA)) != 1 {
		return nil, ErrManifestHashMismatch
	}
	if len(m.Artifacts) < 1 || len(m.Artifacts) > MaxDesktopEntries {
		return nil, ErrInvalidManifest
	}
	for key, art := range m.Artifacts {
		if !desktopArtifactKeyRE.MatchString(key) {
			return nil, ErrInvalidManifest
		}
		if !hexSHA256RE.MatchString(art.SHA256) {
			return nil, ErrInvalidManifest
		}
		if art.Size < 1 || art.Size > MaxDesktopArtifactBytes {
			return nil, ErrInvalidManifest
		}
		if !ValidateDesktopURLPath(art.URLPath, m.Version) {
			return nil, ErrInvalidManifest
		}
	}
	return &m, nil
}

// DesktopArtifactKeyForPlatform maps a target OS/arch pair to the §43.3b desktop
// artifact key. macOS targets (darwin/arm64, darwin/amd64, darwin/x64, darwin/universal)
// map to DesktopKeyMacOSUniversalAppTar; Windows x64 targets (windows/amd64, windows/x64)
// map to DesktopKeyWindowsX64AppZip. Unsupported platforms fail closed with ErrTargetNotFound.
func DesktopArtifactKeyForPlatform(goos, goarch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "darwin", "macos":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "arm64", "amd64", "x64", "universal":
			return DesktopKeyMacOSUniversalAppTar, nil
		}
	case "windows":
		switch strings.ToLower(strings.TrimSpace(goarch)) {
		case "amd64", "x64":
			return DesktopKeyWindowsX64AppZip, nil
		}
	}
	return "", fmt.Errorf("%w: %s/%s", ErrTargetNotFound, goos, goarch)
}

// VerifyDesktopManifestWithPolicy verifies a §43.3b signed desktop release manifest bound
// to verifiedReleaseRaw (N1) and then enforces CheckVersionPolicy against currentVersion,
// ReleaseFloor, and allowDowngrade (N2) fail-closed.
func VerifyDesktopManifestWithPolicy(
	manifestBytes, sigBytes, verifiedReleaseRaw []byte,
	currentVersion, expectedVersion string,
	allowDowngrade bool,
	now time.Time,
	opts ...DesktopVerifyOption,
) (*DesktopManifest, error) {
	m, err := VerifyDesktopManifest(manifestBytes, sigBytes, verifiedReleaseRaw, expectedVersion, now, opts...)
	if err != nil {
		return nil, err
	}
	if err := CheckVersionPolicy(currentVersion, m.Version, allowDowngrade); err != nil {
		return nil, err
	}
	return m, nil
}

// CheckDesktopUpgrade enforces §43.3b fail-closed SemVer 2.0.0 anti-downgrade rules for
// desktop application auto-updates. It refuses whenever manifest is nil,
// manifest.SchemaVersion != DesktopSchemaVersionV2 (schema_version 1 cannot prove
// app_version), either version fails strict SemVer 2.0.0 parsing, or
// manifest.AppVersion <= installedAppVersion (equal returns ErrAlreadyCurrent, lower
// returns ErrDowngrade; build metadata is ignored in precedence).
func CheckDesktopUpgrade(manifest *DesktopManifest, installedAppVersion string) error {
	if manifest == nil {
		return ErrInvalidManifest
	}
	if manifest.SchemaVersion != DesktopSchemaVersionV2 {
		return fmt.Errorf("%w: schema_version=%d", ErrInvalidManifest, manifest.SchemaVersion)
	}
	cmp, err := CompareAppVersion(manifest.AppVersion, installedAppVersion)
	if err != nil {
		return err
	}
	if cmp < 0 {
		return fmt.Errorf("%w: %s < %s", ErrDowngrade, manifest.AppVersion, installedAppVersion)
	}
	if cmp == 0 {
		return fmt.Errorf("%w: %s == %s", ErrAlreadyCurrent, manifest.AppVersion, installedAppVersion)
	}
	return nil
}

// VerifyDesktopArtifactBytes checks a downloaded desktop artifact's exact byte length
// and SHA-256 digest against art (§43.3b).
func VerifyDesktopArtifactBytes(data []byte, art DesktopArtifact) error {
	if art.Size < 1 || art.Size > MaxDesktopArtifactBytes || !hexSHA256RE.MatchString(art.SHA256) {
		return ErrInvalidManifest
	}
	if int64(len(data)) != art.Size {
		return ErrArtifactMismatch
	}
	got := sha256Hex(data)
	if subtle.ConstantTimeCompare([]byte(got), []byte(art.SHA256)) != 1 {
		return ErrArtifactMismatch
	}
	return nil
}
