package release

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"time"
)

const (
	// BinariesSigDomain is the domain prefix for signed binaries manifests.
	BinariesSigDomain = "a4sx-cli-binaries/v1\n"

	// SigAlgRS256 is the only accepted manifest signature algorithm.
	SigAlgRS256 = "RS256"

	// MaxManifestBytes matches cli/amdx.py RELEASE_BODY_MAX (64 KiB).
	MaxManifestBytes = 64 * 1024

	// MaxArtifactBytes matches tools/cli_release_sign.py parse_binaries max size (256 MiB).
	MaxArtifactBytes = 256 * 1024 * 1024

	// MaxBinariesEntries matches tools/cli_release_sign.py parse_binaries (1..12).
	MaxBinariesEntries = 12

	// MinRSABits is the minimum accepted RSA modulus bit length.
	MinRSABits = 2048

	// ReleaseIssuedMaxAge matches cli/amdx.py RELEASE_ISSUED_MAX_AGE_S (180 days).
	ReleaseIssuedMaxAge = 180 * 24 * time.Hour

	// ReleaseIssuedMaxSkew matches cli/amdx.py RELEASE_ISSUED_MAX_SKEW_S (1 day).
	ReleaseIssuedMaxSkew = 24 * time.Hour
)

var (
	ErrMissingInput         = errors.New("missing_input")
	ErrOversized            = errors.New("oversized_manifest")
	ErrInvalidSig           = errors.New("invalid_signature")
	ErrBadSignature         = errors.New("bad_signature")
	ErrUnknownKey           = errors.New("unknown_key")
	ErrTestKeyRefused       = errors.New("test_key_refused")
	ErrInvalidManifest      = errors.New("invalid_manifest")
	ErrStaleManifest        = errors.New("stale_manifest")
	ErrVersionMismatch      = errors.New("version_mismatch")
	ErrManifestHashMismatch = errors.New("manifest_hash_mismatch")
	ErrTargetNotFound       = errors.New("target_not_found")
	ErrArtifactMismatch     = errors.New("artifact_mismatch")
	ErrInvalidVersion       = errors.New("invalid_version")
	ErrBelowFloor           = errors.New("below_floor")
	ErrDowngrade            = errors.New("downgrade")
	ErrAlreadyCurrent       = errors.New("already_current")
)

var (
	hexSHA256RE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyIDRE          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	issuedAtRE       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	sigB64uRE        = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	binaryKeyRE      = regexp.MustCompile(`^(linux|macos|windows)-(x64|arm64)$`)
	runtimeVersionRE = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\+[0-9]{8}$`)
	runtimeArchRE    = regexp.MustCompile(`^macos-(?:arm64|x86_64)$`)
)

// TrustKey is a pinned RSA public key JWK entry.
type TrustKey struct {
	KeyID string
	Kty   string
	Alg   string
	N     string // base64url modulus, no padding
	E     string // base64url exponent, no padding
	Role  string // "primary" or "backup"
	Test  bool
}

// TestKeysAllowed reports whether this binary was built with -tags a4sx_testkeys.
func TestKeysAllowed() bool {
	return testKeysAllowed
}

// PinnedTrustKeys returns a defensive copy of the generated production trust set.
func PinnedTrustKeys() []TrustKey {
	out := make([]TrustKey, len(pinnedTrustKeys))
	copy(out, pinnedTrustKeys)
	return out
}

// RSAPublicKey decodes and validates a TrustKey's RSA public key material.
func (k TrustKey) RSAPublicKey() (*rsa.PublicKey, error) {
	if k.KeyID == "" || k.Kty != "RSA" || k.Alg != SigAlgRS256 {
		return nil, ErrUnknownKey
	}
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nb) == 0 {
		return nil, ErrInvalidManifest
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eb) == 0 || len(eb) > 8 {
		return nil, ErrInvalidManifest
	}
	n := new(big.Int).SetBytes(nb)
	if n.BitLen() < MinRSABits {
		return nil, ErrInvalidManifest
	}
	eBig := new(big.Int).SetBytes(eb)
	if !eBig.IsInt64() {
		return nil, ErrInvalidManifest
	}
	e := eBig.Int64()
	if e < 3 || e%2 == 0 || e > int64(^uint(0)>>1) {
		return nil, ErrInvalidManifest
	}
	return &rsa.PublicKey{N: n, E: int(e)}, nil
}

// NextKey is an optional key-rotation announcement entry in ReleaseManifest.
// Extra fields on next_keys entries are accepted (matching Python 0.59.192 release_manifest_parse).
type NextKey struct {
	Alg   string         `json:"alg"`
	E     string         `json:"e,omitempty"`
	KeyID string         `json:"key_id"`
	Kty   string         `json:"kty,omitempty"`
	N     string         `json:"n,omitempty"`
	Extra map[string]any `json:"-"`
}

// ReleaseManifest is the verified contents of a4sx-cli-release.json.
// Field set matches Python 0.59.192 release_manifest_parse:
// {alg, files, ipc_proxy_sha, issued_at, key_id, next_keys (optional), runtime (optional), version}.
type ReleaseManifest struct {
	Alg         string            `json:"alg"`
	Files       map[string]string `json:"files"`
	IPCProxySHA string            `json:"ipc_proxy_sha"`
	IssuedAt    string            `json:"issued_at"`
	KeyID       string            `json:"key_id"`
	NextKeys    []NextKey         `json:"next_keys,omitempty"`
	Runtime     map[string]string `json:"runtime,omitempty"`
	Version     string            `json:"version"`
}

// BinaryArtifact describes one platform archive inside a4sx-cli-binaries.json.
// Field order matches canonical JSON key sorting (sha256, size, url_path).
type BinaryArtifact struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	URLPath string `json:"url_path"`
}

// BinariesManifest is the verified contents of a4sx-cli-binaries.json.
// Field order matches canonical JSON key sorting (alg, binaries, issued_at, key_id,
// release_manifest_sha256, version).
type BinariesManifest struct {
	Alg                   string                    `json:"alg"`
	Binaries              map[string]BinaryArtifact `json:"binaries"`
	IssuedAt              string                    `json:"issued_at"`
	KeyID                 string                    `json:"key_id"`
	ReleaseManifestSHA256 string                    `json:"release_manifest_sha256"`
	Version               string                    `json:"version"`
}

// PlatformKey maps Go runtime.GOOS/runtime.GOARCH to the binaries manifest key
// (<linux|macos|windows>-<x64|arm64>).
func PlatformKey(goos, goarch string) (string, error) {
	var osPart string
	switch goos {
	case "linux":
		osPart = "linux"
	case "darwin":
		osPart = "macos"
	case "windows":
		osPart = "windows"
	default:
		return "", fmt.Errorf("%w: %s/%s", ErrTargetNotFound, goos, goarch)
	}
	var archPart string
	switch goarch {
	case "amd64":
		archPart = "x64"
	case "arm64":
		archPart = "arm64"
	default:
		return "", fmt.Errorf("%w: %s/%s", ErrTargetNotFound, goos, goarch)
	}
	return osPart + "-" + archPart, nil
}

// ExpectedURLPath returns the exact canonical url_path required by tools/cli_release_sign.py.
func ExpectedURLPath(version, platformKey string) string {
	ext := ".tar.gz"
	if strings.HasPrefix(platformKey, "windows-") {
		ext = ".zip"
	}
	return "/cli/" + version + "/a4sx-" + platformKey + ext
}

// Artifact returns the verified BinaryArtifact for the given Go GOOS/GOARCH pair.
func (m *BinariesManifest) Artifact(goos, goarch string) (BinaryArtifact, error) {
	if m == nil || m.Binaries == nil {
		return BinaryArtifact{}, ErrTargetNotFound
	}
	key, err := PlatformKey(goos, goarch)
	if err != nil {
		return BinaryArtifact{}, err
	}
	art, ok := m.Binaries[key]
	if !ok {
		return BinaryArtifact{}, fmt.Errorf("%w: %s", ErrTargetNotFound, key)
	}
	return art, nil
}

// DecodeSig decodes a detached base64url-no-padding .sig file payload.
func DecodeSig(sigBytes []byte) ([]byte, error) {
	if len(sigBytes) == 0 {
		return nil, ErrMissingInput
	}
	if len(sigBytes) > MaxManifestBytes {
		return nil, ErrOversized
	}
	s := strings.TrimSpace(string(sigBytes))
	if s == "" || !sigB64uRE.MatchString(s) {
		return nil, ErrInvalidSig
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return nil, ErrInvalidSig
	}
	return raw, nil
}

// EncodeSig encodes raw signature bytes into the detached .sig file format.
func EncodeSig(rawSig []byte) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString(rawSig) + "\n")
}

// verifyRS256BeforeParse verifies the RS256 signature over domain + rawJSON
// against the compiled-in pinned trust keys BEFORE any JSON decoding occurs.
// Caller-supplied keys are refused unless built with -tags a4sx_testkeys.
func verifyRS256BeforeParse(domain string, rawJSON, sigBytes []byte, keys []TrustKey) (TrustKey, error) {
	if !testKeysAllowed {
		if len(keys) > 0 {
			return TrustKey{}, ErrTestKeyRefused
		}
		keys = PinnedTrustKeys()
	} else if keys == nil {
		keys = PinnedTrustKeys()
	}
	return verifyRS256WithKeys(domain, rawJSON, sigBytes, keys)
}

// verifyRS256WithKeys performs the actual signature verification against an explicit key set.
// Unexported so production callers can only go through verifyRS256BeforeParse (pinned keys only),
// while white-box package tests can exercise every verification path in default builds without skips.
func verifyRS256WithKeys(domain string, rawJSON, sigBytes []byte, keys []TrustKey) (TrustKey, error) {
	if len(rawJSON) == 0 || len(sigBytes) == 0 {
		return TrustKey{}, ErrMissingInput
	}
	if len(rawJSON) > MaxManifestBytes || len(sigBytes) > MaxManifestBytes {
		return TrustKey{}, ErrOversized
	}
	rawSig, err := DecodeSig(sigBytes)
	if err != nil {
		return TrustKey{}, err
	}
	if len(keys) == 0 {
		return TrustKey{}, ErrUnknownKey
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(rawJSON)
	digest := h.Sum(nil)

	for _, k := range keys {
		pub, err := k.RSAPublicKey()
		if err != nil {
			continue
		}
		if len(rawSig) != pub.Size() {
			continue
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, rawSig); err == nil {
			if k.Test && !testKeysAllowed {
				return TrustKey{}, fmt.Errorf("%w: %s", ErrTestKeyRefused, k.KeyID)
			}
			return k, nil
		}
	}
	return TrustKey{}, ErrBadSignature
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrInvalidManifest
	}
	return nil
}

func validateIssuedAt(s string, now time.Time) error {
	if !issuedAtRE.MatchString(s) {
		return ErrInvalidManifest
	}
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ErrInvalidManifest
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ts.Before(now.Add(-ReleaseIssuedMaxAge)) || ts.After(now.Add(ReleaseIssuedMaxSkew)) {
		return fmt.Errorf("%w: %s", ErrStaleManifest, s)
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// VerifyReleaseManifest verifies the RS256 signature over ReleaseSigDomain + rawJSON
// BEFORE parsing JSON, enforces canonical ASCII JSON and freshness against time.Now(),
// and validates all manifest fields and key_id binding.
func VerifyReleaseManifest(rawJSON, sigBytes []byte, keys []TrustKey) (*ReleaseManifest, error) {
	return VerifyReleaseManifestAt(rawJSON, sigBytes, time.Now().UTC(), keys)
}

// VerifyReleaseManifestAt is VerifyReleaseManifest with an explicit reference clock.
func VerifyReleaseManifestAt(rawJSON, sigBytes []byte, now time.Time, keys []TrustKey) (*ReleaseManifest, error) {
	matched, err := verifyRS256BeforeParse(ReleaseSigDomain, rawJSON, sigBytes, keys)
	if err != nil {
		return nil, err
	}
	return parseAndValidateReleaseManifest(rawJSON, matched, now)
}

func verifyReleaseManifestWithKeys(rawJSON, sigBytes []byte, now time.Time, keys []TrustKey) (*ReleaseManifest, error) {
	matched, err := verifyRS256WithKeys(ReleaseSigDomain, rawJSON, sigBytes, keys)
	if err != nil {
		return nil, err
	}
	return parseAndValidateReleaseManifest(rawJSON, matched, now)
}

func parseAndValidateReleaseManifest(rawJSON []byte, matched TrustKey, now time.Time) (*ReleaseManifest, error) {
	// Parse generically first so we enforce exact Python 0.59.192 canonical JSON
	// (sorted keys, compact separators, ASCII printable) while accepting optional
	// `runtime`, empty `next_keys: []`, and extra fields inside `next_keys` entries.
	if !isASCIIPrintable(rawJSON) {
		return nil, ErrInvalidManifest
	}
	var generic map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrInvalidManifest
	}
	if err := verifyCanonicalJSON(rawJSON, generic); err != nil {
		return nil, err
	}

	allowedTop := map[string]bool{
		"version": true, "files": true, "ipc_proxy_sha": true,
		"issued_at": true, "key_id": true, "alg": true,
		"next_keys": true, "runtime": true,
	}
	for k := range generic {
		if !allowedTop[k] {
			return nil, ErrInvalidManifest
		}
	}

	strField := func(k string) (string, bool) {
		v, ok := generic[k]
		if !ok {
			return "", false
		}
		s, ok := v.(string)
		return s, ok
	}

	m := ReleaseManifest{}
	var ok bool
	if m.Alg, ok = strField("alg"); !ok {
		return nil, ErrInvalidManifest
	}
	if m.KeyID, ok = strField("key_id"); !ok {
		return nil, ErrInvalidManifest
	}
	if m.Version, ok = strField("version"); !ok {
		return nil, ErrInvalidManifest
	}
	if m.IssuedAt, ok = strField("issued_at"); !ok {
		return nil, ErrInvalidManifest
	}
	if m.IPCProxySHA, ok = strField("ipc_proxy_sha"); !ok {
		return nil, ErrInvalidManifest
	}

	if !keyIDRE.MatchString(m.KeyID) || m.KeyID != matched.KeyID {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, m.KeyID)
	}
	if m.Alg != SigAlgRS256 || m.Alg != matched.Alg {
		return nil, ErrInvalidManifest
	}
	if _, err := ParseSemver(m.Version); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if err := validateIssuedAt(m.IssuedAt, now); err != nil {
		return nil, err
	}

	rawFiles, ok := generic["files"].(map[string]any)
	if !ok || len(rawFiles) != 2 {
		return nil, ErrInvalidManifest
	}
	m.Files = make(map[string]string, 2)
	for fk, fv := range rawFiles {
		fs, ok := fv.(string)
		if !ok {
			return nil, ErrInvalidManifest
		}
		m.Files[fk] = fs
	}
	amdxSHA, ok1 := m.Files["amdx.py"]
	ipcSHA, ok2 := m.Files["ipc_proxy.py"]
	if !ok1 || !ok2 || !hexSHA256RE.MatchString(amdxSHA) || !hexSHA256RE.MatchString(ipcSHA) {
		return nil, ErrInvalidManifest
	}
	if !hexSHA256RE.MatchString(m.IPCProxySHA) || m.IPCProxySHA != ipcSHA {
		return nil, ErrInvalidManifest
	}

	// Optional `runtime` field (Python 0.59.192 _runtime_field_ok):
	// dict with "version" matching RUNTIME_VERSION_RE and >= 1 macos-(arm64|x86_64) sha256.
	if rawRT, hasRT := generic["runtime"]; hasRT {
		rtMap, ok := rawRT.(map[string]any)
		if !ok || len(rtMap) < 2 {
			return nil, ErrInvalidManifest
		}
		rtVer, ok := rtMap["version"].(string)
		if !ok || !runtimeVersionRE.MatchString(rtVer) {
			return nil, ErrInvalidManifest
		}
		m.Runtime = make(map[string]string, len(rtMap))
		for rk, rv := range rtMap {
			rs, ok := rv.(string)
			if !ok {
				return nil, ErrInvalidManifest
			}
			if rk != "version" {
				if !runtimeArchRE.MatchString(rk) || !hexSHA256RE.MatchString(rs) {
					return nil, ErrInvalidManifest
				}
			}
			m.Runtime[rk] = rs
		}
	}

	// Optional `next_keys` list (may be empty []; entries may carry extra fields like role/not_before).
	if rawNK, hasNK := generic["next_keys"]; hasNK {
		nkSlice, ok := rawNK.([]any)
		if !ok {
			return nil, ErrInvalidManifest
		}
		m.NextKeys = make([]NextKey, 0, len(nkSlice))
		for _, item := range nkSlice {
			nkMap, ok := item.(map[string]any)
			if !ok {
				return nil, ErrInvalidManifest
			}
			kid, ok1 := nkMap["key_id"].(string)
			alg, ok2 := nkMap["alg"].(string)
			if !ok1 || !ok2 || !keyIDRE.MatchString(kid) || alg == "" {
				return nil, ErrInvalidManifest
			}
			nk := NextKey{KeyID: kid, Alg: alg}
			if s, ok := nkMap["kty"].(string); ok {
				nk.Kty = s
			}
			if s, ok := nkMap["n"].(string); ok {
				nk.N = s
			}
			if s, ok := nkMap["e"].(string); ok {
				nk.E = s
			}
			for ek, ev := range nkMap {
				switch ek {
				case "key_id", "alg", "kty", "n", "e":
				default:
					if nk.Extra == nil {
						nk.Extra = map[string]any{}
					}
					nk.Extra[ek] = ev
				}
			}
			m.NextKeys = append(m.NextKeys, nk)
		}
	}

	return &m, nil
}

func isASCIIPrintable(raw []byte) bool {
	for _, b := range raw {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func verifyCanonicalJSON(raw []byte, v any) error {
	if !isASCIIPrintable(raw) {
		return ErrInvalidManifest
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ErrInvalidManifest
	}
	canon := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if !bytes.Equal(canon, raw) {
		return ErrInvalidManifest
	}
	return nil
}

// VerifyBinariesManifest verifies the RS256 signature over BinariesSigDomain + rawBinJSON
// BEFORE parsing JSON, enforces canonical ASCII JSON matching tools/cli_release_sign.py
// parse_binaries, verifies freshness against time.Now(), binding to sha256(verifiedReleaseRaw)
// and expectedVersion, and validates every <linux|macos|windows>-<x64|arm64> artifact entry.
func VerifyBinariesManifest(rawBinJSON, sigBytes []byte, verifiedReleaseRaw []byte, expectedVersion string, keys []TrustKey) (*BinariesManifest, error) {
	return VerifyBinariesManifestAt(rawBinJSON, sigBytes, verifiedReleaseRaw, expectedVersion, time.Now().UTC(), keys)
}

// VerifyBinariesManifestAt is VerifyBinariesManifest with an explicit reference clock.
func VerifyBinariesManifestAt(rawBinJSON, sigBytes []byte, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []TrustKey) (*BinariesManifest, error) {
	if len(verifiedReleaseRaw) == 0 {
		return nil, ErrMissingInput
	}
	if len(verifiedReleaseRaw) > MaxManifestBytes {
		return nil, ErrOversized
	}
	if _, err := ParseSemver(expectedVersion); err != nil {
		return nil, err
	}
	matched, err := verifyRS256BeforeParse(BinariesSigDomain, rawBinJSON, sigBytes, keys)
	if err != nil {
		return nil, err
	}
	return parseAndValidateBinariesManifest(rawBinJSON, verifiedReleaseRaw, expectedVersion, matched, now)
}

func verifyBinariesManifestWithKeys(rawBinJSON, sigBytes []byte, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []TrustKey) (*BinariesManifest, error) {
	if len(verifiedReleaseRaw) == 0 {
		return nil, ErrMissingInput
	}
	if len(verifiedReleaseRaw) > MaxManifestBytes {
		return nil, ErrOversized
	}
	if _, err := ParseSemver(expectedVersion); err != nil {
		return nil, err
	}
	matched, err := verifyRS256WithKeys(BinariesSigDomain, rawBinJSON, sigBytes, keys)
	if err != nil {
		return nil, err
	}
	return parseAndValidateBinariesManifest(rawBinJSON, verifiedReleaseRaw, expectedVersion, matched, now)
}

func parseAndValidateBinariesManifest(rawBinJSON, verifiedReleaseRaw []byte, expectedVersion string, matched TrustKey, now time.Time) (*BinariesManifest, error) {
	var m BinariesManifest
	if err := decodeStrictJSON(rawBinJSON, &m); err != nil {
		return nil, err
	}
	if err := verifyCanonicalJSON(rawBinJSON, &m); err != nil {
		return nil, err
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
	if len(m.Binaries) < 1 || len(m.Binaries) > MaxBinariesEntries {
		return nil, ErrInvalidManifest
	}
	for key, art := range m.Binaries {
		if !binaryKeyRE.MatchString(key) {
			return nil, ErrInvalidManifest
		}
		if !hexSHA256RE.MatchString(art.SHA256) {
			return nil, ErrInvalidManifest
		}
		if art.Size < 1 || art.Size > MaxArtifactBytes {
			return nil, ErrInvalidManifest
		}
		if strings.Contains(art.URLPath, "..") || art.URLPath != ExpectedURLPath(m.Version, key) {
			return nil, ErrInvalidManifest
		}
	}
	return &m, nil
}

// VerifyArtifactBytes checks a downloaded binary's exact size and SHA-256 against art.
func VerifyArtifactBytes(data []byte, art BinaryArtifact) error {
	if art.Size < 1 || art.Size > MaxArtifactBytes || !hexSHA256RE.MatchString(art.SHA256) {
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
