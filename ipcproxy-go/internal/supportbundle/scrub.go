package supportbundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

var (
	// Strict allowlist validators.
	semverRx     = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}(-[A-Za-z0-9.-]{1,24})?$`)
	dottedQuadRx = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}(?:\.\d{1,5})?$`)
	localeRx     = regexp.MustCompile(`^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8}){0,2}$`)
	sha256HexRx  = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// Layer-2 scrub regexes (matching ui-spike/status/actions.go + extra secrets).
	ansiEscapeRx     = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	pemPrivateKeyRx  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemHeaderRx      = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE|RSA|EC|OPENSSH)`)
	urlRx            = regexp.MustCompile(`(?i)(?:https?|wss?|a4sx)://[^\s"'<>)\]]+`)
	authHeaderRx     = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token)\s+[^\s"',;}\]]+`)
	bearerWordRx     = regexp.MustCompile(`(?i)\b(bearer|basic)[\x20\t]+['"]?[^\s'",;}\]\\]+`)
	jsonSecretKV     = regexp.MustCompile(`(?i)("(?:[a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|cell[_-]?key|join[_-]?key|private[_-]?key|pairing[_-]?code|cell[_-]?code|claim[_-]?code|invite[_-]?code|one[_-]?time[_-]?code|authorization|credential|cookie|jwt|session[_-]?key|bearer|sign[_-]?in[_-]?url|signin[_-]?url|login[_-]?url|auth[_-]?url)[a-z0-9_.-]*)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
	plainSecretKV    = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|cell[_-]?key|join[_-]?key|private[_-]?key|pairing[_-]?code|cell[_-]?code|claim[_-]?code|invite[_-]?code|one[_-]?time[_-]?code|authorization|credential|cookie|jwt|session[_-]?key|sign[_-]?in[_-]?url|signin[_-]?url|login[_-]?url|auth[_-]?url)[a-z0-9_.-]*\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	jwtRx            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	prefixedTokenRx  = regexp.MustCompile(`a4sx_(?:tok|key|sec|pat|join|mpc|mcc|mcl|minv|mpt|rt)_[A-Za-z0-9._-]*|\b(?:amdx_[A-Za-z0-9._-]{4,}|(?:ge_(?:read|emit|admin|tok|reg|sess)|clm|tok|pat|gh[pousr]|github_pat|xox[abpr]|sk_live|sk_test|pk_live|pk_test)_[A-Za-z0-9._-]{2,})\b|\b(?:sk|tok|key|sec)-[A-Za-z0-9._-]{8,}\b|(?i)OPENCODE_SERVER_PASSWORD`)
	pairingCodeRx    = regexp.MustCompile(`\b[A-Z0-9]{4}-[A-Z0-9]{4}\b`)
	longTokenRx      = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
	scrubWinPathRx   = regexp.MustCompile(`[A-Za-z]:(?:\\[^\s"'<>|;,}\])]*|/[A-Za-z0-9._-][^\s"'<>|;,}\])]*)`)
	scrubUNCPathRx   = regexp.MustCompile(`\\\\[^\s"'<>|;,}\])]+`)
	scrubPOSIXPathRx = regexp.MustCompile(`/(?:home|Users|tmp|var|etc|root|opt|private)/[^\s"'<>|;,}\])]*`)

	// Layer-3 scan-only regexes.
	scanBearerRx         = regexp.MustCompile(`(?i)\bbearer[\x20\t]+['"]?[^\s'",;}\]\\]+`)
	scanBasicOrTokenAuth = regexp.MustCompile(`(?i)\b(?:basic[\x20\t]+['"]?[A-Za-z0-9+/=]{8,}|authorization\s*[:=]\s*token[\x20\t]+['"]?[^\s"',;}\]\\]+)`)
	scanWindowsSIDRx     = regexp.MustCompile(`\bS-1-\d+-\d+(?:-\d+)+\b`)
	scanEmailRx          = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	scanMeshOrInsRx      = regexp.MustCompile(`\b(?:msh|ins)_[A-Za-z0-9_-]{3,}\b`)
	scanAgentIDRx        = regexp.MustCompile(`\bI[A-Za-z0-9_-]{43}\b`)
	scanUUIDRx           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	scanWinPathRx        = regexp.MustCompile(`[A-Za-z]:\\|[A-Za-z]:/[A-Za-z0-9._-]`)
	scanUNCPathRx        = regexp.MustCompile(`\\\\[^\s\\]+`)
	scanPOSIXPathRx      = regexp.MustCompile(`/(?:home|Users|tmp|var|etc|root|opt|private)/`)
	scanIPv4Rx           = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	scanIPv6Rx           = regexp.MustCompile(`(?i)(?:[0-9a-f]{1,4}:){2,}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4})?|::[0-9a-f]{1,4}`)
	scanHostnameRx       = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|app|ai|de|local|internal|invalid|lan|home|corp|test|example|arpa|gov|edu|uk|eu|co)\b`)
	scanCreatedUTCRx     = regexp.MustCompile(`20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}Z`)
	scanCookieOrPassKV   = regexp.MustCompile(`(?i)\b(?:set-cookie|cookie|password|passwd)\s*[:=]\s*[^\s,;}\]]+`)

	// Matches JSON/TXT version field values that may validly resemble dotted quads.
	jsonVersionFieldRx  = regexp.MustCompile(`("(?:webview2_version|app_version|cli_version|version)"\s*:\s*")([^"]*)(")`)
	txtVersionFieldRx   = regexp.MustCompile(`(?m)^([ \t]*(?:webview2_version|app_version|cli_version|version|[a-z-]+_version)\s*[:=]\s*)([0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9.-]{1,24})?)$`)
	txtHarnessVersionRx = regexp.MustCompile(`(?m)^(harness\.[a-z-]+:[^\n]*?\bversion=)([0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9.-]{1,24})?)$`)
)

// HiddenChar reports control, bidi, zero-width, variation-selector, and non-printing
// spacing runes that can split tokens or disguise text.
func HiddenChar(r rune) bool {
	if r == '\n' || r == '\t' || r == ' ' {
		return false
	}
	if r == utf8.RuneError || r == 0x00a0 || r == 0x2003 || r == 0x00ad ||
		r == 0x061c || r == 0x17b4 || r == 0x17b5 || r == 0xfeff ||
		(r >= 0x180b && r <= 0x180f) ||
		(r >= 0x2000 && r <= 0x200f) ||
		(r >= 0x202a && r <= 0x202f) ||
		(r >= 0x2060 && r <= 0x206f) ||
		(r >= 0xfff0 && r <= 0xfffb) ||
		(r >= 0x1bca0 && r <= 0x1bca3) ||
		(r >= 0x1d173 && r <= 0x1d17a) ||
		(r >= 0xe0000 && r <= 0xe0fff) {
		return true
	}
	return unicode.IsControl(r) || redact.Hidden(r)
}

// stripForScan removes all hidden, zero-width, NBSP, em-space, bidi, control,
// and replacement characters so obfuscated/split secrets become contiguous.
func stripForScan(s string) string {
	if !strings.ContainsFunc(s, HiddenChar) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if HiddenChar(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ScrubString applies Layer-2 defense-in-depth scrubbing to any string.
func ScrubString(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = ansiEscapeRx.ReplaceAllString(s, "")
	// Strip hidden/zero-width/NBSP/em-space/replacement chars BEFORE token regexes
	// so split tokens (e.g., a4sx_m\u200bpc_... or Bearer \u00a0tok) become contiguous.
	s = stripForScan(s)
	s = redact.Text(s)
	s = pemPrivateKeyRx.ReplaceAllString(s, redact.Mark)
	s = pemHeaderRx.ReplaceAllString(s, redact.Mark)
	s = urlRx.ReplaceAllStringFunc(s, scrubURL)
	s = authHeaderRx.ReplaceAllString(s, "${1}${2} "+redact.Mark)
	s = bearerWordRx.ReplaceAllString(s, "${1} "+redact.Mark)
	s = jsonSecretKV.ReplaceAllString(s, `${1}"`+redact.Mark+`"`)
	s = plainSecretKV.ReplaceAllString(s, "${1}"+redact.Mark)
	s = jwtRx.ReplaceAllString(s, redact.Mark)
	s = prefixedTokenRx.ReplaceAllString(s, redact.Mark)
	s = pairingCodeRx.ReplaceAllString(s, redact.Mark)
	s = scanWindowsSIDRx.ReplaceAllString(s, redact.Mark)
	s = scanEmailRx.ReplaceAllString(s, redact.Mark)
	s = scrubWinPathRx.ReplaceAllString(s, redact.Mark)
	s = scrubUNCPathRx.ReplaceAllString(s, redact.Mark)
	s = scrubPOSIXPathRx.ReplaceAllString(s, redact.Mark)
	s = scanIPv4Rx.ReplaceAllString(s, redact.Mark)
	s = scanIPv6Rx.ReplaceAllString(s, redact.Mark)
	s = longTokenRx.ReplaceAllString(s, redact.Mark)
	// Second pass catches any token newly adjacent after prior replacements.
	s = redact.Text(s)
	s = strings.TrimSpace(s)
	if maxBytes > 0 && len(s) > maxBytes {
		return s[:maxBytes]
	}
	return s
}

func scrubURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return redact.Mark
	}
	host := strings.ToLower(u.Hostname())
	if host != PublicDomain {
		return redact.Mark
	}
	// Strip userinfo, query, fragment, and path — keep only bare origin.
	return u.Scheme + "://" + PublicDomain + "/"
}

// SanitizeVersion returns a validated version string, "dev", or "unknown".
func SanitizeVersion(raw string) string {
	s := strings.TrimSpace(strings.TrimPrefix(stripForScan(raw), "v"))
	if s == "" {
		return "unknown"
	}
	if s == "dev" || s == "unknown" {
		return s
	}
	if len(s) > 40 || strings.Contains(s, "eyJ") || !semverRx.MatchString(s) {
		return "unknown"
	}
	return s
}

// SanitizeDottedQuad returns a validated dotted version quad (or "" if invalid).
func SanitizeDottedQuad(raw string) string {
	s := strings.TrimSpace(stripForScan(raw))
	if s == "" {
		return ""
	}
	if i := strings.IndexByte(s, ' '); i > 0 {
		s = s[:i]
	}
	if len(s) > 28 || !dottedQuadRx.MatchString(s) {
		return ""
	}
	return s
}

// SanitizeLocale returns a validated BCP-47 locale tag or "unknown".
func SanitizeLocale(raw string) string {
	s := strings.TrimSpace(stripForScan(raw))
	s = strings.ReplaceAll(s, "_", "-")
	if i := strings.IndexByte(s, '.'); i > 0 {
		s = s[:i]
	}
	if localeRx.MatchString(s) {
		return s
	}
	return "unknown"
}

// SanitizeCreatedUTC rounds t down to the minute and formats as YYYY-MM-DDTHH:MMZ.
func SanitizeCreatedUTC(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Truncate(time.Minute).Format("2006-01-02T15:04Z")
}

// SanitizeErrorClass returns c if allowlisted, else ErrUnknown.
func SanitizeErrorClass(c ErrorClass) ErrorClass {
	if allowedErrorClasses[c] {
		return c
	}
	return ErrUnknown
}

// MapErrorClass classifies any raw error text into a canonical ErrorClass enum.
// Raw error text is never retained or echoed.
func MapErrorClass(raw string) ErrorClass {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ErrNone
	}
	if c := ErrorClass(s); allowedErrorClasses[c] {
		return c
	}
	switch {
	case strings.Contains(s, "407") || strings.Contains(s, "proxy authentication") || strings.Contains(s, "proxy_auth"):
		return ErrProxyAuthRequired
	case strings.Contains(s, "401") || strings.Contains(s, "unauthorized") || strings.Contains(s, "auth_expired") ||
		strings.Contains(s, "token expired") || strings.Contains(s, "revoked") || strings.Contains(s, "not signed in") ||
		strings.Contains(s, "sign in again") || strings.Contains(s, "expired session"):
		return ErrAuthExpired
	case strings.Contains(s, "x509") || strings.Contains(s, "unknown authority") || strings.Contains(s, "tls") ||
		strings.Contains(s, "certificate") || strings.Contains(s, "bad cert") || strings.Contains(s, "ssl"):
		return ErrTLSError
	case strings.Contains(s, "no such host") || strings.Contains(s, "dns") || strings.Contains(s, "name resolution") ||
		strings.Contains(s, "lookup "):
		return ErrDNSFailed
	case strings.Contains(s, "address already in use") || strings.Contains(s, "port in use") ||
		strings.Contains(s, "port_in_use") || strings.Contains(s, "wsaeaddrinuse") || strings.Contains(s, "eaddrinuse"):
		return ErrPortInUse
	case strings.Contains(s, "enospc") || strings.Contains(s, "no space left") || strings.Contains(s, "disk full") ||
		strings.Contains(s, "disk_full"):
		return ErrDiskFull
	case strings.Contains(s, "clock skew") || strings.Contains(s, "clock_skew") || strings.Contains(s, "mesh_clock_skew") ||
		strings.Contains(s, "time skew"):
		return ErrClockSkew
	case strings.Contains(s, "timeout") || strings.Contains(s, "timed out") || strings.Contains(s, "deadline exceeded") ||
		strings.Contains(s, "i/o timeout"):
		return ErrTimeout
	case strings.Contains(s, "cancel"):
		return ErrCancelled
	case strings.Contains(s, "429") || strings.Contains(s, "rate limit") || strings.Contains(s, "too many requests"):
		return ErrRateLimited
	case strings.Contains(s, "permission denied") || strings.Contains(s, "access denied") ||
		strings.Contains(s, "eacces") || strings.Contains(s, "eperm"):
		return ErrPermissionDenied
	case strings.Contains(s, "missing_cli") || strings.Contains(s, "exe_missing") ||
		strings.Contains(s, "executable file not found") || strings.Contains(s, "cli not found"):
		return ErrMissingCLI
	case strings.Contains(s, "webview2_unsupported") || strings.Contains(s, "unsupported version"):
		return ErrWebView2Unsupported
	case strings.Contains(s, "webview2_missing") || strings.Contains(s, "webview2"):
		return ErrWebView2Missing
	case strings.Contains(s, "corrupt") || strings.Contains(s, "truncated json") || strings.Contains(s, "invalid character"):
		return ErrCorruptState
	case strings.Contains(s, "parse") || strings.Contains(s, "unmarshal"):
		return ErrParseError
	case strings.Contains(s, "incompatible"):
		return ErrIncompatibleHarness
	case strings.Contains(s, "not found") || strings.Contains(s, "enoent"):
		return ErrNotFound
	case strings.Contains(s, "unreachable") || strings.Contains(s, "connection refused") ||
		strings.Contains(s, "connection reset") || strings.Contains(s, "eof") || strings.Contains(s, "network"):
		return ErrNetworkUnreachable
	case strings.Contains(s, "500") || strings.Contains(s, "502") || strings.Contains(s, "503") ||
		strings.Contains(s, "504") || strings.Contains(s, "5xx"):
		return ErrHTTP5xx
	case strings.Contains(s, "400") || strings.Contains(s, "403") || strings.Contains(s, "404") ||
		strings.Contains(s, "4xx"):
		return ErrHTTP4xx
	default:
		return ErrUnknown
	}
}

// CanonicalHarness maps a harness name/id to one of the 9 fixed HarnessKey values.
func CanonicalHarness(raw string) HarnessKey {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "claude-code", "claude_code", "claudecode", "cc":
		return HarnessClaudeCode
	case "claude-desktop", "claude_desktop", "claudedesktop", "cd":
		return HarnessClaudeDesktop
	case "codex":
		return HarnessCodex
	case "chatgpt":
		return HarnessChatGPT
	case "opencode", "open-code", "open_code":
		return HarnessOpenCode
	case "grok":
		return HarnessGrok
	case "cursor":
		return HarnessCursor
	case "antigravity", "agy":
		return HarnessAntigravity
	default:
		return HarnessOther
	}
}

// BucketLatency converts a probe duration to a coarsened latency bucket.
func BucketLatency(d time.Duration, timedOut, skipped bool) string {
	switch {
	case skipped:
		return "skipped"
	case timedOut:
		return "timeout"
	case d < 100*time.Millisecond:
		return "<100"
	case d < 500*time.Millisecond:
		return "100-500"
	case d < 2000*time.Millisecond:
		return "500-2000"
	default:
		return ">2000"
	}
}

// BucketLastSeen converts an event age to a coarsened recency bucket.
func BucketLastSeen(age time.Duration) string {
	switch {
	case age < 5*time.Minute:
		return "<5m"
	case age < time.Hour:
		return "<1h"
	case age < 24*time.Hour:
		return "<24h"
	default:
		return ">=24h"
	}
}

// RoundDiskMB rounds free bytes down to the nearest 100 MB (clamped >= 0).
func RoundDiskMB(freeBytes int64) int64 {
	if freeBytes <= 0 {
		return 0
	}
	mb := freeBytes / (1024 * 1024)
	return (mb / 100) * 100
}

// sanitizeEnum restricts raw to allowed values, falling back to fallback.
func sanitizeEnum(raw string, fallback string, allowed ...string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	for _, a := range allowed {
		if s == a {
			return a
		}
	}
	return fallback
}

// ScanArchive performs Layer-3 fail-closed inspection over a packed ZIP archive.
// It inspects ZIP metadata, central-directory bytes, file integrity hashes,
// JSON structural fields, and both raw and hidden-char-stripped UTF-8 contents.
// On any anomaly or leak, it returns an error wrapping ErrPrivacyRefused without
// including the matched secret value.
func ScanArchive(zipBytes []byte, blocklist *Blocklist) error {
	if len(zipBytes) == 0 || len(zipBytes) > MaxArchiveBytes*2 {
		return refuse("archive_size")
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return refuse("invalid_zip")
	}
	if zr.Comment != "" {
		return refuse("zip_comment")
	}
	if len(zr.File) != len(AllowedFiles) {
		return refuse("file_count")
	}

	seen := make(map[string][]byte, len(AllowedFiles))
	total := 0
	for _, f := range zr.File {
		name := f.Name
		if !allowedFileSet[name] {
			return refuse("disallowed_filename")
		}
		if _, dup := seen[name]; dup {
			return refuse("duplicate_filename")
		}
		if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
			return refuse("unsafe_filename")
		}
		if f.Comment != "" {
			return refuse("entry_comment")
		}
		if len(f.Extra) != 0 {
			return refuse("entry_extra")
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 || !mode.IsRegular() {
			return refuse("non_regular_entry")
		}
		if !f.Modified.UTC().Equal(NormalizedZIPTime) {
			return refuse("non_normalized_mtime")
		}
		if f.UncompressedSize64 > MaxArchiveBytes {
			return refuse("entry_too_large")
		}

		rc, err := f.Open()
		if err != nil {
			return refuse("entry_open")
		}
		data, err := io.ReadAll(io.LimitReader(rc, MaxArchiveBytes+1))
		_ = rc.Close()
		if err != nil {
			return refuse("entry_read")
		}
		if len(data) > MaxArchiveBytes {
			return refuse("entry_too_large")
		}
		total += len(data)
		if total > MaxArchiveBytes {
			return refuse("archive_uncompressed_limit")
		}
		if !utf8.Valid(data) {
			return refuse("invalid_utf8")
		}
		seen[name] = data
	}

	for _, name := range AllowedFiles {
		if _, ok := seen[name]; !ok {
			return refuse("missing_file")
		}
	}

	// Verify manifest.json structure and collect exact verified SHA-256 values.
	exemptHashes, err := verifyManifest(seen)
	if err != nil {
		return err
	}

	// Verify summary.json structure so only validated version fields can resemble dotted quads.
	if err := verifySummaryJSON(seen["summary.json"]); err != nil {
		return err
	}

	// Scan raw ZIP central-directory / metadata bytes for blocklist hits or secrets.
	if err := scanCentralDirectory(zipBytes, blocklist); err != nil {
		return err
	}

	// Scan every file in both raw and hidden-char-stripped forms.
	for _, name := range AllowedFiles {
		raw := string(seen[name])
		if err := scanContent(name, raw, exemptHashes, blocklist); err != nil {
			return err
		}
		stripped := stripForScan(raw)
		if stripped != raw {
			if err := scanContent(name, stripped, exemptHashes, blocklist); err != nil {
				return err
			}
		}
	}
	return nil
}

func refuse(reason string) error {
	return fmt.Errorf("%w: %s", ErrPrivacyRefused, reason)
}

func verifyManifest(files map[string][]byte) (map[string]bool, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(files["manifest.json"]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, refuse("manifest_schema")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse("manifest_schema")
	}
	if m.SchemaVersion != SchemaVersion || m.PrivacyScan != "passed" {
		return nil, refuse("manifest_header")
	}
	if !scanCreatedUTCRx.MatchString(m.CreatedUTC) || len(m.CreatedUTC) != len("2006-01-02T15:04Z") {
		return nil, refuse("manifest_created_utc")
	}
	hashes := make(map[string]bool, len(m.Files))
	checked := make(map[string]bool, len(m.Files))
	for _, mf := range m.Files {
		if !allowedFileSet[mf.Name] || mf.Name == "manifest.json" {
			return nil, refuse("manifest_file_entry")
		}
		if checked[mf.Name] {
			return nil, refuse("manifest_dup_entry")
		}
		checked[mf.Name] = true
		if !sha256HexRx.MatchString(mf.SHA256) {
			return nil, refuse("manifest_hash_format")
		}
		data, ok := files[mf.Name]
		if !ok || len(data) != mf.Bytes {
			return nil, refuse("manifest_size_mismatch")
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != mf.SHA256 {
			return nil, refuse("manifest_hash_mismatch")
		}
		hashes[mf.SHA256] = true
	}
	if len(checked) != len(AllowedFiles)-1 {
		return nil, refuse("manifest_file_count")
	}
	return hashes, nil
}

func verifySummaryJSON(raw []byte) error {
	var s Summary
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return refuse("summary_schema")
	}
	if _, err := dec.Token(); err != io.EOF {
		return refuse("summary_schema")
	}
	if s.SchemaVersion != SchemaVersion {
		return refuse("summary_version")
	}
	if s.ConnectivityProbes.PublicEndpoint.Host != PublicDomain {
		return refuse("probe_host")
	}
	if s.Versions.WebView2Version != "" && SanitizeDottedQuad(s.Versions.WebView2Version) == "" {
		return refuse("webview2_version_format")
	}
	return nil
}

func scanCentralDirectory(zipBytes []byte, blocklist *Blocklist) error {
	// End-of-central-directory signature PK\x05\x06 gives exact CD offset/size.
	eocdIdx := bytes.LastIndex(zipBytes, []byte{0x50, 0x4b, 0x05, 0x06})
	if eocdIdx < 0 || eocdIdx+22 > len(zipBytes) {
		return refuse("missing_eocd")
	}
	cdSize := int(uint32(zipBytes[eocdIdx+12]) | uint32(zipBytes[eocdIdx+13])<<8 |
		uint32(zipBytes[eocdIdx+14])<<16 | uint32(zipBytes[eocdIdx+15])<<24)
	cdOffset := int(uint32(zipBytes[eocdIdx+16]) | uint32(zipBytes[eocdIdx+17])<<8 |
		uint32(zipBytes[eocdIdx+18])<<16 | uint32(zipBytes[eocdIdx+19])<<24)
	if cdOffset < 0 || cdSize < 0 || cdOffset+cdSize > len(zipBytes) {
		return refuse("bad_cd_bounds")
	}
	cd := string(zipBytes[cdOffset : cdOffset+cdSize])
	cdLow := strings.ToLower(stripForScan(cd))
	if redact.RE.MatchString(cd) || scanBearerRx.MatchString(cd) || scanBasicOrTokenAuth.MatchString(cd) ||
		jwtRx.MatchString(cd) || prefixedTokenRx.MatchString(cd) || scanWindowsSIDRx.MatchString(cd) ||
		scanCookieOrPassKV.MatchString(cd) || scanEmailRx.MatchString(cd) || scanWinPathRx.MatchString(cd) ||
		scanPOSIXPathRx.MatchString(cd) {
		return refuse("cd_secret")
	}
	if blocklist != nil {
		if matchBlocklist(cdLow, blocklist) {
			return refuse("cd_blocklist")
		}
	}
	return nil
}

func scanContent(name, text string, exemptHashes map[string]bool, blocklist *Blocklist) error {
	// 1. Dynamic blocklist check (case-insensitive, raw/stripped already handled by caller). The check sums of the
	// manifest say nothing about the person, but a short name like "dee" is in one of them now and then.
	names := text
	if name == "manifest.json" {
		names = longTokenRx.ReplaceAllStringFunc(text, func(tok string) string {
			if exemptHashes[tok] {
				return "<sha256>"
			}
			return tok
		})
	}
	if blocklist != nil && matchBlocklist(strings.ToLower(names), blocklist) {
		return refuse("blocklist_match")
	}

	// 2. Keys, tokens, JWTs, PEM, Bearer, pairing codes.
	if redact.RE.MatchString(text) {
		return refuse("redact_re")
	}
	if scanBearerRx.MatchString(text) {
		return refuse("bearer")
	}
	if scanBasicOrTokenAuth.MatchString(text) {
		return refuse("basic_or_token_auth")
	}
	if scanWindowsSIDRx.MatchString(text) {
		return refuse("windows_sid")
	}
	if jwtRx.MatchString(text) {
		return refuse("jwt")
	}
	if pemHeaderRx.MatchString(text) {
		return refuse("pem")
	}
	if prefixedTokenRx.MatchString(text) {
		return refuse("prefixed_token")
	}
	if pairingCodeRx.MatchString(text) {
		return refuse("pairing_code")
	}
	if scanCookieOrPassKV.MatchString(text) {
		return refuse("cookie_or_password")
	}

	// 3. Long 40+ char tokens (only verified manifest.json sha256 values are exempt).
	for _, tok := range longTokenRx.FindAllString(text, -1) {
		if name == "manifest.json" && exemptHashes[tok] {
			continue
		}
		return refuse("long_token")
	}

	// 4. Emails, IDs, UUIDs.
	if scanEmailRx.MatchString(text) {
		return refuse("email")
	}
	if scanMeshOrInsRx.MatchString(text) {
		return refuse("mesh_or_instance_id")
	}
	if scanAgentIDRx.MatchString(text) {
		return refuse("agent_id")
	}
	if scanUUIDRx.MatchString(text) {
		return refuse("uuid")
	}

	// 5. File paths (Windows drive, UNC, POSIX abs prefixes).
	if scanWinPathRx.MatchString(text) {
		return refuse("windows_path")
	}
	if scanUNCPathRx.MatchString(text) {
		return refuse("unc_path")
	}
	if scanPOSIXPathRx.MatchString(text) {
		return refuse("posix_path")
	}

	// 6. IPv4 (mask ONLY structurally validated version fields in summary.json / summary.txt).
	ipText := maskValidatedVersionFields(name, text)
	if scanIPv4Rx.MatchString(ipText) {
		return refuse("ipv4")
	}

	// 7. IPv6 (mask ISO YYYY-MM-DDTHH:MMZ timestamps first).
	v6Text := scanCreatedUTCRx.ReplaceAllString(text, "<ts>")
	if scanIPv6Rx.MatchString(v6Text) {
		return refuse("ipv6")
	}

	// 8. URLs — none allowed except exact bare https://session-exchange.com/ (if present).
	for _, rawURL := range urlRx.FindAllString(text, -1) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return refuse("url")
		}
		if !strings.EqualFold(u.Scheme, "https") || strings.ToLower(u.Hostname()) != PublicDomain || u.Port() != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return refuse("disallowed_url")
		}
		if u.Path != "" && u.Path != "/" {
			return refuse("url_path")
		}
	}

	// 9. Dotted hostnames — only exact session-exchange.com allowed.
	hostText := maskValidatedVersionFields(name, text)
	for _, h := range scanHostnameRx.FindAllString(hostText, -1) {
		hl := strings.ToLower(h)
		if hl == PublicDomain || hl == "manifest.json" || hl == "summary.json" || hl == "readme.txt" || hl == "summary.txt" {
			continue
		}
		return refuse("disallowed_hostname")
	}

	return nil
}

func maskValidatedVersionFields(name, text string) string {
	switch name {
	case "summary.json":
		return jsonVersionFieldRx.ReplaceAllStringFunc(text, func(m string) string {
			parts := jsonVersionFieldRx.FindStringSubmatch(m)
			if len(parts) != 4 {
				return m
			}
			val := parts[2]
			if val == "" || semverRx.MatchString(val) || dottedQuadRx.MatchString(val) {
				return parts[1] + "<ver>" + parts[3]
			}
			return m
		})
	case "summary.txt":
		out := txtVersionFieldRx.ReplaceAllStringFunc(text, func(m string) string {
			parts := txtVersionFieldRx.FindStringSubmatch(m)
			if len(parts) != 3 {
				return m
			}
			val := parts[2]
			if semverRx.MatchString(val) || dottedQuadRx.MatchString(val) {
				return parts[1] + "<ver>"
			}
			return m
		})
		return txtHarnessVersionRx.ReplaceAllStringFunc(out, func(m string) string {
			parts := txtHarnessVersionRx.FindStringSubmatch(m)
			if len(parts) != 3 {
				return m
			}
			val := parts[2]
			if semverRx.MatchString(val) || dottedQuadRx.MatchString(val) {
				return parts[1] + "<ver>"
			}
			return m
		})
	default:
		return text
	}
}

func matchBlocklist(lowerText string, blocklist *Blocklist) bool {
	if blocklist == nil || len(blocklist.values) == 0 {
		return false
	}
	for _, raw := range blocklist.values {
		needle := strings.ToLower(strings.TrimSpace(raw))
		if len(needle) < 2 {
			continue
		}
		if len(needle) == 2 {
			if containsWord(lowerText, needle) {
				return true
			}
			continue
		}
		if strings.Contains(lowerText, needle) {
			return true
		}
		// Also check hidden-stripped needle in case the blocklist value itself had hidden chars.
		strippedNeedle := stripForScan(needle)
		if strippedNeedle != needle && len(strippedNeedle) >= 3 && strings.Contains(lowerText, strippedNeedle) {
			return true
		}
	}
	return false
}

func containsWord(text, word string) bool {
	idx := 0
	for {
		pos := strings.Index(text[idx:], word)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(word)
		leftOK := start == 0 || !isWordChar(rune(text[start-1]))
		rightOK := end >= len(text) || !isWordChar(rune(text[end]))
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
