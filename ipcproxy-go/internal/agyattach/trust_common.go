package agyattach

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	ExpectedSignerCN = "Google LLC"
	ExpectedSignerO  = "Google LLC"
)

// AllowedIssuingCAs is the pinned Google code-signing issuing CA allow-list (§41.J.2).
var AllowedIssuingCAs = []string{"DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1"}

// DarwinAllowedIssuingCAs is the pinned Apple Developer ID issuing CA allow-list for macOS codesign.
var DarwinAllowedIssuingCAs = []string{"Developer ID Certification Authority"}

var (
	ErrPlatformUnsupported = errors.New("platform_unsupported")
	ErrWrapperForbidden    = errors.New("wrapper_forbidden")
	ErrInstallRootUnset    = errors.New("install_root_unset")
	ErrOutsideInstallRoot  = errors.New("outside_install_root")
	ErrRevoked             = errors.New("cert_revoked")
	ErrUntrustedBinary     = errors.New("untrusted_binary")
	ErrWrongSigner         = errors.New("wrong_signer")
	ErrWrongIssuerCA       = errors.New("wrong_issuer_ca")
)

var (
	linuxLanguageServerCandidates = []string{
		"language_server",
		"language_server_linux_x64",
		"language_server_linux_arm64",
		"language_server_linux_arm",
	}
	darwinLanguageServerCandidates = []string{
		"language_server",
		"language_server_macos_arm64",
		"language_server_macos_arm",
		"language_server_macos_x64",
	}
)

// FileIdentity uniquely identifies a verified binary on disk for version-gate probe caching.
type FileIdentity struct {
	Volume, IndexHigh, IndexLow, SizeHigh, SizeLow uint32
	MtimeNano                                      int64
}

// TrustResult holds verified binary metadata and the open non-writable handle preventing TOCTOU swap.
type TrustResult struct {
	Path, SignerSubject, IssuerCN string
	Handle                        *os.File
	Identity                      FileIdentity
	RevocationOffline             bool
}

func (r *TrustResult) Close() error {
	if r == nil || r.Handle == nil {
		return nil
	}
	h := r.Handle
	r.Handle = nil
	return h.Close()
}

// Verifier checks the Antigravity language_server binary against §41.J.2 rules.
type Verifier struct {
	InstallRoot string   // overrides platform default install root (tests)
	AllowedCAs  []string // overrides AllowedIssuingCAs / DarwinAllowedIssuingCAs when non-empty
}

func (v *Verifier) allowedCAs() []string {
	if v != nil && len(v.AllowedCAs) > 0 {
		return v.AllowedCAs
	}
	return AllowedIssuingCAs
}

func (v *Verifier) darwinAllowedCAs() []string {
	if v != nil && len(v.AllowedCAs) > 0 {
		return v.AllowedCAs
	}
	return DarwinAllowedIssuingCAs
}

func isWrapperExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	switch ext {
	case ".bat", ".cmd", ".sh", ".bash", ".zsh", ".command":
		return true
	default:
		return false
	}
}

func isAllowedCA(issuerCN string, allowed []string) bool {
	for _, ca := range allowed {
		if issuerCN == ca {
			return true
		}
	}
	return false
}

// IsLanguageServerBasename reports whether path has an allowlisted Antigravity language_server
// executable basename for the current OS.
func IsLanguageServerBasename(path string) bool {
	return IsLanguageServerBasenameForOS(runtime.GOOS, path)
}

// IsLanguageServerBasenameForOS reports whether path has an allowlisted Antigravity language_server
// executable basename for goos.
func IsLanguageServerBasenameForOS(goos, path string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	switch goos {
	case "windows":
		norm := strings.ReplaceAll(p, `\`, "/")
		base := strings.ToLower(filepath.Base(norm))
		return base == "language_server.exe" || base == "language_server_windows_x64.exe" || base == "language_server_windows_arm64.exe"
	case "darwin":
		base := strings.ToLower(filepath.Base(p))
		for _, c := range darwinLanguageServerCandidates {
			if base == c {
				return true
			}
		}
		return false
	case "linux":
		base := filepath.Base(p)
		for _, c := range linuxLanguageServerCandidates {
			if base == c {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isELFMagic(hdr []byte) bool {
	return len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'})
}

func isMachOMagic(hdr []byte) bool {
	if len(hdr) < 4 {
		return false
	}
	be := binary.BigEndian.Uint32(hdr[:4])
	switch be {
	case 0xfeedface, 0xcefaedfe, // 32-bit Mach-O
		0xfeedfacf, 0xcffaedfe, // 64-bit Mach-O
		0xcafebabe, 0xbebafeca, // Universal (fat) 32-bit
		0xcafebabf, 0xbfbafeca: // Universal (fat) 64-bit
		return true
	default:
		return false
	}
}

// parseDarwinCodesignAuthorities extracts Authority= lines from `codesign -dvv` output in order
// (leaf certificate first, issuing CA second, root CA last).
func parseDarwinCodesignAuthorities(output []byte) []string {
	var out []string
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "Authority="); ok {
			val := strings.TrimSpace(after)
			if val != "" {
				out = append(out, val)
			}
		}
	}
	return out
}

// verifyDarwinAuthorities checks that a macOS codesign Authority chain is signed by Google LLC
// and issued by an allowlisted Apple Developer ID CA.
func verifyDarwinAuthorities(authorities, allowedCAs []string) (string, string, error) {
	if len(authorities) == 0 {
		return "", "", ErrUntrustedBinary
	}
	leaf := authorities[0]
	// Apple Developer ID leaf format: "Developer ID Application: Google LLC (EQHXZ8M8AV)"
	// Require exact "Google LLC" organization token, never a substring like "Evil Google LLC Co".
	devIDPrefix := "Developer ID Application: " + ExpectedSignerCN
	isGoogle := leaf == ExpectedSignerCN ||
		strings.HasPrefix(leaf, devIDPrefix+" (") ||
		leaf == devIDPrefix
	if !isGoogle {
		return "", "", ErrWrongSigner
	}
	for _, ca := range authorities[1:] {
		if isAllowedCA(ca, allowedCAs) {
			return leaf, ca, nil
		}
	}
	return "", "", ErrWrongIssuerCA
}

func pathWithinRootCaseSensitive(target, root string) bool {
	tClean := filepath.Clean(target)
	rClean := filepath.Clean(root)
	rel, err := filepath.Rel(rClean, tClean)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	prefix := rClean
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(tClean, prefix)
}

func parseSemverTuple(name string) ([3]int, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(name), "v")
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		if p == "" {
			return [3]int{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func semverGreater(a, b [3]int) bool {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// pickLatestVersionDir scans binDir/<version>/<candidate> and returns the path inside the highest
// semver directory containing an allowlisted candidate regular file.
func pickLatestVersionDir(binDir string, candidates []string) string {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return ""
	}
	var bestVer [3]int
	var bestPath string
	hasBest := false
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		ver, ok := parseSemverTuple(e.Name())
		if !ok {
			continue
		}
		if hasBest && !semverGreater(ver, bestVer) {
			continue
		}
		for _, cand := range candidates {
			p := filepath.Join(binDir, e.Name(), cand)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				bestVer = ver
				bestPath = p
				hasBest = true
				break
			}
		}
	}
	return bestPath
}
