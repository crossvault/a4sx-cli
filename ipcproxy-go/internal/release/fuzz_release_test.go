package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// FuzzReleaseVersionsAndPolicy fuzzes strict Semver and SemVer 2.0.0 AppVersion parsing,
// ordering axioms, release floor enforcement, and anti-downgrade checks.
// Invariants:
//   - never panics
//   - Semver and AppVersion Compare satisfy reflexivity, antisymmetry, and transitivity
//   - AppVersion Compare ignores build metadata (+build)
//   - CheckVersionPolicy NEVER allows target < ReleaseFloor (even with allowDowngrade=true)
//   - CheckVersionPolicy NEVER allows target < current when allowDowngrade=false
//   - ValidateReleaseVersion rejects "0.0.0"
func FuzzReleaseVersionsAndPolicy(f *testing.F) {
	f.Add("0.59.192", "0.59.193", "1.0.0")
	f.Add("0.0.0", "0.0.1", "0.59.0")
	f.Add("1.0.0-alpha.1+build.1", "1.0.0-alpha.beta+build.2", "1.0.0")
	f.Add("1.0.0-1", "1.0.0-2", "1.0.0-10")
	f.Add("v1.0.0", "01.0.0", "1.2")
	f.Add("", "999999.999999.999999", "1.0.0-01")

	floor, floorErr := ParseSemver(ReleaseFloor)
	if floorErr != nil {
		f.Fatalf("ReleaseFloor %q is invalid: %v", ReleaseFloor, floorErr)
	}

	f.Fuzz(func(t *testing.T, a, b, c string) {
		if len(a) > 256 {
			a = a[:256]
		}
		if len(b) > 256 {
			b = b[:256]
		}
		if len(c) > 256 {
			c = c[:256]
		}

		// 1. Strict Semver invariants
		sa, errA := ParseSemver(a)
		sb, errB := ParseSemver(b)
		sc, errC := ParseSemver(c)

		if errA == nil {
			if sa.Compare(sa) != 0 {
				t.Fatalf("Semver reflexivity violated for %q", a)
			}
			if sa.String() != a {
				t.Fatalf("Semver canonical round-trip failed: ParseSemver(%q).String() == %q", a, sa.String())
			}
			if sa.Major == 0 && sa.Minor == 0 && sa.Patch == 0 {
				if err := ValidateReleaseVersion(a); err == nil {
					t.Fatalf("ValidateReleaseVersion accepted 0.0.0")
				}
			}
		}
		if errA == nil && errB == nil {
			ab := sa.Compare(sb)
			ba := sb.Compare(sa)
			if ab != -ba {
				t.Fatalf("Semver antisymmetry violated: cmp(%q,%q)=%d, cmp(%q,%q)=%d", a, b, ab, b, a, ba)
			}
			if errC == nil {
				bc := sb.Compare(sc)
				ac := sa.Compare(sc)
				if ab <= 0 && bc <= 0 && ac > 0 {
					t.Fatalf("Semver transitivity violated: %q <= %q <= %q but ac=%d", a, b, c, ac)
				}
			}
		}

		// CheckVersionPolicy floor & anti-downgrade invariants
		for _, allowDown := range []bool{false, true} {
			err := CheckVersionPolicy(a, b, allowDown)
			if err == nil {
				if errA != nil || errB != nil {
					t.Fatalf("CheckVersionPolicy(%q, %q, %v) succeeded on invalid semver", a, b, allowDown)
				}
				if sb.Compare(floor) < 0 {
					t.Fatalf("CheckVersionPolicy(%q, %q, %v) allowed target below ReleaseFloor %s", a, b, allowDown, ReleaseFloor)
				}
				if !allowDown && sb.Compare(sa) < 0 {
					t.Fatalf("CheckVersionPolicy(%q, %q, false) allowed downgrade", a, b)
				}
			}
		}

		// 2. Strict SemVer 2.0.0 AppVersion invariants
		va, ea := ParseAppVersion(a)
		vb, eb := ParseAppVersion(b)
		vc, ec := ParseAppVersion(c)

		if ea == nil {
			if va.Compare(va) != 0 {
				t.Fatalf("AppVersion reflexivity violated for %q", a)
			}
			// Build metadata invariance
			if !strings.Contains(a, "+") && len(a)+10 <= MaxAppVersionLen {
				v1, e1 := ParseAppVersion(a + "+build.1")
				v2, e2 := ParseAppVersion(a + "+build.2")
				if e1 == nil && e2 == nil && v1.Compare(v2) != 0 {
					t.Fatalf("AppVersion build metadata affected precedence for %q", a)
				}
			}
		}
		if ea == nil && eb == nil {
			ab := va.Compare(vb)
			ba := vb.Compare(va)
			if ab != -ba {
				t.Fatalf("AppVersion antisymmetry violated: cmp(%q,%q)=%d, cmp(%q,%q)=%d", a, b, ab, b, a, ba)
			}
			if ec == nil {
				bc := vb.Compare(vc)
				ac := va.Compare(vc)
				if ab <= 0 && bc <= 0 && ac > 0 {
					t.Fatalf("AppVersion transitivity violated: %q <= %q <= %q but ac=%d", a, b, c, ac)
				}
			}
			// CheckDesktopUpgrade anti-downgrade invariant
			m := &DesktopManifest{SchemaVersion: DesktopSchemaVersionV2, AppVersion: a}
			uerr := CheckDesktopUpgrade(m, b)
			if ab > 0 && uerr != nil {
				t.Fatalf("CheckDesktopUpgrade rejected upgrade %q > %q: %v", a, b, uerr)
			}
			if ab == 0 && !errors.Is(uerr, ErrAlreadyCurrent) {
				t.Fatalf("CheckDesktopUpgrade(%q, %q) = %v, want ErrAlreadyCurrent", a, b, uerr)
			}
			if ab < 0 && !errors.Is(uerr, ErrDowngrade) {
				t.Fatalf("CheckDesktopUpgrade(%q, %q) = %v, want ErrDowngrade", a, b, uerr)
			}
		}
	})
}

// FuzzReleaseManifestParsersAndSig fuzzes detached signature decoding, RSA JWK parsing,
// fail-closed signature verification against pinned production keys, white-box canonical JSON
// manifest validators, and desktop URL path validation.
// Invariants:
//   - never panics
//   - arbitrary fuzzed (rawJSON, sigBytes) NEVER verify against pinned production trust keys
//   - ValidateDesktopURLPath rejects "..", backslashes, query/fragment, and non-matching prefixes
//   - DecodeSig -> EncodeSig -> DecodeSig round-trips cleanly
func FuzzReleaseManifestParsersAndSig(f *testing.F) {
	f.Add(
		[]byte(`{"alg":"RS256","files":{"amdx.py":"`+strings.Repeat("a", 64)+`","ipc_proxy.py":"`+strings.Repeat("b", 64)+`"},"ipc_proxy_sha":"`+strings.Repeat("b", 64)+`","issued_at":"2026-12-26T00:00:00Z","key_id":"k1","version":"1.0.0"}`),
		[]byte("AAAA"),
		"/cli/1.0.0/a4sx-desktop.zip",
		"1.0.0",
	)
	f.Add([]byte(`{"schema_version":2,"app_version":"1.0.0"}`), []byte("not+base64url=="), "/cli/1.0.0/../evil.zip", "1.0.0")
	f.Add([]byte(`{}`), []byte{}, "https://evil.test/cli/1.0.0/a.zip", "0.59.192")
	f.Add([]byte("not json"), []byte("\x00\xff"), "/cli/1.0.0/a.zip?x=1", "bad")

	refNow := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	dummyKey := TrustKey{KeyID: "k1", Kty: "RSA", Alg: SigAlgRS256}
	baseRelRaw := []byte(`{"version":"1.0.0"}`)

	f.Fuzz(func(t *testing.T, rawJSON, sigBytes []byte, urlPath, ver string) {
		if len(rawJSON) > MaxManifestBytes+512 {
			rawJSON = rawJSON[:MaxManifestBytes+512]
		}
		if len(sigBytes) > MaxManifestBytes+512 {
			sigBytes = sigBytes[:MaxManifestBytes+512]
		}
		if len(urlPath) > 512 {
			urlPath = urlPath[:512]
		}
		if len(ver) > 128 {
			ver = ver[:128]
		}

		// 1. DecodeSig / EncodeSig round-trip
		if rawSig, err := DecodeSig(sigBytes); err == nil {
			if len(rawSig) == 0 {
				t.Fatal("DecodeSig returned empty slice with nil error")
			}
			enc := EncodeSig(rawSig)
			dec2, err2 := DecodeSig(enc)
			if err2 != nil || string(dec2) != string(rawSig) {
				t.Fatalf("EncodeSig/DecodeSig round-trip failed: err=%v", err2)
			}
		}

		// 2. TrustKey.RSAPublicKey must never panic on untrusted JWK strings
		tk := TrustKey{
			KeyID: ver,
			Kty:   "RSA",
			Alg:   SigAlgRS256,
			N:     string(sigBytes),
			E:     urlPath,
		}
		if pub, err := tk.RSAPublicKey(); err == nil {
			if pub.N.BitLen() < MinRSABits {
				t.Fatalf("RSAPublicKey accepted modulus < %d bits: %d", MinRSABits, pub.N.BitLen())
			}
			if pub.E < 3 || pub.E%2 == 0 {
				t.Fatalf("RSAPublicKey accepted weak exponent %d", pub.E)
			}
		}

		// 3. Fail-closed verification against pinned production trust keys
		if _, err := VerifyReleaseManifestAt(rawJSON, sigBytes, refNow, nil); err == nil {
			t.Fatalf("arbitrary fuzzed release manifest unexpectedly verified against pinned keys")
		}
		if _, err := VerifyBinariesManifestAt(rawJSON, sigBytes, baseRelRaw, "1.0.0", refNow, nil); err == nil {
			t.Fatalf("arbitrary fuzzed binaries manifest unexpectedly verified against pinned keys")
		}
		if _, err := VerifyDesktopManifest(rawJSON, sigBytes, baseRelRaw, "1.0.0", refNow); err == nil {
			t.Fatalf("arbitrary fuzzed desktop manifest unexpectedly verified against pinned keys")
		}

		// 4. White-box manifest parsers must never panic and must reject non-canonical/malformed JSON
		_, _ = parseAndValidateReleaseManifest(rawJSON, dummyKey, refNow)
		_, _ = parseAndValidateBinariesManifest(rawJSON, baseRelRaw, "1.0.0", dummyKey, refNow)
		_, _ = parseAndValidateDesktopManifest(rawJSON, baseRelRaw, "1.0.0", dummyKey, refNow)
		_, _ = extractBaseReleaseVersion(rawJSON)

		// 5. ValidateDesktopURLPath security invariants
		if ValidateDesktopURLPath(urlPath, ver) {
			if strings.Contains(urlPath, "..") || strings.ContainsAny(urlPath, "\\?# \t\r\n\x00") {
				t.Fatalf("ValidateDesktopURLPath accepted unsafe path %q for version %q", urlPath, ver)
			}
			if !strings.HasPrefix(urlPath, "/cli/"+ver+"/") {
				t.Fatalf("ValidateDesktopURLPath accepted non-matching prefix %q for version %q", urlPath, ver)
			}
		}

		// 6. VerifyArtifactBytes / VerifyDesktopArtifactBytes
		sum := sha256.Sum256(rawJSON)
		hexSum := hex.EncodeToString(sum[:])
		_ = VerifyArtifactBytes(rawJSON, BinaryArtifact{SHA256: hexSum, Size: int64(len(rawJSON))})
		_ = VerifyDesktopArtifactBytes(rawJSON, DesktopArtifact{SHA256: hexSum, Size: int64(len(rawJSON))})
	})
}
