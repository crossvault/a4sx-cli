package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func sampleDesktopJSONAt(t *testing.T, version, keyID, releaseSHA, issuedAt string, schemaVersion int, arts map[string]DesktopArtifact) []byte {
	t.Helper()
	m := map[string]any{
		"alg":                     SigAlgRS256,
		"artifacts":               arts,
		"issued_at":               issuedAt,
		"key_id":                  keyID,
		"release_manifest_sha256": releaseSHA,
		"schema_version":          schemaVersion,
		"version":                 version,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

func sampleDesktopV2JSONAt(t *testing.T, version, appVersion, keyID, releaseSHA, issuedAt string, arts map[string]DesktopArtifact) []byte {
	t.Helper()
	m := map[string]any{
		"alg":                     SigAlgRS256,
		"app_version":             appVersion,
		"artifacts":               arts,
		"issued_at":               issuedAt,
		"key_id":                  keyID,
		"release_manifest_sha256": releaseSHA,
		"schema_version":          DesktopSchemaVersionV2,
		"version":                 version,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

func defaultDesktopArtifacts(version string) map[string]DesktopArtifact {
	return map[string]DesktopArtifact{
		DesktopKeyMacOSUniversalAppTar: {
			SHA256:  strings.Repeat("1", 64),
			Size:    42_000_000,
			URLPath: "/cli/" + version + "/a4sx-desktop-macos-universal.app.tar.gz",
		},
		DesktopKeyMacOSUniversalDMG: {
			SHA256:  strings.Repeat("2", 64),
			Size:    48_000_000,
			URLPath: "/cli/" + version + "/a4sx-desktop-macos-universal.dmg",
		},
		DesktopKeyWindowsX64AppZip: {
			SHA256:  strings.Repeat("3", 64),
			Size:    39_500_000,
			URLPath: "/cli/" + version + "/a4sx-desktop-windows-x64.zip",
		},
	}
}

func TestVerifyDesktopManifestRoundTripAndSelect(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.60.1"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Add(-1*time.Hour).Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)
	arts := defaultDesktopArtifacts(ver)

	raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Add(-1*time.Hour).Format(time.RFC3339), 1, arts)
	sig := signDomain(t, priv, DesktopSigDomain, raw)

	// Both explicit expectedVersion and derived version (expectedVersion == "") must succeed.
	for _, expVer := range []string{ver, ""} {
		m, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, expVer, now, []TrustKey{tk})
		if err != nil {
			t.Fatalf("verifyDesktopManifestWithKeys(expVer=%q) failed: %v", expVer, err)
		}
		if m.SchemaVersion != 1 || m.AppVersion != "" || m.Version != ver || m.ReleaseManifestSHA256 != relSHA || m.KeyID != tk.KeyID {
			t.Fatalf("unexpected verified manifest: %+v", m)
		}

		dmg, err := m.SelectArtifact(DesktopKeyMacOSUniversalDMG)
		if err != nil {
			t.Fatalf("SelectArtifact(dmg): %v", err)
		}
		if dmg.SHA256 != arts[DesktopKeyMacOSUniversalDMG].SHA256 || dmg.Size != arts[DesktopKeyMacOSUniversalDMG].Size {
			t.Fatalf("SelectArtifact mismatch: %+v", dmg)
		}
		if _, err := m.SelectArtifact("linux-x64-app-tar"); !errors.Is(err, ErrTargetNotFound) {
			t.Fatalf("expected ErrTargetNotFound for absent key, got %v", err)
		}
		if _, err := m.SelectArtifact("INVALID"); !errors.Is(err, ErrTargetNotFound) {
			t.Fatalf("expected ErrTargetNotFound for malformed lookup key, got %v", err)
		}
	}
}

func TestVerifyDesktopManifestCrossDomainReplayRejected(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.60.1"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)
	raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts(ver))

	for _, tc := range []struct {
		name   string
		domain string
	}{
		{"binaries_domain", BinariesSigDomain},
		{"release_domain", ReleaseSigDomain},
		{"no_domain", ""},
		{"wrong_version_domain", "a4sx-desktop-release/v2\n"},
		{"experimental_domain", DesktopExperimentalSigDomain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig := signDomain(t, priv, tc.domain, raw)
			_, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk})
			if !errors.Is(err, ErrBadSignature) {
				t.Fatalf("domain %q replay: expected ErrBadSignature, got %v", tc.domain, err)
			}
		})
	}
	if TestKeysAllowed() {
		ordinarySig := signDomain(t, priv, DesktopSigDomain, raw)
		_, err := VerifyDesktopManifest(raw, ordinarySig, relRaw, ver, now,
			WithDesktopTrustKeys([]TrustKey{tk}),
			WithDesktopSigDomain(DesktopExperimentalSigDomain),
		)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("ordinary sig verified under experimental domain: expected ErrBadSignature, got %v", err)
		}
		expSig := signDomain(t, priv, DesktopExperimentalSigDomain, raw)
		if _, err := VerifyDesktopManifest(raw, expSig, relRaw, ver, now,
			WithDesktopTrustKeys([]TrustKey{tk}),
			WithDesktopSigDomain(DesktopExperimentalSigDomain),
		); err != nil {
			t.Fatalf("experimental sig rejected under experimental domain: %v", err)
		}
	}
}

func TestVerifyDesktopManifestVerifiesSignatureBeforeParsing(t *testing.T) {
	_, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	otherPriv, _ := genEphemeralRSAKey(t, "other-key", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	relRaw := sampleReleaseJSONAt(t, "0.60.1", tk.KeyID, now.Format(time.RFC3339))
	garbage := []byte("{{{not valid json at all")
	badSig := signDomain(t, otherPriv, DesktopSigDomain, garbage)

	_, err := verifyDesktopManifestWithKeys(garbage, badSig, relRaw, "0.60.1", now, []TrustKey{tk})
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature before parse, got %v", err)
	}
}

func TestVerifyDesktopManifestTrustKeyOptionsFailClosed(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "ephemeral-test", true)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.60.1"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)
	raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts(ver))
	sig := signDomain(t, priv, DesktopSigDomain, raw)

	// Empty non-nil key slice in white-box helper must fail closed with ErrUnknownKey.
	if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("expected ErrUnknownKey for empty keys, got %v", err)
	}

	if !TestKeysAllowed() {
		// Production build refuses caller-supplied keys (non-empty AND empty non-nil).
		if _, err := VerifyDesktopManifest(raw, sig, relRaw, ver, now, WithDesktopTrustKeys([]TrustKey{tk})); !errors.Is(err, ErrTestKeyRefused) {
			t.Fatalf("expected ErrTestKeyRefused for non-empty caller keys in prod build, got %v", err)
		}
		if _, err := VerifyDesktopManifest(raw, sig, relRaw, ver, now, WithDesktopTrustKeys([]TrustKey{})); !errors.Is(err, ErrTestKeyRefused) {
			t.Fatalf("expected ErrTestKeyRefused for empty non-nil caller keys in prod build, got %v", err)
		}
	} else {
		// Test build (-tags a4sx_testkeys) fails closed with ErrUnknownKey on empty non-nil slice.
		if _, err := VerifyDesktopManifest(raw, sig, relRaw, ver, now, WithDesktopTrustKeys([]TrustKey{})); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("expected ErrUnknownKey for empty non-nil caller keys in testkeys build, got %v", err)
		}
	}
}

func TestValidateDesktopURLPathRejectsNonSemverVersion(t *testing.T) {
	for _, tc := range []struct {
		urlPath string
		version string
		want    bool
	}{
		{"/cli/0.60.1/a4sx-desktop-macos-universal.dmg", "0.60.1", true},
		{"/cli/a/b/x", "a/b", false},
		{"/cli/../0.59.0/a4sx.dmg", "../0.59.0", false},
		{"/cli//a4sx.dmg", "", false},
		{"/cli/v0.60.1/a4sx.dmg", "v0.60.1", false},
		{"/cli/0.60.1/a4sx.dmg", "0.60", false},
		{"/cli/0.60.1/..", "0.60.1", false},
		{"/cli/0.60.1/.", "0.60.1", false},
	} {
		if got := ValidateDesktopURLPath(tc.urlPath, tc.version); got != tc.want {
			t.Fatalf("ValidateDesktopURLPath(%q, %q) = %v, want %v", tc.urlPath, tc.version, got, tc.want)
		}
	}
}

func TestVerifyDesktopManifestForwardCompatUnknownWellFormedKey(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.60.1"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)
	arts := defaultDesktopArtifacts(ver)
	arts["linux-x64-app-tar"] = DesktopArtifact{
		SHA256:  strings.Repeat("4", 64),
		Size:    55_000_000,
		URLPath: "/cli/" + ver + "/a4sx-desktop-linux-x64.tar.gz",
	}
	arts["windows-arm64-app-zip"] = DesktopArtifact{
		SHA256:  strings.Repeat("5", 64),
		Size:    MaxDesktopArtifactBytes,
		URLPath: "/cli/" + ver + "/a4sx-desktop-windows-arm64.zip",
	}

	raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, arts)
	sig := signDomain(t, priv, DesktopSigDomain, raw)

	m, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk})
	if err != nil {
		t.Fatalf("forward-compat unknown well-formed keys should verify: %v", err)
	}
	// Known key selects cleanly; unknown keys are ignored by caller selecting known keys.
	win, err := m.SelectArtifact(DesktopKeyWindowsX64AppZip)
	if err != nil {
		t.Fatalf("SelectArtifact(windows-x64-app-zip): %v", err)
	}
	if win.SHA256 != strings.Repeat("3", 64) {
		t.Fatalf("unexpected sha256: %s", win.SHA256)
	}
}

func TestVerifyDesktopManifestRejectsMalformedUnknownKeysAndDescriptors(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.60.1"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)

	badKeys := []string{
		"single",
		"UPPER-case",
		"linux_x64_app",
		"-leading-dash",
		"trailing-dash-",
		"double--dash",
		"a-b-c-d-e-f-g", // 7 segments (> {1,5} after first)
		"linux-x64/evil",
	}
	for _, bk := range badKeys {
		t.Run("bad_key_"+bk, func(t *testing.T) {
			arts := defaultDesktopArtifacts(ver)
			arts[bk] = DesktopArtifact{
				SHA256:  strings.Repeat("9", 64),
				Size:    1024,
				URLPath: "/cli/" + ver + "/a4sx-other.tar.gz",
			}
			raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, arts)
			sig := signDomain(t, priv, DesktopSigDomain, raw)
			if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("bad key %q: expected ErrInvalidManifest, got %v", bk, err)
			}
		})
	}

	// Malformed descriptor on an unknown well-formed key must reject the entire manifest fail-closed.
	t.Run("unknown_key_extra_field", func(t *testing.T) {
		m := map[string]any{
			"alg": SigAlgRS256,
			"artifacts": map[string]any{
				DesktopKeyMacOSUniversalDMG: map[string]any{
					"sha256":   strings.Repeat("2", 64),
					"size":     1024,
					"url_path": "/cli/" + ver + "/a4sx.dmg",
				},
				"linux-x64-app-tar": map[string]any{
					"extra":    "forbidden",
					"sha256":   strings.Repeat("4", 64),
					"size":     1024,
					"url_path": "/cli/" + ver + "/a4sx-linux.tar.gz",
				},
			},
			"issued_at":               now.Format(time.RFC3339),
			"key_id":                  tk.KeyID,
			"release_manifest_sha256": relSHA,
			"schema_version":          1,
			"version":                 ver,
		}
		raw, _ := json.Marshal(m)
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for extra field on unknown key, got %v", err)
		}
	})

	badDescriptors := []struct {
		name string
		art  DesktopArtifact
	}{
		{"zero_size", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 0, URLPath: "/cli/" + ver + "/a.tar.gz"}},
		{"neg_size", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: -1, URLPath: "/cli/" + ver + "/a.tar.gz"}},
		{"oversized_512m_plus_1", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: MaxDesktopArtifactBytes + 1, URLPath: "/cli/" + ver + "/a.tar.gz"}},
		{"upper_sha256", DesktopArtifact{SHA256: strings.Repeat("A", 64), Size: 100, URLPath: "/cli/" + ver + "/a.tar.gz"}},
		{"short_sha256", DesktopArtifact{SHA256: "deadbeef", Size: 100, URLPath: "/cli/" + ver + "/a.tar.gz"}},
		{"dotdot_traversal", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + "/../0.59.0/a.tar.gz"}},
		{"dotdot_in_name", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + "/a..b.tar.gz"}},
		{"dot_only", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + "/."}},
		{"wrong_version_path", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/0.60.0/a.tar.gz"}},
		{"https_scheme", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "https://evil.test/cli/" + ver + "/a.tar.gz"}},
		{"authority_host", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "//evil.test/cli/" + ver + "/a.tar.gz"}},
		{"backslash", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + `/a\b.tar.gz`}},
		{"query_string", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + "/a.tar.gz?x=1"}},
		{"fragment", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + "/a.tar.gz#top"}},
		{"nested_subdir", DesktopArtifact{SHA256: strings.Repeat("4", 64), Size: 100, URLPath: "/cli/" + ver + "/sub/a.tar.gz"}},
	}
	for _, tc := range badDescriptors {
		t.Run("unknown_key_"+tc.name, func(t *testing.T) {
			arts := defaultDesktopArtifacts(ver)
			arts["linux-x64-app-tar"] = tc.art
			raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, arts)
			sig := signDomain(t, priv, DesktopSigDomain, raw)
			if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("descriptor %s: expected ErrInvalidManifest, got %v", tc.name, err)
			}
		})
	}
}

func TestVerifyDesktopManifestSchemaBoundsAndBindings(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.60.1"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)

	t.Run("schema_version_2", func(t *testing.T) {
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 2, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("empty_artifacts", func(t *testing.T) {
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, map[string]DesktopArtifact{})
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("too_many_artifacts_9", func(t *testing.T) {
		arts := map[string]DesktopArtifact{}
		for i := 1; i <= 9; i++ {
			k := fmt.Sprintf("target-%d-app", i)
			arts[k] = DesktopArtifact{
				SHA256:  strings.Repeat("1", 64),
				Size:    1000,
				URLPath: fmt.Sprintf("/cli/%s/a4sx-%d.tar.gz", ver, i),
			}
		}
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, arts)
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for 9 artifacts, got %v", err)
		}
	})

	t.Run("non_canonical_trailing_newline", func(t *testing.T) {
		raw := append(sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts(ver)), '\n')
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for trailing newline, got %v", err)
		}
	})

	t.Run("release_manifest_sha256_mismatch", func(t *testing.T) {
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		otherRelRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Add(-2*time.Hour).Format(time.RFC3339))
		if _, err := verifyDesktopManifestWithKeys(raw, sig, otherRelRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrManifestHashMismatch) {
			t.Fatalf("expected ErrManifestHashMismatch, got %v", err)
		}
	})

	t.Run("version_mismatch_vs_expected", func(t *testing.T) {
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, "0.60.2", now, []TrustKey{tk}); !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("expected ErrVersionMismatch, got %v", err)
		}
	})

	t.Run("version_mismatch_desktop_vs_base_release", func(t *testing.T) {
		raw := sampleDesktopJSONAt(t, "0.60.2", tk.KeyID, relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts("0.60.2"))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, "", now, []TrustKey{tk}); !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("expected ErrVersionMismatch, got %v", err)
		}
	})

	t.Run("key_id_mismatch", func(t *testing.T) {
		raw := sampleDesktopJSONAt(t, ver, "release-2026-backup", relSHA, now.Format(time.RFC3339), 1, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("expected ErrUnknownKey, got %v", err)
		}
	})

	t.Run("issued_at_too_old", func(t *testing.T) {
		old := now.Add(-(ReleaseIssuedMaxAge + time.Second)).Format(time.RFC3339)
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, old, 1, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrStaleManifest) {
			t.Fatalf("expected ErrStaleManifest for >180d old, got %v", err)
		}
	})

	t.Run("issued_at_too_future", func(t *testing.T) {
		fut := now.Add(ReleaseIssuedMaxSkew + time.Second).Format(time.RFC3339)
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, fut, 1, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrStaleManifest) {
			t.Fatalf("expected ErrStaleManifest for >24h future, got %v", err)
		}
	})

	t.Run("issued_at_within_bounds", func(t *testing.T) {
		for _, offset := range []time.Duration{-(ReleaseIssuedMaxAge - time.Minute), ReleaseIssuedMaxSkew - time.Minute} {
			ts := now.Add(offset).Format(time.RFC3339)
			raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, ts, 1, defaultDesktopArtifacts(ver))
			sig := signDomain(t, priv, DesktopSigDomain, raw)
			if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); err != nil {
				t.Fatalf("offset %v should be accepted, got %v", offset, err)
			}
		}
	})

	t.Run("missing_and_oversized", func(t *testing.T) {
		if _, err := verifyDesktopManifestWithKeys(nil, []byte("sig"), relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrMissingInput) {
			t.Fatalf("expected ErrMissingInput, got %v", err)
		}
		if _, err := verifyDesktopManifestWithKeys([]byte("{}"), []byte("sig"), nil, ver, now, []TrustKey{tk}); !errors.Is(err, ErrMissingInput) {
			t.Fatalf("expected ErrMissingInput for empty releaseRaw, got %v", err)
		}
		big := bytes.Repeat([]byte("a"), MaxManifestBytes+1)
		if _, err := verifyDesktopManifestWithKeys(big, []byte("sig"), relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrOversized) {
			t.Fatalf("expected ErrOversized, got %v", err)
		}
		if _, err := verifyDesktopManifestWithKeys([]byte("{}"), []byte("sig"), big, ver, now, []TrustKey{tk}); !errors.Is(err, ErrOversized) {
			t.Fatalf("expected ErrOversized for oversized releaseRaw, got %v", err)
		}
	})
}

func TestVerifyDesktopArtifactBytes(t *testing.T) {
	payload := []byte("desktop-dmg-bytes-payload")
	art := DesktopArtifact{
		SHA256:  sha256Hex(payload),
		Size:    int64(len(payload)),
		URLPath: "/cli/0.60.1/a4sx-desktop-macos-universal.dmg",
	}
	if err := VerifyDesktopArtifactBytes(payload, art); err != nil {
		t.Fatalf("valid payload failed: %v", err)
	}
	if err := VerifyDesktopArtifactBytes(append(payload, '!'), art); !errors.Is(err, ErrArtifactMismatch) {
		t.Fatalf("size mismatch: expected ErrArtifactMismatch, got %v", err)
	}
	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 0xff
	if err := VerifyDesktopArtifactBytes(tampered, art); !errors.Is(err, ErrArtifactMismatch) {
		t.Fatalf("hash mismatch: expected ErrArtifactMismatch, got %v", err)
	}
	badArt := art
	badArt.Size = MaxDesktopArtifactBytes + 1
	if err := VerifyDesktopArtifactBytes(payload, badArt); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("oversized descriptor: expected ErrInvalidManifest, got %v", err)
	}
}

func TestDesktopArtifactKeyForPlatform(t *testing.T) {
	cases := []struct {
		goos, goarch string
		want         string
		wantErr      bool
	}{
		{"darwin", "arm64", DesktopKeyMacOSUniversalAppTar, false},
		{"darwin", "amd64", DesktopKeyMacOSUniversalAppTar, false},
		{"darwin", "x64", DesktopKeyMacOSUniversalAppTar, false},
		{"darwin", "universal", DesktopKeyMacOSUniversalAppTar, false},
		{"macos", "universal", DesktopKeyMacOSUniversalAppTar, false},
		{"windows", "amd64", DesktopKeyWindowsX64AppZip, false},
		{"windows", "x64", DesktopKeyWindowsX64AppZip, false},
		{"linux", "amd64", "", true},
		{"windows", "arm64", "", true},
		{"darwin", "386", "", true},
		{"", "", "", true},
	}
	for _, tc := range cases {
		got, err := DesktopArtifactKeyForPlatform(tc.goos, tc.goarch)
		if tc.wantErr {
			if !errors.Is(err, ErrTargetNotFound) {
				t.Fatalf("DesktopArtifactKeyForPlatform(%q, %q): expected ErrTargetNotFound, got (%q, %v)", tc.goos, tc.goarch, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("DesktopArtifactKeyForPlatform(%q, %q) = (%q, %v), want (%q, nil)", tc.goos, tc.goarch, got, err, tc.want)
		}
	}
}

func TestVerifyDesktopManifestWithPolicy(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	makeSigned := func(ver string) ([]byte, []byte, []byte) {
		relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Add(-1*time.Hour).Format(time.RFC3339))
		relSHA := sha256Hex(relRaw)
		raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, now.Add(-1*time.Hour).Format(time.RFC3339), 1, defaultDesktopArtifacts(ver))
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		return raw, sig, relRaw
	}

	raw, sig, relRaw := makeSigned("0.60.1")
	if !TestKeysAllowed() {
		// Production build must fail closed with ErrTestKeyRefused when custom keys are supplied.
		if _, err := VerifyDesktopManifestWithPolicy(raw, sig, relRaw, "0.60.0", "0.60.1", false, now, WithDesktopTrustKeys([]TrustKey{tk})); !errors.Is(err, ErrTestKeyRefused) {
			t.Fatalf("prod build WithDesktopTrustKeys: expected ErrTestKeyRefused, got %v", err)
		}
		return
	}

	// Upgrade allowed.
	m, err := VerifyDesktopManifestWithPolicy(raw, sig, relRaw, "0.60.0", "0.60.1", false, now, WithDesktopTrustKeys([]TrustKey{tk}))
	if err != nil || m.Version != "0.60.1" {
		t.Fatalf("upgrade should succeed, got (%+v, %v)", m, err)
	}
	// Same-version reinstall allowed.
	if _, err := VerifyDesktopManifestWithPolicy(raw, sig, relRaw, "0.60.1", "0.60.1", false, now, WithDesktopTrustKeys([]TrustKey{tk})); err != nil {
		t.Fatalf("same-version reinstall should succeed, got %v", err)
	}
	// Downgrade refused fail-closed when allowDowngrade is false.
	if _, err := VerifyDesktopManifestWithPolicy(raw, sig, relRaw, "0.60.2", "0.60.1", false, now, WithDesktopTrustKeys([]TrustKey{tk})); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade should fail with ErrDowngrade, got %v", err)
	}
	// Downgrade above floor allowed only when allowDowngrade is true.
	if _, err := VerifyDesktopManifestWithPolicy(raw, sig, relRaw, "0.60.2", "0.60.1", true, now, WithDesktopTrustKeys([]TrustKey{tk})); err != nil {
		t.Fatalf("explicit downgrade above floor should succeed, got %v", err)
	}
	// Below ReleaseFloor ALWAYS refused, even with allowDowngrade=true.
	lowRaw, lowSig, lowRelRaw := makeSigned("0.59.157")
	if _, err := VerifyDesktopManifestWithPolicy(lowRaw, lowSig, lowRelRaw, "0.60.0", "0.59.157", true, now, WithDesktopTrustKeys([]TrustKey{tk})); !errors.Is(err, ErrBelowFloor) {
		t.Fatalf("below ReleaseFloor should fail with ErrBelowFloor, got %v", err)
	}
	// Invalid current version fails closed.
	if _, err := VerifyDesktopManifestWithPolicy(raw, sig, relRaw, "not-a-semver", "0.60.1", false, now, WithDesktopTrustKeys([]TrustKey{tk})); !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("invalid current version should fail with ErrInvalidVersion, got %v", err)
	}
}

func TestVerifyDesktopManifestV2RoundTripAndSelect(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ver := "0.862.0"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, now.Add(-1*time.Hour).Format(time.RFC3339))
	relSHA := sha256Hex(relRaw)
	arts := defaultDesktopArtifacts(ver)

	for _, appVer := range []string{"0.1.3-beta", "0.1.3", "0.2.0-alpha.1+build.42", "1.0.0"} {
		t.Run("app_version_"+appVer, func(t *testing.T) {
			raw := sampleDesktopV2JSONAt(t, ver, appVer, tk.KeyID, relSHA, now.Add(-1*time.Hour).Format(time.RFC3339), arts)
			sig := signDomain(t, priv, DesktopSigDomain, raw)

			for _, expVer := range []string{ver, ""} {
				m, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, expVer, now, []TrustKey{tk})
				if err != nil {
					t.Fatalf("verifyDesktopManifestWithKeys(expVer=%q) failed: %v", expVer, err)
				}
				if m.SchemaVersion != DesktopSchemaVersionV2 || m.AppVersion != appVer || m.Version != ver || m.ReleaseManifestSHA256 != relSHA || m.KeyID != tk.KeyID {
					t.Fatalf("unexpected verified v2 manifest: %+v", m)
				}
				win, err := m.SelectArtifact(DesktopKeyWindowsX64AppZip)
				if err != nil {
					t.Fatalf("SelectArtifact(win): %v", err)
				}
				if win.SHA256 != arts[DesktopKeyWindowsX64AppZip].SHA256 {
					t.Fatalf("SelectArtifact mismatch: %+v", win)
				}
			}
		})
	}
}

func TestVerifyDesktopManifestV2NegativeCases(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	issuedAt := now.Add(-1 * time.Hour).Format(time.RFC3339)
	ver := "0.862.0"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, issuedAt)
	relSHA := sha256Hex(relRaw)
	arts := defaultDesktopArtifacts(ver)

	signAndVerify := func(raw []byte) error {
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		_, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk})
		return err
	}

	marshalMap := func(m map[string]any) []byte {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return raw
	}

	baseV2 := func() map[string]any {
		return map[string]any{
			"alg":                     SigAlgRS256,
			"app_version":             "0.1.3-beta",
			"artifacts":               arts,
			"issued_at":               issuedAt,
			"key_id":                  tk.KeyID,
			"release_manifest_sha256": relSHA,
			"schema_version":          DesktopSchemaVersionV2,
			"version":                 ver,
		}
	}

	t.Run("v2_missing_app_version", func(t *testing.T) {
		m := baseV2()
		delete(m, "app_version")
		if err := signAndVerify(marshalMap(m)); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("v2_empty_and_null_and_typed_app_version", func(t *testing.T) {
		for _, bad := range []any{"", nil, 123, true, []string{"0.1.3"}} {
			m := baseV2()
			m["app_version"] = bad
			if err := signAndVerify(marshalMap(m)); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("app_version=%#v: expected ErrInvalidManifest, got %v", bad, err)
			}
		}
	})

	t.Run("v1_with_app_version_refused", func(t *testing.T) {
		for _, av := range []any{"0.1.3-beta", "", nil} {
			m := baseV2()
			m["schema_version"] = DesktopSchemaVersion
			m["app_version"] = av
			if err := signAndVerify(marshalMap(m)); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("v1 with app_version=%#v: expected ErrInvalidManifest, got %v", av, err)
			}
		}
	})

	t.Run("unknown_schema_versions_refused", func(t *testing.T) {
		for _, sv := range []any{0, -1, 3, 99, "2", true} {
			m := baseV2()
			m["schema_version"] = sv
			if err := signAndVerify(marshalMap(m)); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("schema_version=%#v: expected ErrInvalidManifest, got %v", sv, err)
			}
		}
	})

	t.Run("v2_extra_top_level_key_refused", func(t *testing.T) {
		m := baseV2()
		m["extra_field"] = "forbidden"
		if err := signAndVerify(marshalMap(m)); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for extra key, got %v", err)
		}
	})

	t.Run("v2_missing_required_fields_refused", func(t *testing.T) {
		for _, field := range []string{"alg", "artifacts", "issued_at", "key_id", "release_manifest_sha256", "schema_version", "version"} {
			m := baseV2()
			delete(m, field)
			if err := signAndVerify(marshalMap(m)); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("missing %s: expected ErrInvalidManifest, got %v", field, err)
			}
		}
	})

	t.Run("v2_non_canonical_key_order_refused", func(t *testing.T) {
		artsRaw, _ := json.Marshal(arts)
		nonCanon := []byte(fmt.Sprintf(
			`{"alg":"RS256","artifacts":%s,"app_version":"0.1.3-beta","issued_at":%q,"key_id":%q,"release_manifest_sha256":%q,"schema_version":2,"version":%q}`,
			artsRaw, issuedAt, tk.KeyID, relSHA, ver,
		))
		if err := signAndVerify(nonCanon); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for unsorted keys, got %v", err)
		}
	})

	t.Run("v2_tampered_app_version_fails_rs256", func(t *testing.T) {
		orig := sampleDesktopV2JSONAt(t, ver, "0.1.2-beta", tk.KeyID, relSHA, issuedAt, arts)
		sig := signDomain(t, priv, DesktopSigDomain, orig)
		tampered := sampleDesktopV2JSONAt(t, ver, "0.1.3-beta", tk.KeyID, relSHA, issuedAt, arts)
		if _, err := verifyDesktopManifestWithKeys(tampered, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature for tampered app_version, got %v", err)
		}
	})

	t.Run("v2_cross_domain_replay_refused", func(t *testing.T) {
		raw := sampleDesktopV2JSONAt(t, ver, "0.1.3-beta", tk.KeyID, relSHA, issuedAt, arts)
		for _, dom := range []string{BinariesSigDomain, ReleaseSigDomain, "a4sx-desktop-release/v2\n", ""} {
			sig := signDomain(t, priv, dom, raw)
			if _, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk}); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("domain %q replay: expected ErrBadSignature, got %v", dom, err)
			}
		}
	})

	t.Run("v2_malformed_app_versions_refused", func(t *testing.T) {
		badVersions := []string{
			"v0.1.3",
			"0.1",
			"0.1.3.4",
			"01.1.3",
			"0.01.3",
			"0.1.03",
			"0.1.3-01",
			"0.1.3-beta.01",
			"0.1.3-",
			"0.1.3+",
			"0.1.3-alpha..1",
			"0.1.3-beta_1",
			"0.1.3-β",
			" 0.1.3",
			"0.1.3\n",
			"0.1.3-" + strings.Repeat("a", MaxAppVersionLen),
			"18446744073709551616.0.0",
		}
		for _, bad := range badVersions {
			raw := sampleDesktopV2JSONAt(t, ver, bad, tk.KeyID, relSHA, issuedAt, arts)
			if err := signAndVerify(raw); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("bad app_version %q: expected ErrInvalidManifest, got %v", bad, err)
			}
		}
	})
}

func TestCompareAppVersionSemVer200Precedence(t *testing.T) {
	chains := [][]string{
		// Desktop beta-to-release progression from spec / prompt.
		{"0.1.2-beta", "0.1.3-beta", "0.1.3", "0.2.0-alpha", "0.2.0"},
		// Official SemVer 2.0.0 §11.4.4 precedence chain.
		{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"},
		// Numeric vs alphanumeric, leading-zero alphanumeric, ASCII case order, and arbitrary-length numeric ids.
		{"0.0.0-0", "0.0.0-1", "0.0.0-0a", "0.0.0-B", "0.0.0-a", "0.0.0", "0.0.1-beta.99999999999999999999999999", "0.0.1-beta.100000000000000000000000000"},
	}

	for ci, chain := range chains {
		for i := 0; i < len(chain); i++ {
			for j := 0; j < len(chain); j++ {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				got, err := CompareAppVersion(chain[i], chain[j])
				if err != nil {
					t.Fatalf("chain[%d] CompareAppVersion(%q, %q) unexpected err: %v", ci, chain[i], chain[j], err)
				}
				if got != want {
					t.Fatalf("chain[%d] CompareAppVersion(%q, %q) = %d, want %d", ci, chain[i], chain[j], got, want)
				}
			}
		}
	}

	// Build metadata MUST be ignored in precedence (§10 / §11).
	equalPairs := [][2]string{
		{"0.1.3+build.1", "0.1.3+build.2"},
		{"0.1.3+001", "0.1.3"},
		{"0.1.3-beta+abc", "0.1.3-beta+xyz"},
		{"1.0.0-beta.1+exp.sha.5114f85", "1.0.0-beta.1+20130313144700"},
	}
	for _, pair := range equalPairs {
		got, err := CompareAppVersion(pair[0], pair[1])
		if err != nil || got != 0 {
			t.Fatalf("CompareAppVersion(%q, %q) = (%d, %v), want (0, nil)", pair[0], pair[1], got, err)
		}
	}

	// Malformed, leading-zero, non-ASCII, oversized, and overflow versions MUST fail closed.
	invalid := []string{
		"",
		"0",
		"0.1",
		"0.1.2.3",
		"v0.1.2",
		"01.2.3",
		"1.02.3",
		"1.2.03",
		"1.2.3-01",
		"1.2.3-00",
		"1.2.3-beta.01",
		"1.2.3-",
		"1.2.3+",
		"1.2.3-+",
		"1.2.3-alpha..1",
		"1.2.3-alpha.",
		"1.2.3-.alpha",
		"1.2.3+build..1",
		"1.2.3+build.",
		"1.2.3+.build",
		"1.2.3-beta_1",
		"1.2.3-β",
		"1.2.3-\u0661",
		" 1.2.3",
		"1.2.3 ",
		"1.2.3\n",
		"1.2.3-" + strings.Repeat("a", MaxAppVersionLen),
		"18446744073709551616.0.0",
	}
	for _, bad := range invalid {
		if _, err := ParseAppVersion(bad); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("ParseAppVersion(%q): expected ErrInvalidVersion, got %v", bad, err)
		}
		if _, err := CompareAppVersion(bad, "0.1.3"); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("CompareAppVersion(%q, 0.1.3): expected ErrInvalidVersion, got %v", bad, err)
		}
		if _, err := CompareAppVersion("0.1.3", bad); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("CompareAppVersion(0.1.3, %q): expected ErrInvalidVersion, got %v", bad, err)
		}
	}
}

func TestCheckDesktopUpgradeFailClosed(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "release-2026-primary", false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	issuedAt := now.Add(-1 * time.Hour).Format(time.RFC3339)
	ver := "0.862.0"
	relRaw := sampleReleaseJSONAt(t, ver, tk.KeyID, issuedAt)
	relSHA := sha256Hex(relRaw)
	arts := defaultDesktopArtifacts(ver)

	// Verified v1 manifest MUST be refused for auto-upgrade (no signed app_version).
	v1Raw := sampleDesktopJSONAt(t, ver, tk.KeyID, relSHA, issuedAt, 1, arts)
	v1Sig := signDomain(t, priv, DesktopSigDomain, v1Raw)
	v1Man, err := verifyDesktopManifestWithKeys(v1Raw, v1Sig, relRaw, ver, now, []TrustKey{tk})
	if err != nil {
		t.Fatalf("v1 verify failed: %v", err)
	}
	if err := CheckDesktopUpgrade(v1Man, "0.1.2-beta"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("v1 manifest upgrade: expected ErrInvalidManifest, got %v", err)
	}

	// Nil manifest and unsupported schema_version MUST fail closed.
	if err := CheckDesktopUpgrade(nil, "0.1.2-beta"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("nil manifest: expected ErrInvalidManifest, got %v", err)
	}
	for _, sv := range []int{0, 1, 3} {
		m := &DesktopManifest{SchemaVersion: sv, AppVersion: "0.2.0"}
		if err := CheckDesktopUpgrade(m, "0.1.2-beta"); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("schema_version=%d: expected ErrInvalidManifest, got %v", sv, err)
		}
	}

	// Verified v2 manifest end-to-end upgrade / equal / downgrade / malformed checks.
	verifyV2 := func(appVer string) *DesktopManifest {
		raw := sampleDesktopV2JSONAt(t, ver, appVer, tk.KeyID, relSHA, issuedAt, arts)
		sig := signDomain(t, priv, DesktopSigDomain, raw)
		m, err := verifyDesktopManifestWithKeys(raw, sig, relRaw, ver, now, []TrustKey{tk})
		if err != nil {
			t.Fatalf("verify v2 (%s): %v", appVer, err)
		}
		return m
	}

	// Strictly higher app_version succeeds.
	upgrades := [][2]string{
		{"0.1.2-beta", "0.1.3-beta"},
		{"0.1.3-beta", "0.1.3"},
		{"0.1.3", "0.2.0-alpha"},
		{"0.2.0-alpha", "0.2.0"},
		{"0.1.3-beta.2", "0.1.3-beta.11"},
	}
	for _, tc := range upgrades {
		m := verifyV2(tc[1])
		if err := CheckDesktopUpgrade(m, tc[0]); err != nil {
			t.Fatalf("upgrade %s -> %s should succeed, got %v", tc[0], tc[1], err)
		}
	}

	// Equal app_version (including build-metadata-only difference) refused with ErrAlreadyCurrent.
	equals := [][2]string{
		{"0.1.3-beta", "0.1.3-beta"},
		{"0.1.3", "0.1.3"},
		{"0.1.3-beta+build.1", "0.1.3-beta+build.2"},
		{"0.2.0+001", "0.2.0"},
	}
	for _, tc := range equals {
		m := verifyV2(tc[1])
		if err := CheckDesktopUpgrade(m, tc[0]); !errors.Is(err, ErrAlreadyCurrent) {
			t.Fatalf("equal %s -> %s: expected ErrAlreadyCurrent, got %v", tc[0], tc[1], err)
		}
	}

	// Lower app_version (downgrade) refused with ErrDowngrade.
	downgrades := [][2]string{
		{"0.1.3-beta", "0.1.2-beta"},
		{"0.1.3", "0.1.3-beta"},
		{"0.2.0-alpha", "0.1.3"},
		{"0.2.0", "0.2.0-alpha"},
		{"0.1.3-beta.11", "0.1.3-beta.2"},
	}
	for _, tc := range downgrades {
		m := verifyV2(tc[1])
		if err := CheckDesktopUpgrade(m, tc[0]); !errors.Is(err, ErrDowngrade) {
			t.Fatalf("downgrade %s -> %s: expected ErrDowngrade, got %v", tc[0], tc[1], err)
		}
	}

	// Malformed installedAppVersion or malformed manifest.AppVersion fails closed with ErrInvalidVersion.
	validV2 := verifyV2("0.1.3-beta")
	for _, bad := range []string{"", "v0.1.2-beta", "0.1", "01.1.2", "0.1.2-01", "0.1.2-β"} {
		if err := CheckDesktopUpgrade(validV2, bad); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad installed %q: expected ErrInvalidVersion, got %v", bad, err)
		}
		badMan := &DesktopManifest{SchemaVersion: DesktopSchemaVersionV2, AppVersion: bad}
		if err := CheckDesktopUpgrade(badMan, "0.1.2-beta"); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad manifest app_version %q: expected ErrInvalidVersion, got %v", bad, err)
		}
	}
}
