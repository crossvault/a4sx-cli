package release

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func genEphemeralRSAKey(t *testing.T, keyID string, isTest bool) (*rsa.PrivateKey, TrustKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tk := TrustKey{
		KeyID: keyID,
		Kty:   "RSA",
		Alg:   SigAlgRS256,
		N:     base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		E:     base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
		Role:  "primary",
		Test:  isTest,
	}
	return priv, tk
}

func signDomain(t *testing.T, priv *rsa.PrivateKey, domain string, payload []byte) []byte {
	t.Helper()
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(payload)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h.Sum(nil))
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return EncodeSig(sig)
}

func sampleReleaseJSONAt(t *testing.T, version, keyID, issuedAt string) []byte {
	t.Helper()
	amdxSHA := strings.Repeat("a", 64)
	ipcSHA := strings.Repeat("b", 64)
	m := map[string]any{
		"alg":           SigAlgRS256,
		"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
		"ipc_proxy_sha": ipcSHA,
		"issued_at":     issuedAt,
		"key_id":        keyID,
		"version":       version,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

func sampleReleaseJSON(t *testing.T, version, keyID string) []byte {
	return sampleReleaseJSONAt(t, version, keyID, time.Now().UTC().Format(time.RFC3339))
}

func sampleBinariesJSONAt(t *testing.T, version, keyID, releaseSHA, issuedAt string, bins map[string]BinaryArtifact) []byte {
	t.Helper()
	m := map[string]any{
		"alg":                     SigAlgRS256,
		"binaries":                bins,
		"issued_at":               issuedAt,
		"key_id":                  keyID,
		"release_manifest_sha256": releaseSHA,
		"version":                 version,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

func sampleBinariesJSON(t *testing.T, version, keyID, releaseSHA string, bins map[string]BinaryArtifact) []byte {
	return sampleBinariesJSONAt(t, version, keyID, releaseSHA, time.Now().UTC().Format(time.RFC3339), bins)
}

func TestReleaseTrustSetHasNoTestKeys(t *testing.T) {
	keys := PinnedTrustKeys()
	if len(keys) != 2 {
		t.Fatalf("expected 2 pinned keys (primary + backup), got %d", len(keys))
	}

	wantFingerprints := map[string]struct {
		role string
		fp   string
	}{
		"a4sx-cli-release-2026-12": {
			role: "primary",
			fp:   "74a207c6451bbcc008b344ef9bcc569452a327e051d59da1bffdba79cf25c960",
		},
		"a4sx-cli-release-2026-12-backup": {
			role: "backup",
			fp:   "ee6837a0d3aa41101a12fc8c379c0bac1fade5ea325e14966ca3558d80708fd4",
		},
	}

	for _, k := range keys {
		if k.Test {
			t.Fatalf("pinned release key %q has Test=true", k.KeyID)
		}
		if strings.Contains(strings.ToUpper(k.KeyID), "TEST") {
			t.Fatalf("pinned release key %q looks like a test key", k.KeyID)
		}
		want, ok := wantFingerprints[k.KeyID]
		if !ok {
			t.Fatalf("unexpected pinned key_id %q", k.KeyID)
		}
		if k.Role != want.role {
			t.Fatalf("key %q role = %q, want %q", k.KeyID, k.Role, want.role)
		}
		pub, err := k.RSAPublicKey()
		if err != nil {
			t.Fatalf("key %q RSAPublicKey: %v", k.KeyID, err)
		}
		if pub.N.BitLen() != 3072 || pub.E != 65537 {
			t.Fatalf("key %q expected RSA-3072 e=65537, got %d e=%d", k.KeyID, pub.N.BitLen(), pub.E)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		fp := sha256Hex(der)
		if fp != want.fp {
			t.Fatalf("key %q DER SPKI sha256 = %s, want %s", k.KeyID, fp, want.fp)
		}
	}

	// Ensure defensive copy: mutating returned slice cannot poison PinnedTrustKeys().
	keys[0].Test = true
	keys[0].KeyID = "mutated"
	fresh := PinnedTrustKeys()
	if fresh[0].Test || fresh[0].KeyID == "mutated" {
		t.Fatal("PinnedTrustKeys did not return a defensive copy")
	}
}

func TestForeignKeyRefusedInReleaseBuild(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "foreign-prod-lookalike", false)
	relRaw := sampleReleaseJSON(t, "0.59.160", tk.KeyID)
	relSig := signDomain(t, priv, ReleaseSigDomain, relRaw)

	bins := map[string]BinaryArtifact{
		"windows-x64": {
			SHA256:  strings.Repeat("c", 64),
			Size:    1234,
			URLPath: "/cli/0.59.160/a4sx-windows-x64.zip",
		},
	}
	binRaw := sampleBinariesJSON(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), bins)
	binSig := signDomain(t, priv, BinariesSigDomain, binRaw)

	// Passing nil always verifies against the compiled-in pinned trust set, so a foreign key must fail.
	if _, err := VerifyReleaseManifest(relRaw, relSig, nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("foreign key with nil trust set: expected ErrBadSignature, got %v", err)
	}
	if _, err := VerifyBinariesManifest(binRaw, binSig, relRaw, "0.59.160", nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("foreign key binaries with nil trust set: expected ErrBadSignature, got %v", err)
	}

	// In a release build (!a4sx_testkeys), passing a caller-supplied key even with Test:false MUST be refused.
	if !testKeysAllowed {
		if _, err := VerifyReleaseManifest(relRaw, relSig, []TrustKey{tk}); !errors.Is(err, ErrTestKeyRefused) {
			t.Fatalf("release build must refuse caller-supplied key (Test:false) on release manifest: got %v", err)
		}
		if _, err := VerifyBinariesManifest(binRaw, binSig, relRaw, "0.59.160", []TrustKey{tk}); !errors.Is(err, ErrTestKeyRefused) {
			t.Fatalf("release build must refuse caller-supplied key (Test:false) on binaries manifest: got %v", err)
		}
	}
}

func TestValidateIssuedAt(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// Valid timestamps within [now-180d, now+1d].
	for _, good := range []string{
		now.Format(time.RFC3339),
		now.Add(-179 * 24 * time.Hour).Format(time.RFC3339),
		now.Add(-ReleaseIssuedMaxAge).Format(time.RFC3339),
		now.Add(23 * time.Hour).Format(time.RFC3339),
		now.Add(ReleaseIssuedMaxSkew).Format(time.RFC3339),
	} {
		if err := validateIssuedAt(good, now); err != nil {
			t.Errorf("validateIssuedAt(%q) unexpected error: %v", good, err)
		}
	}

	// Bad shapes.
	for _, badShape := range []string{
		"",
		"2026-12-19",
		"not-a-date",
		"2026-12-19T12:00:00+00:00",
		"2026-13-45T00:00:00Z",
	} {
		if err := validateIssuedAt(badShape, now); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("validateIssuedAt(%q) = %v, want ErrInvalidManifest", badShape, err)
		}
	}

	// Too old (> 180 days) and too far in the future (> 1 day).
	for _, stale := range []string{
		now.Add(-ReleaseIssuedMaxAge - time.Second).Format(time.RFC3339),
		now.Add(-365 * 24 * time.Hour).Format(time.RFC3339),
		now.Add(ReleaseIssuedMaxSkew + time.Second).Format(time.RFC3339),
		now.Add(48 * time.Hour).Format(time.RFC3339),
	} {
		if err := validateIssuedAt(stale, now); !errors.Is(err, ErrStaleManifest) {
			t.Errorf("validateIssuedAt(%q) = %v, want ErrStaleManifest", stale, err)
		}
	}
}

func TestVerifyBoundReleaseAndBinariesChain(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "ephemeral-2026", false)
	trust := []TrustKey{tk}
	now := time.Now().UTC()

	relRaw := sampleReleaseJSONAt(t, "0.59.160", tk.KeyID, now.Format(time.RFC3339))
	relSig := signDomain(t, priv, ReleaseSigDomain, relRaw)

	rel, err := verifyReleaseManifestWithKeys(relRaw, relSig, now, trust)
	if err != nil {
		t.Fatalf("verifyReleaseManifestWithKeys failed: %v", err)
	}
	if rel.Version != "0.59.160" || rel.KeyID != tk.KeyID {
		t.Fatalf("unexpected release manifest: %+v", rel)
	}

	winBin := []byte("fake-windows-zip-payload")
	winSum := sha256.Sum256(winBin)
	linBin := []byte("fake-linux-targz-payload")
	linSum := sha256.Sum256(linBin)
	macBin := []byte("fake-macos-targz-payload")
	macSum := sha256.Sum256(macBin)

	bins := map[string]BinaryArtifact{
		"windows-x64": {
			SHA256:  hex.EncodeToString(winSum[:]),
			Size:    int64(len(winBin)),
			URLPath: ExpectedURLPath(rel.Version, "windows-x64"),
		},
		"linux-x64": {
			SHA256:  hex.EncodeToString(linSum[:]),
			Size:    int64(len(linBin)),
			URLPath: ExpectedURLPath(rel.Version, "linux-x64"),
		},
		"macos-arm64": {
			SHA256:  hex.EncodeToString(macSum[:]),
			Size:    int64(len(macBin)),
			URLPath: ExpectedURLPath(rel.Version, "macos-arm64"),
		},
	}

	binRaw := sampleBinariesJSONAt(t, rel.Version, tk.KeyID, sha256Hex(relRaw), now.Format(time.RFC3339), bins)
	binSig := signDomain(t, priv, BinariesSigDomain, binRaw)

	bm, err := verifyBinariesManifestWithKeys(binRaw, binSig, relRaw, rel.Version, now, trust)
	if err != nil {
		t.Fatalf("VerifyBinariesManifest failed: %v", err)
	}
	art, err := bm.Artifact("windows", "amd64")
	if err != nil {
		t.Fatalf("Artifact(windows/amd64): %v", err)
	}
	if art.URLPath != "/cli/0.59.160/a4sx-windows-x64.zip" || art.Size != int64(len(winBin)) {
		t.Fatalf("unexpected windows artifact: %+v", art)
	}
	macArt, err := bm.Artifact("darwin", "arm64")
	if err != nil {
		t.Fatalf("Artifact(darwin/arm64): %v", err)
	}
	if macArt.URLPath != "/cli/0.59.160/a4sx-macos-arm64.tar.gz" {
		t.Fatalf("unexpected macos artifact: %+v", macArt)
	}
	if err := VerifyArtifactBytes(winBin, art); err != nil {
		t.Fatalf("VerifyArtifactBytes failed on valid bytes: %v", err)
	}
	if err := VerifyArtifactBytes([]byte("tampered"), art); !errors.Is(err, ErrArtifactMismatch) {
		t.Fatalf("expected ErrArtifactMismatch, got %v", err)
	}
	if _, err := bm.Artifact("freebsd", "amd64"); !errors.Is(err, ErrTargetNotFound) {
		t.Fatalf("expected ErrTargetNotFound, got %v", err)
	}
}

func TestVerifyFailures(t *testing.T) {
	priv, tk := genEphemeralRSAKey(t, "ephemeral-2026", false)
	otherPriv, otherTK := genEphemeralRSAKey(t, "stranger-key", false)
	trust := []TrustKey{tk}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	freshTS := now.Format(time.RFC3339)

	relRaw := sampleReleaseJSONAt(t, "0.59.160", tk.KeyID, freshTS)
	relSig := signDomain(t, priv, ReleaseSigDomain, relRaw)

	bins := map[string]BinaryArtifact{
		"windows-x64": {
			SHA256:  strings.Repeat("c", 64),
			Size:    1234,
			URLPath: "/cli/0.59.160/a4sx-windows-x64.zip",
		},
	}
	binRaw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), freshTS, bins)
	binSig := signDomain(t, priv, BinariesSigDomain, binRaw)

	t.Run("tampered_release_json", func(t *testing.T) {
		tampered := []byte(strings.Replace(string(relRaw), "0.59.160", "0.59.161", 1))
		_, err := verifyReleaseManifestWithKeys(tampered, relSig, now, trust)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature, got %v", err)
		}
	})

	t.Run("tampered_binaries_json", func(t *testing.T) {
		tampered := []byte(strings.Replace(string(binRaw), "1234", "1235", 1))
		_, err := verifyBinariesManifestWithKeys(tampered, binSig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature, got %v", err)
		}
	})

	t.Run("wrong_domain_prefix_release", func(t *testing.T) {
		wrongSig := signDomain(t, priv, BinariesSigDomain, relRaw)
		_, err := verifyReleaseManifestWithKeys(relRaw, wrongSig, now, trust)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature, got %v", err)
		}
	})

	t.Run("wrong_domain_prefix_binaries", func(t *testing.T) {
		wrongSig := signDomain(t, priv, ReleaseSigDomain, binRaw)
		_, err := verifyBinariesManifestWithKeys(binRaw, wrongSig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature, got %v", err)
		}
	})

	t.Run("mismatched_release_manifest_sha256", func(t *testing.T) {
		badRelSHA := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, strings.Repeat("f", 64), freshTS, bins)
		sig := signDomain(t, priv, BinariesSigDomain, badRelSHA)
		_, err := verifyBinariesManifestWithKeys(badRelSHA, sig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrManifestHashMismatch) {
			t.Fatalf("expected ErrManifestHashMismatch, got %v", err)
		}
	})

	t.Run("mismatched_version", func(t *testing.T) {
		_, err := verifyBinariesManifestWithKeys(binRaw, binSig, relRaw, "0.59.161", now, trust)
		if !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("expected ErrVersionMismatch, got %v", err)
		}
	})

	t.Run("unknown_signer_key_fails_before_parse", func(t *testing.T) {
		strangerSig := signDomain(t, otherPriv, ReleaseSigDomain, relRaw)
		_, err := verifyReleaseManifestWithKeys(relRaw, strangerSig, now, trust)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature, got %v", err)
		}
	})

	t.Run("unknown_key_id_in_manifest", func(t *testing.T) {
		badKeyIDRaw := sampleReleaseJSONAt(t, "0.59.160", "unknown-key-id", freshTS)
		sig := signDomain(t, priv, ReleaseSigDomain, badKeyIDRaw)
		_, err := verifyReleaseManifestWithKeys(badKeyIDRaw, sig, now, trust)
		if !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("expected ErrUnknownKey, got %v", err)
		}
	})

	t.Run("malformed_json_unsigned_fails_before_parse", func(t *testing.T) {
		badJSON := []byte("{not valid json")
		_, err := verifyReleaseManifestWithKeys(badJSON, relSig, now, trust)
		if !errors.Is(err, ErrBadSignature) {
			t.Fatalf("expected ErrBadSignature before JSON parse, got %v", err)
		}
	})

	t.Run("malformed_json_even_when_signed", func(t *testing.T) {
		badJSON := []byte("{not valid json")
		sig := signDomain(t, priv, ReleaseSigDomain, badJSON)
		_, err := verifyReleaseManifestWithKeys(badJSON, sig, now, trust)
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("missing_version_in_release_manifest", func(t *testing.T) {
		noVer := sampleReleaseJSONAt(t, "", tk.KeyID, freshTS)
		sig := signDomain(t, priv, ReleaseSigDomain, noVer)
		_, err := verifyReleaseManifestWithKeys(noVer, sig, now, trust)
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("non_canonical_binaries_json_refused", func(t *testing.T) {
		nonCanon := append(append([]byte(nil), binRaw...), '\n')
		sig := signDomain(t, priv, BinariesSigDomain, nonCanon)
		_, err := verifyBinariesManifestWithKeys(nonCanon, sig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for trailing newline, got %v", err)
		}
	})

	t.Run("path_traversal_url_path_refused", func(t *testing.T) {
		badBins := map[string]BinaryArtifact{
			"windows-x64": {
				SHA256:  strings.Repeat("c", 64),
				Size:    100,
				URLPath: "/cli/0.59.160/../evil.zip",
			},
		}
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), freshTS, badBins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		_, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest, got %v", err)
		}
	})

	t.Run("wrong_archive_extension_refused", func(t *testing.T) {
		badBins := map[string]BinaryArtifact{
			"windows-x64": {
				SHA256:  strings.Repeat("c", 64),
				Size:    100,
				URLPath: "/cli/0.59.160/a4sx-windows-x64.tar.gz",
			},
		}
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), freshTS, badBins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		_, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for .tar.gz on windows-x64, got %v", err)
		}
	})

	t.Run("oversized_artifact_refused", func(t *testing.T) {
		badBins := map[string]BinaryArtifact{
			"windows-x64": {
				SHA256:  strings.Repeat("c", 64),
				Size:    MaxArtifactBytes + 1,
				URLPath: "/cli/0.59.160/a4sx-windows-x64.zip",
			},
		}
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), freshTS, badBins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		_, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust)
		if !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for size > 256 MiB, got %v", err)
		}
	})

	t.Run("test_key_refused_in_release_build", func(t *testing.T) {
		testPriv, testTK := genEphemeralRSAKey(t, "TEST-key", true)
		raw := sampleReleaseJSONAt(t, "0.59.160", testTK.KeyID, freshTS)
		sig := signDomain(t, testPriv, ReleaseSigDomain, raw)
		_, err := VerifyReleaseManifestAt(raw, sig, now, []TrustKey{testTK})
		if !testKeysAllowed && !errors.Is(err, ErrTestKeyRefused) {
			t.Fatalf("expected ErrTestKeyRefused, got %v", err)
		}
	})

	// S1: issued_at freshness window on both release and binaries manifests.
	t.Run("stale_release_manifest_refused", func(t *testing.T) {
		oldTS := now.Add(-ReleaseIssuedMaxAge - time.Hour).Format(time.RFC3339)
		raw := sampleReleaseJSONAt(t, "0.59.160", tk.KeyID, oldTS)
		sig := signDomain(t, priv, ReleaseSigDomain, raw)
		if _, err := verifyReleaseManifestWithKeys(raw, sig, now, trust); !errors.Is(err, ErrStaleManifest) {
			t.Fatalf("expected ErrStaleManifest for old release manifest, got %v", err)
		}
	})

	t.Run("future_release_manifest_refused", func(t *testing.T) {
		futTS := now.Add(ReleaseIssuedMaxSkew + time.Hour).Format(time.RFC3339)
		raw := sampleReleaseJSONAt(t, "0.59.160", tk.KeyID, futTS)
		sig := signDomain(t, priv, ReleaseSigDomain, raw)
		if _, err := verifyReleaseManifestWithKeys(raw, sig, now, trust); !errors.Is(err, ErrStaleManifest) {
			t.Fatalf("expected ErrStaleManifest for future release manifest, got %v", err)
		}
	})

	t.Run("stale_binaries_manifest_refused", func(t *testing.T) {
		oldTS := now.Add(-ReleaseIssuedMaxAge - time.Hour).Format(time.RFC3339)
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), oldTS, bins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		if _, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust); !errors.Is(err, ErrStaleManifest) {
			t.Fatalf("expected ErrStaleManifest for old binaries manifest, got %v", err)
		}
	})

	t.Run("future_binaries_manifest_refused", func(t *testing.T) {
		futTS := now.Add(ReleaseIssuedMaxSkew + time.Hour).Format(time.RFC3339)
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), futTS, bins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		if _, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust); !errors.Is(err, ErrStaleManifest) {
			t.Fatalf("expected ErrStaleManifest for future binaries manifest, got %v", err)
		}
	})

	// S2: canonical form & closed field set on release manifest.
	t.Run("non_canonical_release_json_refused", func(t *testing.T) {
		nonCanon := append(append([]byte(nil), relRaw...), '\n')
		sig := signDomain(t, priv, ReleaseSigDomain, nonCanon)
		if _, err := verifyReleaseManifestWithKeys(nonCanon, sig, now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for trailing newline on release manifest, got %v", err)
		}
	})

	t.Run("release_manifest_unknown_top_level_field_refused", func(t *testing.T) {
		amdxSHA := strings.Repeat("a", 64)
		ipcSHA := strings.Repeat("b", 64)
		m := map[string]any{
			"alg":           SigAlgRS256,
			"bogus":         "nope",
			"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
			"ipc_proxy_sha": ipcSHA,
			"issued_at":     freshTS,
			"key_id":        tk.KeyID,
			"version":       "0.59.160",
		}
		raw, _ := json.Marshal(m)
		sig := signDomain(t, priv, ReleaseSigDomain, raw)
		if _, err := verifyReleaseManifestWithKeys(raw, sig, now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for unknown top-level field, got %v", err)
		}
	})

	// S1 (Python 0.59.192 parity): optional valid `runtime`, empty `next_keys: []`,
	// and extra fields on `next_keys` entries are accepted; malformed `runtime` is refused.
	t.Run("release_manifest_python_059192_runtime_and_next_keys_accepted", func(t *testing.T) {
		amdxSHA := strings.Repeat("a", 64)
		ipcSHA := strings.Repeat("b", 64)
		rtSHA := strings.Repeat("d", 64)

		// 1. Valid optional `runtime` field matching Python 0.59.192 _runtime_field_ok.
		mRT := map[string]any{
			"alg":           SigAlgRS256,
			"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
			"ipc_proxy_sha": ipcSHA,
			"issued_at":     freshTS,
			"key_id":        tk.KeyID,
			"runtime": map[string]string{
				"macos-arm64": rtSHA,
				"version":     "3.12.7+20241016",
			},
			"version": "0.59.192",
		}
		rawRT, _ := json.Marshal(mRT)
		sigRT := signDomain(t, priv, ReleaseSigDomain, rawRT)
		gotRT, err := verifyReleaseManifestWithKeys(rawRT, sigRT, now, trust)
		if err != nil {
			t.Fatalf("valid runtime field should be accepted: %v", err)
		}
		if gotRT.Runtime["version"] != "3.12.7+20241016" || gotRT.Runtime["macos-arm64"] != rtSHA {
			t.Fatalf("unexpected parsed runtime: %+v", gotRT.Runtime)
		}

		// 2. Malformed `runtime` field is refused.
		mBadRT := map[string]any{
			"alg":           SigAlgRS256,
			"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
			"ipc_proxy_sha": ipcSHA,
			"issued_at":     freshTS,
			"key_id":        tk.KeyID,
			"runtime":       map[string]string{"python": "3.11"},
			"version":       "0.59.192",
		}
		rawBadRT, _ := json.Marshal(mBadRT)
		sigBadRT := signDomain(t, priv, ReleaseSigDomain, rawBadRT)
		if _, err := verifyReleaseManifestWithKeys(rawBadRT, sigBadRT, now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for malformed runtime, got %v", err)
		}

		// 3. Empty `next_keys: []` is accepted.
		mEmptyNK := map[string]any{
			"alg":           SigAlgRS256,
			"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
			"ipc_proxy_sha": ipcSHA,
			"issued_at":     freshTS,
			"key_id":        tk.KeyID,
			"next_keys":     []any{},
			"version":       "0.59.192",
		}
		rawEmptyNK, _ := json.Marshal(mEmptyNK)
		sigEmptyNK := signDomain(t, priv, ReleaseSigDomain, rawEmptyNK)
		if _, err := verifyReleaseManifestWithKeys(rawEmptyNK, sigEmptyNK, now, trust); err != nil {
			t.Fatalf("empty next_keys list should be accepted: %v", err)
		}

		// 4. Extra fields on `next_keys` entries (e.g. role, not_before) are accepted.
		mExtraNK := map[string]any{
			"alg":           SigAlgRS256,
			"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
			"ipc_proxy_sha": ipcSHA,
			"issued_at":     freshTS,
			"key_id":        tk.KeyID,
			"next_keys": []map[string]any{
				{
					"alg":        SigAlgRS256,
					"key_id":     "a4sx-cli-release-2027-06",
					"not_before": "2027-06-01T00:00:00Z",
					"role":       "next-primary",
				},
			},
			"version": "0.59.192",
		}
		rawExtraNK, _ := json.Marshal(mExtraNK)
		sigExtraNK := signDomain(t, priv, ReleaseSigDomain, rawExtraNK)
		gotNK, err := verifyReleaseManifestWithKeys(rawExtraNK, sigExtraNK, now, trust)
		if err != nil {
			t.Fatalf("next_keys entry with extra fields should be accepted: %v", err)
		}
		if len(gotNK.NextKeys) != 1 || gotNK.NextKeys[0].Extra["role"] != "next-primary" {
			t.Fatalf("unexpected parsed next_keys: %+v", gotNK.NextKeys)
		}
	})

	// S5: kill all 5 mutation survivors.
	t.Run("mutation_unknown_platform_key_refused", func(t *testing.T) {
		badBins := map[string]BinaryArtifact{
			"freebsd-x64": {
				SHA256:  strings.Repeat("c", 64),
				Size:    100,
				URLPath: "/cli/0.59.160/a4sx-freebsd-x64.tar.gz",
			},
		}
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), freshTS, badBins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		if _, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for freebsd-x64, got %v", err)
		}
	})

	t.Run("mutation_empty_binaries_map_refused", func(t *testing.T) {
		raw := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), freshTS, map[string]BinaryArtifact{})
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		if _, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for empty binaries map, got %v", err)
		}
	})

	t.Run("mutation_binaries_key_id_names_other_trusted_key", func(t *testing.T) {
		bothTrust := []TrustKey{tk, otherTK}
		// Signed by priv (tk), but manifest claims key_id of otherTK.
		raw := sampleBinariesJSONAt(t, "0.59.160", otherTK.KeyID, sha256Hex(relRaw), freshTS, bins)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		if _, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, bothTrust); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("expected ErrUnknownKey when binaries key_id != verifying key, got %v", err)
		}
	})

	t.Run("mutation_binaries_wrong_alg_refused", func(t *testing.T) {
		m := map[string]any{
			"alg":                     "RS512",
			"binaries":                bins,
			"issued_at":               freshTS,
			"key_id":                  tk.KeyID,
			"release_manifest_sha256": sha256Hex(relRaw),
			"version":                 "0.59.160",
		}
		raw, _ := json.Marshal(m)
		sig := signDomain(t, priv, BinariesSigDomain, raw)
		if _, err := verifyBinariesManifestWithKeys(raw, sig, relRaw, "0.59.160", now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for alg=RS512, got %v", err)
		}
	})

	t.Run("mutation_bad_issued_at_shape_refused", func(t *testing.T) {
		relBad := sampleReleaseJSONAt(t, "0.59.160", tk.KeyID, "2026-12-19")
		relBadSig := signDomain(t, priv, ReleaseSigDomain, relBad)
		if _, err := verifyReleaseManifestWithKeys(relBad, relBadSig, now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for bad release issued_at, got %v", err)
		}

		binBad := sampleBinariesJSONAt(t, "0.59.160", tk.KeyID, sha256Hex(relRaw), "2026-12-19", bins)
		binBadSig := signDomain(t, priv, BinariesSigDomain, binBad)
		if _, err := verifyBinariesManifestWithKeys(binBad, binBadSig, relRaw, "0.59.160", now, trust); !errors.Is(err, ErrInvalidManifest) {
			t.Fatalf("expected ErrInvalidManifest for bad binaries issued_at, got %v", err)
		}
	})
}

func TestCheckVersionPolicy(t *testing.T) {
	if err := CheckVersionPolicy("0.59.160", "0.59.161", false); err != nil {
		t.Fatalf("upgrade should pass: %v", err)
	}
	if err := CheckVersionPolicy("0.59.161", "0.59.160", false); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade without allowDowngrade: expected ErrDowngrade, got %v", err)
	}
	if err := CheckVersionPolicy("0.59.160", "0.59.160", false); err != nil {
		t.Fatalf("same-version reinstall should pass (matching Python): got %v", err)
	}
	if err := CheckVersionPolicy("0.59.161", "0.59.160", true); err != nil {
		t.Fatalf("downgrade with allowDowngrade should pass: %v", err)
	}
	if err := CheckVersionPolicy("0.59.160", "0.59.158", true); err != nil {
		t.Fatalf("downgrade to exact ReleaseFloor (0.59.158) with allowDowngrade should pass: %v", err)
	}
	if err := CheckVersionPolicy("0.59.160", "0.59.157", false); !errors.Is(err, ErrBelowFloor) {
		t.Fatalf("below ReleaseFloor without allowDowngrade: expected ErrBelowFloor, got %v", err)
	}
	if err := CheckVersionPolicy("0.59.160", "0.59.157", true); !errors.Is(err, ErrBelowFloor) {
		t.Fatalf("below ReleaseFloor WITH allowDowngrade must STILL fail: expected ErrBelowFloor, got %v", err)
	}
}

func TestValidateReleaseVersion(t *testing.T) {
	for _, good := range []string{"0.59.158", "0.59.160", "1.0.0", "2.10.3"} {
		if err := ValidateReleaseVersion(good); err != nil {
			t.Errorf("ValidateReleaseVersion(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{"", "0.0.0", "0.0.0-go", "0.0.0-dev", "v0.59.160", "01.2.3", "1.2", "dev"} {
		if err := ValidateReleaseVersion(bad); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("ValidateReleaseVersion(%q) = %v, want ErrInvalidVersion", bad, err)
		}
	}
}
