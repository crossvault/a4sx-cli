package install

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

type desktopTestFixture struct {
	priv     *rsa.PrivateKey
	trustKey release.TrustKey
	now      time.Time
}

func newDesktopTestFixture(t *testing.T) *desktopTestFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tk := release.TrustKey{
		KeyID: "ephemeral-desktop-2026",
		Kty:   "RSA",
		Alg:   release.SigAlgRS256,
		N:     base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		E:     base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
		Role:  "primary",
		Test:  false,
	}
	return &desktopTestFixture{
		priv:     priv,
		trustKey: tk,
		now:      time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
}

func (f *desktopTestFixture) sign(t *testing.T, domain string, raw []byte) []byte {
	t.Helper()
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(raw)
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.priv, crypto.SHA256, h.Sum(nil))
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return release.EncodeSig(sig)
}

func desktopSHA256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// withEphemeralDesktopVerify hooks release verification for plain `go test` runs
// (without -tags a4sx_testkeys) while enforcing full signature, domain separation,
// release_manifest_sha256 binding, version binding, non-empty expectedVersion,
// and ValidateDesktopURLPath checks. Under `-tags a4sx_testkeys`, it leaves the
// real release.VerifyReleaseManifestAt and release.VerifyDesktopManifest active
// while still asserting that expectedVersion is non-empty.
func (f *desktopTestFixture) withEphemeralDesktopVerify(t *testing.T) *atomic.Value {
	t.Helper()
	var seenExpectedVersion atomic.Value
	origRel := verifyDesktopBaseReleaseFunc
	origDesk := verifyDesktopManifestFunc
	origDeskDomain := verifyDesktopManifestWithDomainFunc
	t.Cleanup(func() {
		verifyDesktopBaseReleaseFunc = origRel
		verifyDesktopManifestFunc = origDesk
		verifyDesktopManifestWithDomainFunc = origDeskDomain
	})

	if release.TestKeysAllowed() {
		verifyDesktopManifestFunc = func(manifestBytes, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []release.TrustKey) (*release.DesktopManifest, error) {
			seenExpectedVersion.Store(expectedVersion)
			return origDesk(manifestBytes, sigBytes, verifiedReleaseRaw, expectedVersion, now, keys)
		}
		verifyDesktopManifestWithDomainFunc = func(manifestBytes, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []release.TrustKey, sigDomain string) (*release.DesktopManifest, error) {
			seenExpectedVersion.Store(expectedVersion)
			return origDeskDomain(manifestBytes, sigBytes, verifiedReleaseRaw, expectedVersion, now, keys, sigDomain)
		}
		return &seenExpectedVersion
	}

	verifySig := func(domain string, raw, sig []byte) error {
		rawSig, err := release.DecodeSig(sig)
		if err != nil {
			return err
		}
		h := sha256.New()
		h.Write([]byte(domain))
		h.Write(raw)
		if err := rsa.VerifyPKCS1v15(&f.priv.PublicKey, crypto.SHA256, h.Sum(nil), rawSig); err != nil {
			return release.ErrBadSignature
		}
		return nil
	}

	verifyDesktopBaseReleaseFunc = func(rawJSON, sigBytes []byte, _ time.Time, _ []release.TrustKey) (*release.ReleaseManifest, error) {
		if err := verifySig(release.ReleaseSigDomain, rawJSON, sigBytes); err != nil {
			return nil, err
		}
		var m release.ReleaseManifest
		if err := json.Unmarshal(rawJSON, &m); err != nil {
			return nil, release.ErrInvalidManifest
		}
		if m.KeyID != f.trustKey.KeyID {
			return nil, release.ErrUnknownKey
		}
		return &m, nil
	}

	verifyDesktopManifestWithDomainFunc = func(manifestBytes, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, _ time.Time, _ []release.TrustKey, sigDomain string) (*release.DesktopManifest, error) {
		seenExpectedVersion.Store(expectedVersion)
		if expectedVersion == "" {
			return nil, release.ErrMissingInput
		}
		if sigDomain == "" {
			sigDomain = release.DesktopSigDomain
		}
		if err := verifySig(sigDomain, manifestBytes, sigBytes); err != nil {
			return nil, err
		}
		var m release.DesktopManifest
		dec := json.NewDecoder(bytes.NewReader(manifestBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, release.ErrInvalidManifest
		}
		if m.KeyID != f.trustKey.KeyID || m.Alg != release.SigAlgRS256 {
			return nil, release.ErrInvalidManifest
		}
		switch m.SchemaVersion {
		case release.DesktopSchemaVersion:
			if m.AppVersion != "" {
				return nil, release.ErrInvalidManifest
			}
		case release.DesktopSchemaVersionV2:
			if _, err := release.ParseAppVersion(m.AppVersion); err != nil {
				return nil, release.ErrInvalidManifest
			}
		default:
			return nil, release.ErrInvalidManifest
		}
		if m.Version != expectedVersion {
			return nil, release.ErrVersionMismatch
		}
		wantRelSHA := desktopSHA256HexBytes(verifiedReleaseRaw)
		if subtle.ConstantTimeCompare([]byte(m.ReleaseManifestSHA256), []byte(wantRelSHA)) != 1 {
			return nil, release.ErrManifestHashMismatch
		}
		for _, art := range m.Artifacts {
			if !release.ValidateDesktopURLPath(art.URLPath, m.Version) {
				return nil, release.ErrInvalidManifest
			}
		}
		return &m, nil
	}
	verifyDesktopManifestFunc = func(manifestBytes, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, now time.Time, keys []release.TrustKey) (*release.DesktopManifest, error) {
		return verifyDesktopManifestWithDomainFunc(manifestBytes, sigBytes, verifiedReleaseRaw, expectedVersion, now, keys, release.DesktopSigDomain)
	}
	return &seenExpectedVersion
}

type desktopServerConfig struct {
	version             string
	schemaVersion       int               // defaults to release.DesktopSchemaVersion (1) if 0
	appVersion          string            // required when schemaVersion == 2
	artifacts           map[string][]byte // key -> signed payload bytes
	servedOverride      map[string][]byte // optional key -> bytes actually served (tamper test)
	urlPathOverride     map[string]string // optional key -> custom url_path
	badReleaseSig       bool
	badDesktopSig       bool
	desktopSigDomain    string // optional override domain (cross-domain replay test)
	wrongReleaseHash    bool
	redirectArtifactKey string
}

type desktopTestServer struct {
	srv            *httptest.Server
	host           string
	desktopFetches *atomic.Int32
	downloadsByKey map[string]*atomic.Int32
}

func (f *desktopTestFixture) startServer(t *testing.T, cfg desktopServerConfig) *desktopTestServer {
	t.Helper()
	issuedAt := f.now.Add(-1 * time.Hour).Format(time.RFC3339)

	relObj := map[string]any{
		"alg":           release.SigAlgRS256,
		"files":         map[string]string{"amdx.py": strings.Repeat("a", 64), "ipc_proxy.py": strings.Repeat("b", 64)},
		"ipc_proxy_sha": strings.Repeat("b", 64),
		"issued_at":     issuedAt,
		"key_id":        f.trustKey.KeyID,
		"version":       cfg.version,
	}
	relRaw, err := json.Marshal(relObj)
	if err != nil {
		t.Fatalf("marshal release: %v", err)
	}
	relSig := f.sign(t, release.ReleaseSigDomain, relRaw)
	if cfg.badReleaseSig {
		relSig = release.EncodeSig(bytes.Repeat([]byte{0x42}, 256))
	}

	relSHA := desktopSHA256HexBytes(relRaw)
	if cfg.wrongReleaseHash {
		relSHA = strings.Repeat("f", 64)
	}

	deskArts := make(map[string]release.DesktopArtifact, len(cfg.artifacts))
	downloadsByKey := make(map[string]*atomic.Int32, len(cfg.artifacts))
	routeByKey := make(map[string]string, len(cfg.artifacts))

	defaultFilename := func(key string) string {
		switch key {
		case release.DesktopKeyMacOSUniversalAppTar:
			return "a4sx-desktop-macos-universal.app.tar.gz"
		case release.DesktopKeyMacOSUniversalDMG:
			return "a4sx-desktop-macos-universal.dmg"
		case release.DesktopKeyWindowsX64AppZip:
			return "a4sx-desktop-windows-x64.zip"
		case DesktopKeyLinuxX64AppTar:
			return "a4sx-desktop-linux-x64.tar.gz"
		case DesktopKeyLinuxArm64AppTar:
			return "a4sx-desktop-linux-arm64.tar.gz"
		default:
			return "a4sx-desktop-" + key + ".bin"
		}
	}

	for key, payload := range cfg.artifacts {
		urlPath := "/cli/" + cfg.version + "/" + defaultFilename(key)
		if ov, ok := cfg.urlPathOverride[key]; ok {
			urlPath = ov
		}
		deskArts[key] = release.DesktopArtifact{
			SHA256:  desktopSHA256HexBytes(payload),
			Size:    int64(len(payload)),
			URLPath: urlPath,
		}
		downloadsByKey[key] = &atomic.Int32{}
		routeByKey[key] = urlPath
	}

	schemaVer := cfg.schemaVersion
	if schemaVer == 0 {
		schemaVer = release.DesktopSchemaVersion
	}
	deskObj := map[string]any{
		"alg":                     release.SigAlgRS256,
		"artifacts":               deskArts,
		"issued_at":               issuedAt,
		"key_id":                  f.trustKey.KeyID,
		"release_manifest_sha256": relSHA,
		"schema_version":          schemaVer,
		"version":                 cfg.version,
	}
	if schemaVer == release.DesktopSchemaVersionV2 || cfg.appVersion != "" {
		deskObj["app_version"] = cfg.appVersion
	}
	deskRaw, err := json.Marshal(deskObj)
	if err != nil {
		t.Fatalf("marshal desktop: %v", err)
	}
	sigDomain := release.DesktopSigDomain
	if cfg.desktopSigDomain != "" {
		sigDomain = cfg.desktopSigDomain
	}
	deskSig := f.sign(t, sigDomain, deskRaw)
	if cfg.badDesktopSig {
		deskSig = release.EncodeSig(bytes.Repeat([]byte{0x99}, 256))
	}

	var desktopFetches atomic.Int32
	prefix := "/cli/" + cfg.version
	mux := http.NewServeMux()
	mux.HandleFunc(DesktopVersionPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-cache" || r.Header.Get("Pragma") != "no-cache" {
			t.Errorf("/cli/version missing no-cache headers")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cli":"` + cfg.version + `"}`))
	})
	mux.HandleFunc(prefix+"/release.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relRaw) })
	mux.HandleFunc(prefix+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relSig) })
	mux.HandleFunc(prefix+"/desktop.json", func(w http.ResponseWriter, r *http.Request) {
		desktopFetches.Add(1)
		_, _ = w.Write(deskRaw)
	})
	mux.HandleFunc(prefix+"/desktop.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(deskSig) })

	for key, route := range routeByKey {
		k := key
		payload := cfg.artifacts[k]
		if ov, ok := cfg.servedOverride[k]; ok {
			payload = ov
		}
		counter := downloadsByKey[k]
		if !strings.HasPrefix(route, "/") {
			continue
		}
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			if cfg.redirectArtifactKey == k {
				http.Redirect(w, r, "https://evil.example/hijack.dmg", http.StatusFound)
				return
			}
			_, _ = w.Write(payload)
		})
	}

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server url: %v", err)
	}
	return &desktopTestServer{
		srv:            srv,
		host:           u.Host,
		desktopFetches: &desktopFetches,
		downloadsByKey: downloadsByKey,
	}
}

func TestDesktopUpdateHappyPathPlatforms(t *testing.T) {
	f := newDesktopTestFixture(t)
	seenVer := f.withEphemeralDesktopVerify(t)

	macTarPayload := []byte("verified-macos-universal-app-tar-bytes")
	macDMGPayload := []byte("verified-macos-universal-dmg-bytes")
	winZipPayload := []byte("verified-windows-x64-app-zip-bytes")

	ts := f.startServer(t, desktopServerConfig{
		version: "0.60.1",
		artifacts: map[string][]byte{
			release.DesktopKeyMacOSUniversalAppTar: macTarPayload,
			release.DesktopKeyMacOSUniversalDMG:    macDMGPayload,
			release.DesktopKeyWindowsX64AppZip:     winZipPayload,
		},
	})

	cases := []struct {
		name        string
		goos        string
		goarch      string
		artifactKey string
		targetVer   string
		wantKey     string
		wantPayload []byte
	}{
		{"darwin_arm64", "darwin", "arm64", "", "", release.DesktopKeyMacOSUniversalAppTar, macTarPayload},
		{"darwin_x64", "darwin", "amd64", "", "0.60.1", release.DesktopKeyMacOSUniversalAppTar, macTarPayload},
		{"darwin_universal", "darwin", "universal", "", "", release.DesktopKeyMacOSUniversalAppTar, macTarPayload},
		{"darwin_explicit_dmg", "darwin", "arm64", release.DesktopKeyMacOSUniversalDMG, "", release.DesktopKeyMacOSUniversalDMG, macDMGPayload},
		{"windows_amd64", "windows", "amd64", "", "", release.DesktopKeyWindowsX64AppZip, winZipPayload},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			destDir := filepath.Join(t.TempDir(), "stage")
			applyCalled := false
			res, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
				BaseURL:        ts.srv.URL,
				AllowedHosts:   []string{ts.host},
				CurrentVersion: "0.60.0",
				TargetVersion:  tc.targetVer,
				GOOS:           tc.goos,
				GOARCH:         tc.goarch,
				ArtifactKey:    tc.artifactKey,
				DestDir:        destDir,
				TrustKeys:      []release.TrustKey{f.trustKey},
				HTTPClient:     ts.srv.Client(),
				Now:            f.now,
				ApplyFunc: func(_ context.Context, staged *DesktopUpdateResult) error {
					applyCalled = true
					got, readErr := os.ReadFile(staged.StagedPath)
					if readErr != nil {
						return readErr
					}
					if !bytes.Equal(got, tc.wantPayload) {
						t.Errorf("staged bytes mismatch")
					}
					return nil
				},
			})
			if err != nil {
				t.Fatalf("FetchAndVerifyDesktopUpdate failed: %v", err)
			}
			if !applyCalled || !res.Applied {
				t.Fatalf("expected ApplyFunc to be called and Applied=true")
			}
			if res.Version != "0.60.1" || res.ArtifactKey != tc.wantKey {
				t.Fatalf("unexpected result: version=%q key=%q", res.Version, res.ArtifactKey)
			}
			// Expectation #2: caller MUST always pass explicit non-empty expectedVersion to VerifyDesktopManifest.
			gotExpVer, _ := seenVer.Load().(string)
			if gotExpVer != "0.60.1" {
				t.Fatalf("expected explicit expectedVersion %q passed to VerifyDesktopManifest, got %q", "0.60.1", gotExpVer)
			}
		})
	}
}

func TestDesktopUpdateForwardCompatIgnoresUnknownKeyAndNeverDownloadsIt(t *testing.T) {
	f := newDesktopTestFixture(t)
	f.withEphemeralDesktopVerify(t)

	macPayload := []byte("macos-universal-bundle-payload")
	unknownPayload := []byte("future-linux-appimage-must-never-be-downloaded")

	ts := f.startServer(t, desktopServerConfig{
		version: "0.60.2",
		artifacts: map[string][]byte{
			release.DesktopKeyMacOSUniversalAppTar: macPayload,
			"linux-x64-appimage":                   unknownPayload,
		},
	})

	destDir := filepath.Join(t.TempDir(), "stage")
	res, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
		BaseURL:        ts.srv.URL,
		AllowedHosts:   []string{ts.host},
		CurrentVersion: "0.60.1",
		GOOS:           "darwin",
		GOARCH:         "arm64",
		DestDir:        destDir,
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     ts.srv.Client(),
		Now:            f.now,
	})
	if err != nil {
		t.Fatalf("expected forward-compat unknown key to be ignored, got err: %v", err)
	}
	if res.ArtifactKey != release.DesktopKeyMacOSUniversalAppTar {
		t.Fatalf("unexpected selected artifact key: %q", res.ArtifactKey)
	}
	if got := ts.downloadsByKey["linux-x64-appimage"].Load(); got != 0 {
		t.Fatalf("ignored unknown forward-compat key was downloaded %d times, want 0", got)
	}
	if got := ts.downloadsByKey[release.DesktopKeyMacOSUniversalAppTar].Load(); got != 1 {
		t.Fatalf("known artifact key download count = %d, want 1", got)
	}
}

func TestDesktopUpdateTamperRejectedBeforeSwap(t *testing.T) {
	f := newDesktopTestFixture(t)
	f.withEphemeralDesktopVerify(t)

	validPayload := []byte("clean-desktop-artifact-payload-0123456789")
	tamperedSameLen := append([]byte(nil), validPayload...)
	tamperedSameLen[0] ^= 0xff

	cases := []struct {
		name               string
		cfg                desktopServerConfig
		wantErr            error
		wantDownloads      int32
		wantDesktopFetches int32 // -1 means don't assert
	}{
		{
			name: "bad_release_sig",
			cfg: desktopServerConfig{
				version:       "0.60.1",
				artifacts:     map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				badReleaseSig: true,
			},
			wantErr:            release.ErrBadSignature,
			wantDownloads:      0,
			wantDesktopFetches: 0,
		},
		{
			name: "bad_desktop_sig",
			cfg: desktopServerConfig{
				version:       "0.60.1",
				artifacts:     map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				badDesktopSig: true,
			},
			wantErr:            release.ErrBadSignature,
			wantDownloads:      0,
			wantDesktopFetches: 1,
		},
		{
			name: "cross_domain_replay_desktop_sig",
			cfg: desktopServerConfig{
				version:          "0.60.1",
				artifacts:        map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				desktopSigDomain: release.BinariesSigDomain,
			},
			wantErr:            release.ErrBadSignature,
			wantDownloads:      0,
			wantDesktopFetches: 1,
		},
		{
			name: "mismatched_release_sha256",
			cfg: desktopServerConfig{
				version:          "0.60.1",
				artifacts:        map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				wrongReleaseHash: true,
			},
			wantErr:            release.ErrManifestHashMismatch,
			wantDownloads:      0,
			wantDesktopFetches: 1,
		},
		{
			name: "wrong_artifact_sha256",
			cfg: desktopServerConfig{
				version:        "0.60.1",
				artifacts:      map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				servedOverride: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: tamperedSameLen},
			},
			wantErr:            release.ErrArtifactMismatch,
			wantDownloads:      1,
			wantDesktopFetches: 1,
		},
		{
			name: "truncated_artifact_size",
			cfg: desktopServerConfig{
				version:        "0.60.1",
				artifacts:      map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				servedOverride: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload[:len(validPayload)-5]},
			},
			wantErr:            release.ErrArtifactMismatch,
			wantDownloads:      1,
			wantDesktopFetches: 1,
		},
		{
			name: "oversized_artifact_stream",
			cfg: desktopServerConfig{
				version:        "0.60.1",
				artifacts:      map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				servedOverride: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: append(append([]byte(nil), validPayload...), []byte("extra")...)},
			},
			wantErr:            release.ErrArtifactMismatch,
			wantDownloads:      1,
			wantDesktopFetches: 1,
		},
		{
			name: "redirect_refused",
			cfg: desktopServerConfig{
				version:             "0.60.1",
				artifacts:           map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				redirectArtifactKey: release.DesktopKeyMacOSUniversalAppTar,
			},
			wantErr:            ErrDesktopRedirectRefused,
			wantDownloads:      1,
			wantDesktopFetches: 1,
		},
		{
			name: "bad_url_path_in_signed_desktop_manifest",
			cfg: desktopServerConfig{
				version:         "0.60.1",
				artifacts:       map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: validPayload},
				urlPathOverride: map[string]string{release.DesktopKeyMacOSUniversalAppTar: "/cli/0.60.1/../evil.tar.gz"},
			},
			wantErr:            release.ErrInvalidManifest,
			wantDownloads:      0,
			wantDesktopFetches: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := f.startServer(t, tc.cfg)
			destDir := filepath.Join(t.TempDir(), "stage")
			applyCalled := false
			_, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
				BaseURL:        ts.srv.URL,
				AllowedHosts:   []string{ts.host},
				CurrentVersion: "0.60.0",
				GOOS:           "darwin",
				GOARCH:         "arm64",
				DestDir:        destDir,
				TrustKeys:      []release.TrustKey{f.trustKey},
				HTTPClient:     ts.srv.Client(),
				Now:            f.now,
				ApplyFunc: func(_ context.Context, _ *DesktopUpdateResult) error {
					applyCalled = true
					return nil
				},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
			if applyCalled {
				t.Fatalf("ApplyFunc must never be called on failed verification")
			}
			if got := ts.downloadsByKey[release.DesktopKeyMacOSUniversalAppTar].Load(); got != tc.wantDownloads {
				t.Fatalf("artifact downloads = %d, want %d", got, tc.wantDownloads)
			}
			if tc.wantDesktopFetches >= 0 {
				if got := ts.desktopFetches.Load(); got != tc.wantDesktopFetches {
					t.Fatalf("desktop.json fetches = %d, want %d", got, tc.wantDesktopFetches)
				}
			}
			// Verify no leftover staged or .part files remain in destDir.
			entries, _ := os.ReadDir(destDir)
			if len(entries) != 0 {
				t.Fatalf("expected clean destDir on failure, found %d entries", len(entries))
			}
		})
	}
}

func TestDesktopUpdateCheckVersionPolicy(t *testing.T) {
	f := newDesktopTestFixture(t)
	f.withEphemeralDesktopVerify(t)

	payload := []byte("version-policy-test-payload")

	t.Run("downgrade_rejected", func(t *testing.T) {
		ts := f.startServer(t, desktopServerConfig{
			version:   "0.60.1",
			artifacts: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: payload},
		})
		destDir := filepath.Join(t.TempDir(), "stage")
		_, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
			BaseURL:        ts.srv.URL,
			AllowedHosts:   []string{ts.host},
			CurrentVersion: "0.60.2",
			AllowDowngrade: false,
			GOOS:           "darwin",
			GOARCH:         "arm64",
			DestDir:        destDir,
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     ts.srv.Client(),
			Now:            f.now,
		})
		if !errors.Is(err, release.ErrDowngrade) {
			t.Fatalf("expected ErrDowngrade, got %v", err)
		}
		if got := ts.downloadsByKey[release.DesktopKeyMacOSUniversalAppTar].Load(); got != 0 {
			t.Fatalf("downgrade must be rejected before downloading artifact, got %d downloads", got)
		}
		if got := ts.desktopFetches.Load(); got != 0 {
			t.Fatalf("downgrade must be rejected before fetching desktop.json, got %d fetches", got)
		}
	})

	t.Run("below_release_floor_rejected_even_with_allow_downgrade", func(t *testing.T) {
		ts := f.startServer(t, desktopServerConfig{
			version:   "0.59.157",
			artifacts: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: payload},
		})
		destDir := filepath.Join(t.TempDir(), "stage")
		_, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
			BaseURL:        ts.srv.URL,
			AllowedHosts:   []string{ts.host},
			CurrentVersion: "0.60.0",
			AllowDowngrade: true,
			GOOS:           "darwin",
			GOARCH:         "arm64",
			DestDir:        destDir,
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     ts.srv.Client(),
			Now:            f.now,
		})
		if !errors.Is(err, release.ErrBelowFloor) {
			t.Fatalf("expected ErrBelowFloor, got %v", err)
		}
		if got := ts.downloadsByKey[release.DesktopKeyMacOSUniversalAppTar].Load(); got != 0 {
			t.Fatalf("below-floor release must not download artifact, got %d downloads", got)
		}
	})

	t.Run("below_min_version_rejected", func(t *testing.T) {
		ts := f.startServer(t, desktopServerConfig{
			version:   "0.60.1",
			artifacts: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: payload},
		})
		destDir := filepath.Join(t.TempDir(), "stage")
		_, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
			BaseURL:        ts.srv.URL,
			AllowedHosts:   []string{ts.host},
			CurrentVersion: "0.60.0",
			MinVersion:     "0.60.5",
			GOOS:           "darwin",
			GOARCH:         "arm64",
			DestDir:        destDir,
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     ts.srv.Client(),
			Now:            f.now,
		})
		if !errors.Is(err, release.ErrBelowFloor) {
			t.Fatalf("expected ErrBelowFloor for MinVersion policy, got %v", err)
		}
		if got := ts.downloadsByKey[release.DesktopKeyMacOSUniversalAppTar].Load(); got != 0 {
			t.Fatalf("below-MinVersion release must not download artifact")
		}
	})

	t.Run("same_version_reinstall_allowed", func(t *testing.T) {
		ts := f.startServer(t, desktopServerConfig{
			version:   "0.60.1",
			artifacts: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: payload},
		})
		destDir := filepath.Join(t.TempDir(), "stage")
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
			BaseURL:        ts.srv.URL,
			AllowedHosts:   []string{ts.host},
			CurrentVersion: "0.60.1",
			AllowDowngrade: false,
			GOOS:           "darwin",
			GOARCH:         "arm64",
			DestDir:        destDir,
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     ts.srv.Client(),
			Now:            f.now,
		})
		if err != nil || res.Version != "0.60.1" {
			t.Fatalf("same-version reinstall should succeed, got (%+v, %v)", res, err)
		}
	})

	t.Run("explicit_downgrade_above_floor_allowed", func(t *testing.T) {
		ts := f.startServer(t, desktopServerConfig{
			version:   "0.60.1",
			artifacts: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: payload},
		})
		destDir := filepath.Join(t.TempDir(), "stage")
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
			BaseURL:        ts.srv.URL,
			AllowedHosts:   []string{ts.host},
			CurrentVersion: "0.60.2",
			AllowDowngrade: true,
			GOOS:           "darwin",
			GOARCH:         "arm64",
			DestDir:        destDir,
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     ts.srv.Client(),
			Now:            f.now,
		})
		if err != nil || res.Version != "0.60.1" {
			t.Fatalf("explicit downgrade above floor should succeed, got (%+v, %v)", res, err)
		}
	})

	t.Run("invalid_current_version_rejected", func(t *testing.T) {
		destDir := filepath.Join(t.TempDir(), "stage")
		_, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
			BaseURL:        "https://" + cli.PublicDomain,
			CurrentVersion: "",
			GOOS:           "darwin",
			GOARCH:         "arm64",
			DestDir:        destDir,
		})
		if !errors.Is(err, release.ErrInvalidVersion) {
			t.Fatalf("expected ErrInvalidVersion for empty CurrentVersion, got %v", err)
		}
	})
}

func TestDesktopOriginAndArtifactURLValidation(t *testing.T) {
	// Default allowlist accepts canonical hosts over HTTPS only.
	for _, good := range []string{
		"https://" + cli.PublicDomain,
		"https://" + cli.PublicDomain + "/",
		"https://" + cli.PublicDomain + ":443",
		"https://" + cli.LegacyPublicDomain,
	} {
		if _, err := ValidateDesktopOriginURL(good, nil); err != nil {
			t.Fatalf("ValidateDesktopOriginURL(%q) unexpectedly failed: %v", good, err)
		}
	}

	// Reject insecure scheme, non-allowlisted host, unexpected port, path/query/userinfo.
	badOrigins := []struct {
		raw     string
		wantErr error
	}{
		{"", ErrDesktopInsecureURL},
		{"http://" + cli.PublicDomain, ErrDesktopInsecureURL},
		{"ftp://" + cli.PublicDomain, ErrDesktopInsecureURL},
		{"https://evil.example", ErrDesktopHostNotAllowed},
		{"https://" + cli.PublicDomain + ".evil.example", ErrDesktopHostNotAllowed},
		{"https://" + cli.PublicDomain + ":8443", ErrDesktopHostNotAllowed},
		{"https://user:pass@" + cli.PublicDomain, ErrDesktopInsecureURL},
		{"https://" + cli.PublicDomain + "/subpath", ErrDesktopInsecureURL},
		{"https://" + cli.PublicDomain + "?foo=bar", ErrDesktopInsecureURL},
		{"https://" + cli.PublicDomain + "#frag", ErrDesktopInsecureURL},
	}
	for _, tc := range badOrigins {
		if _, err := ValidateDesktopOriginURL(tc.raw, nil); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ValidateDesktopOriginURL(%q): expected %v, got %v", tc.raw, tc.wantErr, err)
		}
	}

	base, err := ValidateDesktopOriginURL("https://"+cli.PublicDomain, nil)
	if err != nil {
		t.Fatalf("base parse: %v", err)
	}
	gotURL, err := BuildVerifiedDesktopArtifactURL(base, nil, "/cli/0.60.1/a4sx-desktop-macos-universal.app.tar.gz", "0.60.1")
	if err != nil || gotURL != "https://"+cli.PublicDomain+"/cli/0.60.1/a4sx-desktop-macos-universal.app.tar.gz" {
		t.Fatalf("BuildVerifiedDesktopArtifactURL valid path = (%q, %v)", gotURL, err)
	}

	badPaths := []struct {
		urlPath string
		version string
	}{
		{"/cli/0.60.1/../0.60.0/a4sx.dmg", "0.60.1"},
		{"/cli/0.60.2/a4sx-desktop-macos-universal.dmg", "0.60.1"},
		{"https://evil.example/cli/0.60.1/a4sx.dmg", "0.60.1"},
		{"//evil.example/cli/0.60.1/a4sx.dmg", "0.60.1"},
		{"/cli/0.60.1/a4sx.dmg?sig=1", "0.60.1"},
		{"/cli/0.60.1/a4sx.dmg#frag", "0.60.1"},
		{"/cli/0.60.1/sub/a4sx.dmg", "0.60.1"},
		{"/cli/0.60.1/a4sx\\evil.dmg", "0.60.1"},
		{"/cli/a/b/a4sx.dmg", "a/b"},
	}
	for _, tc := range badPaths {
		if _, err := BuildVerifiedDesktopArtifactURL(base, nil, tc.urlPath, tc.version); !errors.Is(err, ErrDesktopInvalidURLPath) {
			t.Fatalf("BuildVerifiedDesktopArtifactURL(%q, %q): expected ErrDesktopInvalidURLPath, got %v", tc.urlPath, tc.version, err)
		}
	}
}

func TestDesktopUpdateProdBuildRefusesTestKeysFailClosed(t *testing.T) {
	if release.TestKeysAllowed() {
		t.Skip("only applies to production builds without -tags a4sx_testkeys")
	}
	f := newDesktopTestFixture(t)
	ts := f.startServer(t, desktopServerConfig{
		version:   "0.60.1",
		artifacts: map[string][]byte{release.DesktopKeyMacOSUniversalAppTar: []byte("payload")},
	})
	destDir := filepath.Join(t.TempDir(), "stage")
	_, err := FetchAndVerifyDesktopUpdate(context.Background(), DesktopUpdateOptions{
		BaseURL:        ts.srv.URL,
		AllowedHosts:   []string{ts.host},
		CurrentVersion: "0.60.0",
		GOOS:           "darwin",
		GOARCH:         "arm64",
		DestDir:        destDir,
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     ts.srv.Client(),
		Now:            f.now,
	})
	if !errors.Is(err, release.ErrTestKeyRefused) {
		t.Fatalf("prod build with TrustKeys must fail closed with ErrTestKeyRefused, got %v", err)
	}
}
