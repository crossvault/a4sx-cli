//go:build a4sx_testkeys

package status

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

type signedFeedFixture struct {
	priv     *rsa.PrivateKey
	trustKey release.TrustKey
	now      time.Time
}

func newSignedFeedFixture(t *testing.T) *signedFeedFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return &signedFeedFixture{
		priv: priv,
		trustKey: release.TrustKey{
			KeyID: "e2e-desktop-2026",
			Kty:   "RSA",
			Alg:   release.SigAlgRS256,
			N:     base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
			E:     base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			Role:  "primary",
		},
		now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}
}

func (f *signedFeedFixture) sign(t *testing.T, domain string, raw []byte) []byte {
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

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func buildPlatformArchiveAndInstall(t *testing.T, oldMarker, newMarker string) (archiveBytes []byte, artifactKey, fileName, targetPath, verifyFilePath string) {
	t.Helper()
	root := t.TempDir()
	makePrivateTestDir(t, root)

	switch runtime.GOOS {
	case "windows":
		installDir := filepath.Join(root, "install")
		if err := os.MkdirAll(installDir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, installDir)
		for _, exe := range []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe"} {
			if err := os.WriteFile(filepath.Join(installDir, exe), []byte(oldMarker+"-"+exe), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, exe := range []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe"} {
			w, err := zw.Create(exe)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(newMarker + "-" + exe)); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), release.DesktopKeyWindowsX64AppZip, "a4sx-mesh-windows-x64.zip", installDir, filepath.Join(installDir, "a4sx-mesh.exe")

	case "darwin":
		appDir := filepath.Join(root, install.DefaultMacAppDirName)
		macOSDir := filepath.Join(appDir, "Contents", "MacOS")
		if err := os.MkdirAll(macOSDir, 0o755); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, appDir)
		if err := os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte("<plist>old</plist>"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, bin := range []string{install.DefaultMacExecutable, "a4sx", "a4sx-ipc-proxy"} {
			if err := os.WriteFile(filepath.Join(macOSDir, bin), []byte(oldMarker+"-"+bin), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		files := map[string][]byte{
			install.DefaultMacAppDirName + "/Contents/Info.plist":                            []byte("<plist>new</plist>"),
			install.DefaultMacAppDirName + "/Contents/MacOS/" + install.DefaultMacExecutable: []byte(newMarker + "-a4sx-mesh"),
			install.DefaultMacAppDirName + "/Contents/MacOS/a4sx":                            []byte(newMarker + "-a4sx"),
			install.DefaultMacAppDirName + "/Contents/MacOS/a4sx-ipc-proxy":                  []byte(newMarker + "-a4sx-ipc-proxy"),
		}
		for name, content := range files {
			hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), release.DesktopKeyMacOSUniversalAppTar, "a4sx-mesh-macos-universal.app.tar.gz", appDir, filepath.Join(macOSDir, install.DefaultMacExecutable)

	default: // linux
		binDir := filepath.Join(root, "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, binDir)
		mainBin := filepath.Join(binDir, "a4sx-mesh")
		if err := os.WriteFile(mainBin, []byte(oldMarker+"-a4sx-mesh"), 0o755); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		content := []byte(newMarker + "-a4sx-mesh")
		hdr := &tar.Header{Name: "a4sx-mesh", Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		key := install.DesktopKeyLinuxX64AppTar
		if runtime.GOARCH == "arm64" {
			key = install.DesktopKeyLinuxArm64AppTar
		}
		return buf.Bytes(), key, "a4sx-mesh-linux.tar.gz", mainBin, mainBin
	}
}

func (f *signedFeedFixture) buildSignedManifests(t *testing.T, cliVer string, schemaVer int, appVer, artKey, urlPath string, artBytes []byte) (relRaw, relSig, deskRaw, deskSig []byte) {
	t.Helper()
	rel := release.ReleaseManifest{
		Alg: release.SigAlgRS256,
		Files: map[string]string{
			"amdx.py":      strings.Repeat("a", 64),
			"ipc_proxy.py": strings.Repeat("b", 64),
		},
		IPCProxySHA: strings.Repeat("b", 64),
		IssuedAt:    f.now.Format(time.RFC3339),
		KeyID:       f.trustKey.KeyID,
		Version:     cliVer,
	}
	var err error
	relRaw, err = json.Marshal(rel)
	if err != nil {
		t.Fatal(err)
	}
	relSig = f.sign(t, release.ReleaseSigDomain, relRaw)

	desk := release.DesktopManifest{
		Alg: release.SigAlgRS256,
		Artifacts: map[string]release.DesktopArtifact{
			artKey: {
				SHA256:  sha256HexBytes(artBytes),
				Size:    int64(len(artBytes)),
				URLPath: urlPath,
			},
		},
		IssuedAt:              f.now.Format(time.RFC3339),
		KeyID:                 f.trustKey.KeyID,
		ReleaseManifestSHA256: sha256HexBytes(relRaw),
		SchemaVersion:         schemaVer,
		Version:               cliVer,
	}
	if schemaVer == release.DesktopSchemaVersionV2 {
		desk.AppVersion = appVer
	}
	deskRaw, err = json.Marshal(desk)
	if err != nil {
		t.Fatal(err)
	}
	deskSig = f.sign(t, release.DesktopSigDomain, deskRaw)
	return relRaw, relSig, deskRaw, deskSig
}

func TestDesktopUpdaterE2ESignedV2UpgradeAndCheckNeverDownloads(t *testing.T) {
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.1"
	artBytes, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")
	urlPath := "/cli/" + cliVer + "/" + fileName
	relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.4-beta", artKey, urlPath, artBytes)

	var archiveHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		case urlPath:
			archiveHits.Add(1)
			_, _ = w.Write(artBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uParsed, _ := url.Parse(srv.URL)
	updater := &DesktopUpdater{
		AppVersionFn: func() string { return "0.1.3-beta" },
		BaseURL:      srv.URL,
		AllowedHosts: []string{uParsed.Host},
		TrustKeys:    []release.TrustKey{fix.trustKey},
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fix.now },
		StateDir:     t.TempDir(),
		TargetPath:   targetPath,
	}

	// 1. Check MUST verify signed manifests and report Available=true with ZERO archive downloads.
	st := updater.Check(context.Background())
	if !st.Available || st.LatestVersion != "0.1.4-beta" || !st.SelfUpdateSupported || st.Error != "" {
		t.Fatalf("Check() = %+v, want Available=true LatestVersion=0.1.4-beta SelfUpdateSupported=true", st)
	}
	if archiveHits.Load() != 0 {
		t.Fatalf("Check() must NEVER download the archive, got %d archive requests", archiveHits.Load())
	}

	// 2. Apply downloads, verifies RS256 + SHA-256 + size, and atomically swaps on disk.
	res := updater.Apply(context.Background())
	if !res.OK || res.Status != ActionStatusOK || res.Data["app_version"] != "0.1.4-beta" {
		t.Fatalf("Apply() = %+v, want OK 0.1.4-beta", res)
	}
	if archiveHits.Load() != 1 {
		t.Fatalf("expected exactly 1 archive download, got %d", archiveHits.Load())
	}
	gotBin, err := os.ReadFile(verifyPath)
	if err != nil || !strings.HasPrefix(string(gotBin), "NEW_V2-") {
		t.Fatalf("expected swapped v2 binary at %q, got %q (err=%v)", verifyPath, string(gotBin), err)
	}
}

func TestDesktopUpdaterE2ESchemaV1IsUpToDateNotError(t *testing.T) {
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.1"
	artBytes, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")
	urlPath := "/cli/" + cliVer + "/" + fileName
	relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersion, "", artKey, urlPath, artBytes)

	var archiveHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		case urlPath:
			archiveHits.Add(1)
			_, _ = w.Write(artBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uParsed, _ := url.Parse(srv.URL)
	updater := &DesktopUpdater{
		AppVersionFn: func() string { return "0.1.3-beta" },
		BaseURL:      srv.URL,
		AllowedHosts: []string{uParsed.Host},
		TrustKeys:    []release.TrustKey{fix.trustKey},
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fix.now },
		StateDir:     t.TempDir(),
		TargetPath:   targetPath,
	}

	st := updater.Check(context.Background())
	if st.Available || st.Error != "" {
		t.Fatalf("schema v1 Check() = %+v, want Available=false and empty Error", st)
	}
	res := updater.Apply(context.Background())
	if !res.OK || res.Status != ActionStatusUpToDate || res.Error != "" {
		t.Fatalf("schema v1 Apply() = %+v, want OK up_to_date without error", res)
	}
	if archiveHits.Load() != 0 {
		t.Fatalf("schema v1 must never download archive, got %d hits", archiveHits.Load())
	}
	gotBin, err := os.ReadFile(verifyPath)
	if err != nil || !strings.HasPrefix(string(gotBin), "OLD_V1-") {
		t.Fatalf("schema v1 must leave old binary untouched, got %q (err=%v)", string(gotBin), err)
	}
}

func TestDesktopUpdaterE2EDowngradeAndSameVersionRefused(t *testing.T) {
	cases := []struct {
		name            string
		publishedAppVer string
		wantApplyStatus string
		wantApplyOK     bool
	}{
		{
			name:            "same_version_no_reinstall",
			publishedAppVer: "0.1.3-beta",
			wantApplyStatus: ActionStatusUpToDate,
			wantApplyOK:     true,
		},
		{
			name:            "older_version_downgrade_refused",
			publishedAppVer: "0.1.2-beta",
			wantApplyStatus: ActionStatusError,
			wantApplyOK:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fix := newSignedFeedFixture(t)
			cliVer := "1.0.1"
			artBytes, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")
			urlPath := "/cli/" + cliVer + "/" + fileName
			relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, tc.publishedAppVer, artKey, urlPath, artBytes)

			var archiveHits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case install.DesktopVersionPath:
					_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
				case "/cli/" + cliVer + "/release.json":
					_, _ = w.Write(relRaw)
				case "/cli/" + cliVer + "/release.json.sig":
					_, _ = w.Write(relSig)
				case "/cli/" + cliVer + "/desktop.json":
					_, _ = w.Write(deskRaw)
				case "/cli/" + cliVer + "/desktop.json.sig":
					_, _ = w.Write(deskSig)
				case urlPath:
					archiveHits.Add(1)
					_, _ = w.Write(artBytes)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			uParsed, _ := url.Parse(srv.URL)
			updater := &DesktopUpdater{
				AppVersionFn: func() string { return "0.1.3-beta" },
				BaseURL:      srv.URL,
				AllowedHosts: []string{uParsed.Host},
				TrustKeys:    []release.TrustKey{fix.trustKey},
				HTTPClient:   srv.Client(),
				Now:          func() time.Time { return fix.now },
				StateDir:     t.TempDir(),
				TargetPath:   targetPath,
			}

			st := updater.Check(context.Background())
			if st.Available || st.Error != "" {
				t.Fatalf("Check() = %+v, want Available=false and empty Error", st)
			}
			res := updater.Apply(context.Background())
			if res.OK != tc.wantApplyOK || res.Status != tc.wantApplyStatus {
				t.Fatalf("Apply() = %+v, want OK=%v Status=%q", res, tc.wantApplyOK, tc.wantApplyStatus)
			}
			if !tc.wantApplyOK && (!strings.HasSuffix(res.Error, TextCurrentVersionKeepsRunning) || strings.Contains(res.Error, "http")) {
				t.Fatalf("a refused downgrade sends nobody to a download by hand, got %q", res.Error)
			}
			if archiveHits.Load() != 0 {
				t.Fatalf("must never download archive on %s, got %d hits", tc.name, archiveHits.Load())
			}
			gotBin, err := os.ReadFile(verifyPath)
			if err != nil || !strings.HasPrefix(string(gotBin), "OLD_V1-") {
				t.Fatalf("must leave old binary untouched, got %q (err=%v)", string(gotBin), err)
			}
		})
	}
}

func TestDesktopUpdaterE2EManifestTamperedBetweenCheckAndApplyRefused(t *testing.T) {
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.1"
	artBytes, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")
	urlPath := "/cli/" + cliVer + "/" + fileName
	relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.4-beta", artKey, urlPath, artBytes)

	var (
		mu             sync.Mutex
		tamperManifest bool
		tamperArtifact bool
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tm := tamperManifest
		ta := tamperArtifact
		mu.Unlock()
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			if tm {
				_, _ = w.Write(bytes.Replace(deskRaw, []byte("0.1.4-beta"), []byte("0.1.5-beta"), 1))
				return
			}
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		case urlPath:
			if ta {
				corrupted := append([]byte(nil), artBytes...)
				corrupted[len(corrupted)-1] ^= 0xff
				_, _ = w.Write(corrupted)
				return
			}
			_, _ = w.Write(artBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uParsed, _ := url.Parse(srv.URL)
	updater := &DesktopUpdater{
		AppVersionFn: func() string { return "0.1.3-beta" },
		BaseURL:      srv.URL,
		AllowedHosts: []string{uParsed.Host},
		TrustKeys:    []release.TrustKey{fix.trustKey},
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fix.now },
		StateDir:     t.TempDir(),
		TargetPath:   targetPath,
	}

	// Check succeeds cleanly against the valid manifest.
	st := updater.Check(context.Background())
	if !st.Available || st.LatestVersion != "0.1.4-beta" {
		t.Fatalf("initial Check() failed: %+v", st)
	}

	// Case A: Manifest mutates between Check and Apply -> signature verification fails, refused!
	mu.Lock()
	tamperManifest = true
	mu.Unlock()
	resA := updater.Apply(context.Background())
	if resA.OK || resA.Status != ActionStatusError || !strings.HasSuffix(resA.Error, TextCurrentVersionKeepsRunning) || strings.Contains(resA.Error, "http") {
		t.Fatalf("tampered manifest Apply() = %+v, want an error without an address", resA)
	}

	// Case B: Manifest restored, but artifact bytes mutate -> SHA-256 mismatch refused!
	mu.Lock()
	tamperManifest = false
	tamperArtifact = true
	mu.Unlock()
	resB := updater.Apply(context.Background())
	if resB.OK || resB.Status != ActionStatusError || !strings.HasSuffix(resB.Error, TextCurrentVersionKeepsRunning) || strings.Contains(resB.Error, "http") {
		t.Fatalf("tampered artifact Apply() = %+v, want an error without an address", resB)
	}

	// Case C: Server publishes a DIFFERENT validly signed newer manifest (0.1.5-beta) between
	// Check (which reviewed 0.1.4-beta) and Apply -> REFUSED silently, old binary untouched!
	artBytesV3, _, _, _, _ := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V3")
	relRaw3, relSig3, deskRaw3, deskSig3 := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.5-beta", artKey, urlPath, artBytesV3)

	var useV3 atomic.Bool
	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v3 := useV3.Load()
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			if v3 {
				_, _ = w.Write(relRaw3)
			} else {
				_, _ = w.Write(relRaw)
			}
		case "/cli/" + cliVer + "/release.json.sig":
			if v3 {
				_, _ = w.Write(relSig3)
			} else {
				_, _ = w.Write(relSig)
			}
		case "/cli/" + cliVer + "/desktop.json":
			if v3 {
				_, _ = w.Write(deskRaw3)
			} else {
				_, _ = w.Write(deskRaw)
			}
		case "/cli/" + cliVer + "/desktop.json.sig":
			if v3 {
				_, _ = w.Write(deskSig3)
			} else {
				_, _ = w.Write(deskSig)
			}
		case urlPath:
			if v3 {
				_, _ = w.Write(artBytesV3)
			} else {
				_, _ = w.Write(artBytes)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv2.Close()

	u2, _ := url.Parse(srv2.URL)
	updater2 := &DesktopUpdater{
		AppVersionFn: func() string { return "0.1.3-beta" },
		BaseURL:      srv2.URL,
		AllowedHosts: []string{u2.Host},
		TrustKeys:    []release.TrustKey{fix.trustKey},
		HTTPClient:   srv2.Client(),
		Now:          func() time.Time { return fix.now },
		StateDir:     t.TempDir(),
		TargetPath:   targetPath,
	}
	st2 := updater2.Check(context.Background())
	if !st2.Available || st2.LatestVersion != "0.1.4-beta" {
		t.Fatalf("Case C initial Check() = %+v, want 0.1.4-beta", st2)
	}
	useV3.Store(true)
	resC := updater2.Apply(context.Background())
	if resC.OK || resC.Status != ActionStatusError || resC.Data["manifest_changed"] != true ||
		resC.Summary != "The update changed since you last checked. Nothing was installed." ||
		!strings.Contains(resC.Error, "Check the new version, then install it.") ||
		!strings.Contains(resC.Error, DefaultDownloadPageURL) {
		t.Fatalf("Case C changed signed manifest Apply() = %+v, want refused error with manifest_changed=true", resC)
	}

	// Second Apply WITHOUT a real Check MUST STILL BE REFUSED (Apply must never call setLastChecked!).
	resC2 := updater2.Apply(context.Background())
	if resC2.OK || resC2.Status != ActionStatusError || resC2.Data["manifest_changed"] != true {
		t.Fatalf("Case C second Apply() without Check MUST be refused again, got %+v", resC2)
	}

	// Old binary MUST remain completely untouched after Cases A, B, C, and C2.
	gotBin, err := os.ReadFile(verifyPath)
	if err != nil || !strings.HasPrefix(string(gotBin), "OLD_V1-") {
		t.Fatalf("old binary was modified after refused Apply: %q (err=%v)", string(gotBin), err)
	}

	// After a real Check (now showing 0.1.5-beta), explicit Apply now succeeds cleanly.
	st3 := updater2.Check(context.Background())
	if !st3.Available || st3.LatestVersion != "0.1.5-beta" {
		t.Fatalf("Case C re-Check() = %+v, want 0.1.5-beta", st3)
	}
	resD := updater2.Apply(context.Background())
	if !resD.OK || resD.Status != ActionStatusOK || resD.Data["app_version"] != "0.1.5-beta" {
		t.Fatalf("Case C post-review Apply() = %+v, want OK 0.1.5-beta", resD)
	}
	gotBinV3, err := os.ReadFile(verifyPath)
	if err != nil || !strings.HasPrefix(string(gotBinV3), "NEW_V3-") {
		t.Fatalf("expected NEW_V3 binary after post-review Apply, got %q (err=%v)", string(gotBinV3), err)
	}
}

func TestDesktopUpdaterE2E404DesktopJSONAfterVerifiedReleaseIsUpToDate(t *testing.T) {
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.2"
	artBytes, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")
	urlPath := "/cli/" + cliVer + "/" + fileName
	relRaw, relSig, _, _ := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.4-beta", artKey, urlPath, artBytes)

	cases := []struct {
		name            string
		releaseStatus   int
		desktopStatus   int
		wantCheckErr    bool
		wantApplyOK     bool
		wantApplyStatus string
	}{
		{
			name:            "404_desktop_json_after_verified_release_is_up_to_date",
			releaseStatus:   http.StatusOK,
			desktopStatus:   http.StatusNotFound,
			wantCheckErr:    false,
			wantApplyOK:     true,
			wantApplyStatus: ActionStatusUpToDate,
		},
		{
			name:            "500_desktop_json_is_error",
			releaseStatus:   http.StatusOK,
			desktopStatus:   http.StatusInternalServerError,
			wantCheckErr:    true,
			wantApplyOK:     false,
			wantApplyStatus: ActionStatusError,
		},
		{
			name:            "404_release_json_is_error",
			releaseStatus:   http.StatusNotFound,
			desktopStatus:   http.StatusNotFound,
			wantCheckErr:    true,
			wantApplyOK:     false,
			wantApplyStatus: ActionStatusError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case install.DesktopVersionPath:
					_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
				case "/cli/" + cliVer + "/release.json":
					if tc.releaseStatus != http.StatusOK {
						w.WriteHeader(tc.releaseStatus)
						return
					}
					_, _ = w.Write(relRaw)
				case "/cli/" + cliVer + "/release.json.sig":
					_, _ = w.Write(relSig)
				case "/cli/" + cliVer + "/desktop.json":
					w.WriteHeader(tc.desktopStatus)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			uParsed, _ := url.Parse(srv.URL)
			updater := &DesktopUpdater{
				AppVersionFn: func() string { return "0.1.3-beta" },
				BaseURL:      srv.URL,
				AllowedHosts: []string{uParsed.Host},
				TrustKeys:    []release.TrustKey{fix.trustKey},
				HTTPClient:   srv.Client(),
				Now:          func() time.Time { return fix.now },
				StateDir:     t.TempDir(),
				TargetPath:   targetPath,
			}

			st := updater.Check(context.Background())
			if st.Available {
				t.Fatalf("Check() must never report Available=true: %+v", st)
			}
			if tc.wantCheckErr && (st.Error == "" || !strings.Contains(st.Error, DefaultDownloadPageURL)) {
				t.Fatalf("expected Check error naming download URL, got %+v", st)
			}
			if !tc.wantCheckErr && st.Error != "" {
				t.Fatalf("expected no Check error for 404 desktop.json, got %+v", st)
			}

			res := updater.Apply(context.Background())
			if res.OK != tc.wantApplyOK || res.Status != tc.wantApplyStatus {
				t.Fatalf("Apply() = %+v, want OK=%v Status=%q", res, tc.wantApplyOK, tc.wantApplyStatus)
			}
			if !tc.wantApplyOK && !strings.Contains(res.Error, DefaultDownloadPageURL) {
				t.Fatalf("Apply error must name download URL, got %+v", res)
			}
			gotBin, err := os.ReadFile(verifyPath)
			if err != nil || !strings.HasPrefix(string(gotBin), "OLD_V1-") {
				t.Fatalf("old binary must remain untouched, got %q (err=%v)", string(gotBin), err)
			}
		})
	}
}

func TestDesktopUpdaterE2EArchiveDisallowedEntryRefusedBeforeApply(t *testing.T) {
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.1"
	_, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")

	// Build a validly signed archive with a disallowed top-level README.txt entry.
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		zw := zip.NewWriter(&buf)
		for _, name := range []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe", "README.txt"} {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte("NEW_V2-" + name))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		entries := []string{"a4sx-mesh", "README.txt"}
		if runtime.GOOS == "darwin" {
			entries = []string{
				install.DefaultMacAppDirName + "/Contents/Info.plist",
				install.DefaultMacAppDirName + "/Contents/MacOS/" + install.DefaultMacExecutable,
				"README.txt",
			}
		}
		for _, name := range entries {
			data := []byte("NEW_V2-" + name)
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			_, _ = tw.Write(data)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	badArtBytes := buf.Bytes()
	urlPath := "/cli/" + cliVer + "/" + fileName
	relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.4-beta", artKey, urlPath, badArtBytes)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		case urlPath:
			_, _ = w.Write(badArtBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uParsed, _ := url.Parse(srv.URL)
	updater := &DesktopUpdater{
		AppVersionFn: func() string { return "0.1.3-beta" },
		BaseURL:      srv.URL,
		AllowedHosts: []string{uParsed.Host},
		TrustKeys:    []release.TrustKey{fix.trustKey},
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fix.now },
		StateDir:     t.TempDir(),
		TargetPath:   targetPath,
	}

	res := updater.Apply(context.Background())
	if res.OK || res.Status != ActionStatusError || !strings.HasSuffix(res.Error, TextCurrentVersionKeepsRunning) || strings.Contains(res.Error, "http") {
		t.Fatalf("archive with disallowed README.txt MUST be refused, got %+v", res)
	}
	gotBin, err := os.ReadFile(verifyPath)
	if err != nil || !strings.HasPrefix(string(gotBin), "OLD_V1-") {
		t.Fatalf("old binary must remain untouched when archive contains disallowed entry, got %q (err=%v)", string(gotBin), err)
	}
}

func TestDesktopUpdaterE2EBuildTimeTestKeysVars(t *testing.T) {
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.1"
	artBytes, artKey, fileName, targetPath, _ := buildPlatformArchiveAndInstall(t, "OLD_V1", "NEW_V2")
	urlPath := "/cli/" + cliVer + "/" + fileName
	relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.4-beta", artKey, urlPath, artBytes)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	jwkJSON, err := json.Marshal(map[string]any{
		"key_id": fix.trustKey.KeyID,
		"kty":    fix.trustKey.Kty,
		"alg":    fix.trustKey.Alg,
		"n":      fix.trustKey.N,
		"e":      fix.trustKey.E,
		"role":   fix.trustKey.Role,
	})
	if err != nil {
		t.Fatal(err)
	}

	origURL, origHost, origKey, origKeyPath, origCA, origCAPath := TestDesktopFeedURL, TestDesktopFeedHost, TestDesktopTrustKeyJSON, TestDesktopTrustKeyPath, TestDesktopCACertPEM, TestDesktopCAPath
	t.Cleanup(func() {
		TestDesktopFeedURL = origURL
		TestDesktopFeedHost = origHost
		TestDesktopTrustKeyJSON = origKey
		TestDesktopTrustKeyPath = origKeyPath
		TestDesktopCACertPEM = origCA
		TestDesktopCAPath = origCAPath
	})
	TestDesktopFeedURL = srv.URL
	TestDesktopTrustKeyJSON = "base64:" + base64.StdEncoding.EncodeToString(jwkJSON)
	TestDesktopCACertPEM = "base64:" + base64.StdEncoding.EncodeToString(certPEM)

	// 1. Inline base64 build-time vars work without any struct overrides.
	updater := NewDesktopUpdater(func() string { return "0.1.3-beta" }, nil)
	updater.Now = func() time.Time { return fix.now }
	updater.TargetPath = targetPath
	st := updater.Check(context.Background())
	if !st.Available || st.LatestVersion != "0.1.4-beta" || st.Error != "" {
		t.Fatalf("Check() via inline base64 build-time testkeys vars = %+v, want Available=true 0.1.4-beta", st)
	}

	// 2. File-path build-time vars (TestDesktopTrustKeyPath + TestDesktopCAPath) also work without keychain changes.
	cfgDir := t.TempDir()
	keyFile := filepath.Join(cfgDir, "trust-key.json")
	caFile := filepath.Join(cfgDir, "ca.pem")
	if err := os.WriteFile(keyFile, jwkJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	TestDesktopTrustKeyJSON = ""
	TestDesktopCACertPEM = ""
	TestDesktopTrustKeyPath = keyFile
	TestDesktopCAPath = caFile

	updaterFile := NewDesktopUpdater(func() string { return "0.1.3-beta" }, nil)
	updaterFile.Now = func() time.Time { return fix.now }
	updaterFile.TargetPath = targetPath
	stFile := updaterFile.Check(context.Background())
	if !stFile.Available || stFile.LatestVersion != "0.1.4-beta" || stFile.Error != "" {
		t.Fatalf("Check() via file-path build-time testkeys vars = %+v, want Available=true 0.1.4-beta", stFile)
	}
}

func TestDesktopUpdaterE2EJournalPlumbingAndBadVersionNoLoop(t *testing.T) {
	t.Setenv(install.RollbackJournalEnv, "1")
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.2"
	artBytes, artKey, fileName, targetPath, verifyPath := buildPlatformArchiveAndInstall(t, "GOOD_V15", "BROKEN_V16")
	// Use an archive basename with NO version token so journal TargetVersion MUST come from DesktopUpdater plumbing.
	ext := ".tar.gz"
	if strings.HasSuffix(fileName, ".zip") {
		ext = ".zip"
	} else if strings.HasSuffix(fileName, ".app.tar.gz") {
		ext = ".app.tar.gz"
	}
	urlPath := "/cli/" + cliVer + "/desktop-bundle" + ext
	relRaw, relSig, deskRaw, deskSig := fix.buildSignedManifests(t, cliVer, release.DesktopSchemaVersionV2, "0.1.6-beta", artKey, urlPath, artBytes)

	var archiveHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		case urlPath:
			archiveHits.Add(1)
			_, _ = w.Write(artBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uParsed, _ := url.Parse(srv.URL)
	stateDir := t.TempDir()
	updater := &DesktopUpdater{
		AppVersionFn: func() string { return "0.1.5-beta" },
		BaseURL:      srv.URL,
		AllowedHosts: []string{uParsed.Host},
		TrustKeys:    []release.TrustKey{fix.trustKey},
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return fix.now },
		StateDir:     stateDir,
		TargetPath:   targetPath,
	}

	// 1. Initial Apply arms the rollback journal at DesktopJournalPath(stateDir) with exact PrevVersion + TargetVersion.
	res := updater.Apply(context.Background())
	if !res.OK || res.Status != ActionStatusOK {
		t.Fatalf("initial Apply() failed: %+v", res)
	}
	jPath := DesktopJournalPath(stateDir)
	j2, err := updatejournal.Load(jPath)
	if err != nil {
		t.Fatalf("updatejournal.Load(%q): %v", jPath, err)
	}
	if j2.State != updatejournal.StatePendingVerify || j2.PrevVersion != "0.1.5-beta" || j2.TargetVersion != "0.1.6-beta" {
		t.Fatalf("journal = state=%q prev=%q target=%q, want pending_verify 0.1.5-beta -> 0.1.6-beta",
			j2.State, j2.PrevVersion, j2.TargetVersion)
	}

	// 2. Simulate broken 0.1.6-beta rolling back to 0.1.5-beta (marking 0.1.6-beta in bad_versions).
	rb, err := updatejournal.ExecuteRollback(jPath, "crash_loop")
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	if rb.State != updatejournal.StateRolledBack || !rb.HasBadVersion("0.1.6-beta") {
		t.Fatalf("unexpected post-rollback journal: %+v", rb)
	}

	// 3. Background Check MUST skip 0.1.6-beta (no infinite crash-rollback loop) with zero archive download.
	hitsBefore := archiveHits.Load()
	bgCheck := updater.Check(context.Background())
	if bgCheck.Available {
		t.Fatalf("background Check must skip known-bad 0.1.6-beta, got %+v", bgCheck)
	}
	if archiveHits.Load() != hitsBefore {
		t.Fatalf("background Check downloaded archive: before=%d after=%d", hitsBefore, archiveHits.Load())
	}

	// 4. Automatic Apply MUST refuse 0.1.6-beta BEFORE downloading any archive.
	updater.Automatic = true
	autoRes := updater.Apply(context.Background())
	if autoRes.OK {
		t.Fatalf("automatic Apply must refuse known-bad 0.1.6-beta, got %+v", autoRes)
	}
	if archiveHits.Load() != hitsBefore {
		t.Fatalf("automatic Apply must refuse before archive download: before=%d after=%d", hitsBefore, archiveHits.Load())
	}
	if got, err := os.ReadFile(verifyPath); err != nil || !strings.HasPrefix(string(got), "GOOD_V15-") {
		t.Fatalf("live binary should stay restored GOOD_V15, got %q (err=%v)", string(got), err)
	}

	// 5. Explicit manual CheckManual + Apply (Automatic=false -> AllowBadVersion=true) succeeds on retry.
	updater.Automatic = false
	manCheck := updater.CheckManual(context.Background())
	if !manCheck.Available || manCheck.LatestVersion != "0.1.6-beta" {
		t.Fatalf("CheckManual should surface 0.1.6-beta for manual retry, got %+v", manCheck)
	}
	manRes := updater.Apply(context.Background())
	if !manRes.OK || manRes.Status != ActionStatusOK {
		t.Fatalf("manual Apply retry of bad_versions target failed: %+v", manRes)
	}
	if got, err := os.ReadFile(verifyPath); err != nil || !strings.HasPrefix(string(got), "BROKEN_V16-") {
		t.Fatalf("manual retry should install new binary, got %q (err=%v)", string(got), err)
	}
}

func TestDesktopUpdaterE2EWhatsNew(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("unsupported test OS")
	}
	fix := newSignedFeedFixture(t)
	cliVer := "1.0.2"
	artBytes := []byte("fake-signed-archive")
	artifactKey := release.DesktopKeyWindowsX64AppZip
	fileName := "a4sx-mesh-windows-x64.zip"
	switch runtime.GOOS {
	case "darwin":
		artifactKey = release.DesktopKeyMacOSUniversalAppTar
		fileName = "a4sx-mesh-macos-universal.app.tar.gz"
	case "linux":
		artifactKey = install.DesktopKeyLinuxX64AppTar
		fileName = "a4sx-mesh-linux-x64.tar.gz"
	}
	urlPath := "/cli/" + cliVer + "/" + fileName

	relRaw, err := json.Marshal(map[string]any{
		"alg":           release.SigAlgRS256,
		"files":         map[string]string{"amdx.py": strings.Repeat("a", 64), "ipc_proxy.py": strings.Repeat("b", 64)},
		"ipc_proxy_sha": strings.Repeat("b", 64),
		"issued_at":     fix.now.Format(time.RFC3339),
		"key_id":        fix.trustKey.KeyID,
		"next_keys":     []any{},
		"version":       cliVer,
	})
	if err != nil {
		t.Fatal(err)
	}
	relSig := fix.sign(t, release.ReleaseSigDomain, relRaw)

	deskRaw, err := json.Marshal(map[string]any{
		"alg":         release.SigAlgRS256,
		"app_version": "0.1.7-beta",
		"artifacts": map[string]any{
			artifactKey: map[string]any{
				"sha256":   sha256HexBytes(artBytes),
				"size":     len(artBytes),
				"url_path": urlPath,
			},
		},
		"issued_at":               fix.now.Format(time.RFC3339),
		"key_id":                  fix.trustKey.KeyID,
		"release_manifest_sha256": sha256HexBytes(relRaw),
		"schema_version":          release.DesktopSchemaVersionV2,
		"version":                 cliVer,
	})
	if err != nil {
		t.Fatal(err)
	}
	deskSig := fix.sign(t, release.DesktopSigDomain, deskRaw)

	var notesMode atomic.Int32
	var notesHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case install.DesktopVersionPath:
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		case "/cli/" + cliVer + "/release.json":
			_, _ = w.Write(relRaw)
		case "/cli/" + cliVer + "/release.json.sig":
			_, _ = w.Write(relSig)
		case "/cli/" + cliVer + "/desktop.json":
			_, _ = w.Write(deskRaw)
		case "/cli/" + cliVer + "/desktop.json.sig":
			_, _ = w.Write(deskSig)
		case "/cli/" + cliVer + "/desktop-notes.txt":
			notesHits.Add(1)
			switch notesMode.Load() {
			case 0:
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte("Fixes slow startup with many chats. Keeps running cells connected."))
			case 1:
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte("<script>alert(1)</script>\u202e First sentence in 0.1.7. Second sentence. Third sentence."))
			case 2:
				http.NotFound(w, r)
			case 3:
				http.Error(w, "boom", http.StatusInternalServerError)
			case 4:
				http.Redirect(w, r, "/other", http.StatusFound)
			case 5:
				_, _ = w.Write(bytes.Repeat([]byte("x"), MaxDesktopNotesBytes+1))
			case 6:
				_, _ = w.Write([]byte{0xff, 0xfe, 'a'})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	uParsed, _ := url.Parse(srv.URL)
	makeUpdater := func(appVer string) *DesktopUpdater {
		return &DesktopUpdater{
			AppVersionFn: func() string { return appVer },
			BaseURL:      srv.URL,
			AllowedHosts: []string{uParsed.Host},
			TrustKeys:    []release.TrustKey{fix.trustKey},
			HTTPClient:   srv.Client(),
			Now:          func() time.Time { return fix.now },
			StateDir:     t.TempDir(),
		}
	}

	u := makeUpdater("0.1.6-beta")
	st := u.Check(context.Background())
	if !st.Available || st.Error != "" || st.WhatsNew != "Fixes slow startup with many chats. Keeps running cells connected." {
		t.Fatalf("mode 0 Check = %+v", st)
	}

	notesMode.Store(1)
	st = u.Check(context.Background())
	if !st.Available || st.Error != "" || st.WhatsNew != "<script>alert(1)</script> First sentence in 0.1.7. Second sentence." {
		t.Fatalf("mode 1 Check = %+v", st)
	}

	for _, mode := range []int32{2, 3, 4, 5, 6} {
		notesMode.Store(mode)
		st = u.Check(context.Background())
		if !st.Available || st.Error != "" || st.WhatsNew != "" {
			t.Fatalf("fail-soft mode %d Check = %+v", mode, st)
		}
	}

	hitsBefore := notesHits.Load()
	upToDate := makeUpdater("0.1.7-beta").Check(context.Background())
	if upToDate.Available || upToDate.Error != "" || upToDate.WhatsNew != "" {
		t.Fatalf("up-to-date Check = %+v", upToDate)
	}
	if notesHits.Load() != hitsBefore {
		t.Fatalf("up-to-date Check must not fetch desktop-notes.txt: before=%d after=%d", hitsBefore, notesHits.Load())
	}
}
