package update

import (
	"archive/tar"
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
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

type testFixture struct {
	priv       *rsa.PrivateKey
	trustKey   release.TrustKey
	installDir string
	exePath    string
	origBytes  []byte
}

func newTestFixture(t *testing.T) *testFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tk := release.TrustKey{
		KeyID: "ephemeral-update-2026",
		Kty:   "RSA",
		Alg:   release.SigAlgRS256,
		N:     base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		E:     base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
		Role:  "primary",
		Test:  false,
	}

	base := t.TempDir()
	installDir := filepath.Join(base, "a4sx")
	if err := pf.SecureDir(installDir, base); err != nil {
		t.Fatalf("pf.SecureDir(%s): %v", installDir, err)
	}

	exePath := filepath.Join(installDir, "a4sx")
	origBytes := []byte("original-a4sx-binary-v0.59.160")
	if err := os.WriteFile(exePath, origBytes, 0o755); err != nil {
		t.Fatalf("write orig exe: %v", err)
	}

	return &testFixture{
		priv:       priv,
		trustKey:   tk,
		installDir: installDir,
		exePath:    exePath,
		origBytes:  origBytes,
	}
}

func (f *testFixture) sign(t *testing.T, domain string, raw []byte) []byte {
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

type tarEntry struct {
	name     string
	typeflag byte
	mode     int64
	linkname string
	body     []byte
}

func buildTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%s): %v", e.name, err)
		}
		if tf == tar.TypeReg || tf == tar.TypeRegA {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

// buildValidReleaseTarGz creates a deterministic .tar.gz archive matching tools/build_binary.py
// and cli/amdx.py _bin_tar_members (top-level: a4sx, NOTICE, _a4sx-<ver>-<8hex>/).
func buildValidReleaseTarGz(t *testing.T, version string, exeBytes []byte) []byte {
	t.Helper()
	contentsDir := "_a4sx-" + version + "-a1b2c3d4"
	return buildTarGz(t, []tarEntry{
		{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("a4sx notices\n")},
		{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: exeBytes},
		{name: contentsDir, typeflag: tar.TypeDir, mode: 0o755},
		{name: contentsDir + "/lib.dat", typeflag: tar.TypeReg, mode: 0o644, body: []byte("bundle-data")},
	})
}

func (f *testFixture) makeReleaseServerWithRouteVersion(t *testing.T, routeVersion, manifestVersion string, signedArchive, servedArchive []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var binDownloads atomic.Int32
	nowTS := time.Now().UTC().Format(time.RFC3339)

	amdxSHA := strings.Repeat("a", 64)
	ipcSHA := strings.Repeat("b", 64)
	relObj := map[string]any{
		"alg":           release.SigAlgRS256,
		"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
		"ipc_proxy_sha": ipcSHA,
		"issued_at":     nowTS,
		"key_id":        f.trustKey.KeyID,
		"version":       manifestVersion,
	}
	relRaw, err := json.Marshal(relObj)
	if err != nil {
		t.Fatalf("marshal release: %v", err)
	}
	relSig := f.sign(t, release.ReleaseSigDomain, relRaw)

	relSum := sha256.Sum256(relRaw)
	artSum := sha256.Sum256(signedArchive)
	// Always publish linux-x64 .tar.gz in test server so tests run identically on Windows and Linux.
	platKey := "linux-x64"
	artRoute := release.ExpectedURLPath(manifestVersion, platKey)

	binObj := map[string]any{
		"alg": release.SigAlgRS256,
		"binaries": map[string]release.BinaryArtifact{
			platKey: {
				SHA256:  hex.EncodeToString(artSum[:]),
				Size:    int64(len(signedArchive)),
				URLPath: artRoute,
			},
		},
		"issued_at":               nowTS,
		"key_id":                  f.trustKey.KeyID,
		"release_manifest_sha256": hex.EncodeToString(relSum[:]),
		"version":                 manifestVersion,
	}
	binRaw, err := json.Marshal(binObj)
	if err != nil {
		t.Fatalf("marshal binaries: %v", err)
	}
	binSig := f.sign(t, release.BinariesSigDomain, binRaw)

	prefix := "/cli/" + routeVersion
	mux := http.NewServeMux()
	mux.HandleFunc(VersionPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cache-Control") != "no-cache" || r.Header.Get("Pragma") != "no-cache" {
			t.Errorf("/cli/version missing no-cache headers: Cache-Control=%q Pragma=%q",
				r.Header.Get("Cache-Control"), r.Header.Get("Pragma"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cli":"` + routeVersion + `"}`))
	})
	mux.HandleFunc(prefix+"/release.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relRaw) })
	mux.HandleFunc(prefix+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relSig) })
	mux.HandleFunc(prefix+"/binaries.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binRaw) })
	mux.HandleFunc(prefix+"/binaries.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binSig) })
	mux.HandleFunc(artRoute, func(w http.ResponseWriter, r *http.Request) {
		binDownloads.Add(1)
		_, _ = w.Write(servedArchive)
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, &binDownloads
}

func (f *testFixture) makeReleaseServer(t *testing.T, version string, signedArchive, servedArchive []byte) (*httptest.Server, *atomic.Int32) {
	return f.makeReleaseServerWithRouteVersion(t, version, version, signedArchive, servedArchive)
}

// withAllowUnserved enables Run to proceed past the up-front ErrPlatformNotServed guard
// inside white-box package update tests so the download/unpack/self-check/swap pipeline is
// thoroughly exercised while production callers remain refused before any HTTP request.
func withAllowUnserved(t *testing.T) {
	t.Helper()
	orig := allowUnservedForTest
	allowUnservedForTest = true
	t.Cleanup(func() { allowUnservedForTest = orig })
}

// withEphemeralVerify allows end-to-end update tests to run in plain `go test ./...`
// (without -tags a4sx_testkeys) by verifying signatures against the test's ephemeral RSA key.
// Under -tags a4sx_testkeys, it leaves release.Verify* untouched to exercise the full production code path.
func withEphemeralVerify(t *testing.T, priv *rsa.PrivateKey, tk release.TrustKey) {
	t.Helper()
	withAllowUnserved(t)
	if release.TestKeysAllowed() {
		return
	}
	origRel := verifyReleaseFunc
	origBin := verifyBinariesFunc
	t.Cleanup(func() {
		verifyReleaseFunc = origRel
		verifyBinariesFunc = origBin
	})
	verifySig := func(domain string, raw, sig []byte) error {
		rawSig, err := release.DecodeSig(sig)
		if err != nil {
			return err
		}
		h := sha256.New()
		h.Write([]byte(domain))
		h.Write(raw)
		if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, h.Sum(nil), rawSig); err != nil {
			return release.ErrBadSignature
		}
		return nil
	}
	verifyReleaseFunc = func(rawJSON, sigBytes []byte, _ []release.TrustKey) (*release.ReleaseManifest, error) {
		if err := verifySig(release.ReleaseSigDomain, rawJSON, sigBytes); err != nil {
			return nil, err
		}
		var m release.ReleaseManifest
		if err := json.Unmarshal(rawJSON, &m); err != nil {
			return nil, release.ErrInvalidManifest
		}
		if m.KeyID != tk.KeyID {
			return nil, release.ErrUnknownKey
		}
		return &m, nil
	}
	verifyBinariesFunc = func(rawBinJSON, sigBytes, verifiedReleaseRaw []byte, expectedVersion string, _ []release.TrustKey) (*release.BinariesManifest, error) {
		if err := verifySig(release.BinariesSigDomain, rawBinJSON, sigBytes); err != nil {
			return nil, err
		}
		var m release.BinariesManifest
		if err := json.Unmarshal(rawBinJSON, &m); err != nil {
			return nil, release.ErrInvalidManifest
		}
		if m.Version != expectedVersion {
			return nil, release.ErrVersionMismatch
		}
		relSum := sha256.Sum256(verifiedReleaseRaw)
		if m.ReleaseManifestSHA256 != hex.EncodeToString(relSum[:]) {
			return nil, release.ErrManifestHashMismatch
		}
		return &m, nil
	}
}

func TestUpdateHappyPath(t *testing.T) {
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	newExeBytes := []byte("new-verified-a4sx-binary-v0.59.161")
	archive := buildValidReleaseTarGz(t, "0.59.161", newExeBytes)
	srv, downloads := f.makeReleaseServer(t, "0.59.161", archive, archive)

	checked := 0
	res, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		SelfCheck: func(ctx context.Context, exePath string) error {
			got, err := os.ReadFile(exePath)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, newExeBytes) {
				t.Errorf("self-check did not see unpacked binary")
			}
			checked++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if checked == 0 {
		t.Fatal("self-check was not invoked")
	}
	if downloads.Load() != 1 {
		t.Fatalf("expected 1 archive download, got %d", downloads.Load())
	}
	if res.Version != "0.59.161" {
		t.Fatalf("res.Version = %q, want 0.59.161", res.Version)
	}

	gotExe, err := os.ReadFile(f.exePath)
	if err != nil || !bytes.Equal(gotExe, newExeBytes) {
		t.Fatalf("new exe mismatch: err=%v len=%d", err, len(gotExe))
	}
	if _, err := os.Stat(filepath.Join(f.installDir, "NOTICE")); err != nil {
		t.Fatalf("NOTICE not installed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.installDir, "_a4sx-0.59.161-a1b2c3d4", "lib.dat")); err != nil {
		t.Fatalf("contents dir not installed: %v", err)
	}
}

func TestUpdateSameVersionReinstallAllowed(t *testing.T) {
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	newExeBytes := []byte("reinstalled-a4sx-binary-v0.59.160")
	archive := buildValidReleaseTarGz(t, "0.59.160", newExeBytes)
	srv, _ := f.makeReleaseServer(t, "0.59.160", archive, archive)

	res, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		AllowDowngrade: false,
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		SelfCheck:      func(context.Context, string) error { return nil },
	})
	if err != nil {
		t.Fatalf("same-version reinstall failed: %v", err)
	}
	if res.Version != "0.59.160" {
		t.Fatalf("res.Version = %q, want 0.59.160", res.Version)
	}
}

func TestUpdateRefusesAllPlatformsUpFrontZeroHTTPRequests(t *testing.T) {
	// B-2: Production/default Run() (allowUnservedForTest=false) MUST refuse linux, darwin,
	// and windows BEFORE acquiring the lock, cleaning .part dirs, or making ANY HTTP request.
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			f := newTestFixture(t)
			unrelatedPart := filepath.Join(f.installDir, "unrelated.part")
			if err := os.MkdirAll(unrelatedPart, 0o700); err != nil {
				t.Fatalf("mkdir unrelated.part: %v", err)
			}
			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(srv.Close)

			_, err := Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        f.exePath,
				CurrentVersion: "0.59.160",
				GOOS:           goos,
				GOARCH:         "amd64",
				HTTPClient:     srv.Client(),
			})
			if !errors.Is(err, ErrPlatformNotServed) {
				t.Fatalf("goos=%s: expected ErrPlatformNotServed, got %v", goos, err)
			}
			if hits.Load() != 0 {
				t.Fatalf("goos=%s: expected 0 HTTP requests, got %d", goos, hits.Load())
			}
			if _, err := os.Stat(filepath.Join(f.installDir, lockFileName)); !os.IsNotExist(err) {
				t.Fatalf("goos=%s: refused Run should not create update.lock", goos)
			}
			if _, err := os.Stat(unrelatedPart); err != nil {
				t.Fatalf("goos=%s: refused Run should not touch unrelated.part: %v", goos, err)
			}
		})
	}
}

func TestUpdateWindowsRefusedEvenWithTestOptIn(t *testing.T) {
	withAllowUnserved(t)
	f := newTestFixture(t)
	_, err := Run(context.Background(), Options{
		BaseURL:        "https://a4sx.example",
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "windows",
		GOARCH:         "amd64",
	})
	if !errors.Is(err, ErrPlatformNotServed) {
		t.Fatalf("expected ErrPlatformNotServed for windows, got %v", err)
	}
}

func TestUpdateSelfCheckRejectsWrongImplMarker(t *testing.T) {
	// B-S1: Explicitly test a binary printing "<ver> impl:py" (2 fields, wrong impl token)
	// so removing the `!hasGoMarker` check in DefaultSelfCheckVersion fails the test.
	dir := t.TempDir()
	var stub string
	if runtime.GOOS == "windows" {
		stub = filepath.Join(dir, "py-impl.cmd")
		if err := os.WriteFile(stub, []byte("@echo off\r\necho 0.59.161 impl:py\r\n"), 0o700); err != nil {
			t.Fatalf("write py-impl.cmd: %v", err)
		}
	} else {
		stub = filepath.Join(dir, "py-impl.sh")
		if err := os.WriteFile(stub, []byte("#!/bin/sh\necho '0.59.161 impl:py'\n"), 0o755); err != nil {
			t.Fatalf("write py-impl.sh: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := DefaultSelfCheckVersion(ctx, stub, "0.59.161"); !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed for '0.59.161 impl:py', got %v", err)
	}
}

func TestUpdateSelfCheckRejectsMissingGoImplMarkerAndKeepsLiveUntouched(t *testing.T) {
	// Defence in depth: a staged binary lacking `impl:go`
	// (such as a PyInstaller-frozen Python CLI) MUST fail the self-check and never flip live state.
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	// Build a real executable that prints "0.59.161" WITHOUT "impl:go" (simulating Python CLI).
	var fakeExe []byte
	if runtime.GOOS == "windows" {
		// On Windows, test DefaultSelfCheckVersion directly via a fake script or cmd, and
		// verify Run refuses when SelfCheck calls a check requiring impl:go.
		fakeExe = []byte("fake-python-frozen-binary")
	} else {
		fakeExe = []byte("#!/bin/sh\necho 0.59.161\n")
	}
	archive := buildValidReleaseTarGz(t, "0.59.161", fakeExe)
	srv, _ := f.makeReleaseServer(t, "0.59.161", archive, archive)

	var selfCheckFn SelfCheckFunc
	if runtime.GOOS == "windows" {
		// Use a tiny batch script on Windows that outputs "0.59.161" without "impl:go".
		pyLike := filepath.Join(t.TempDir(), "py-like.cmd")
		if err := os.WriteFile(pyLike, []byte("@echo off\r\necho 0.59.161\r\n"), 0o700); err != nil {
			t.Fatalf("write py-like.cmd: %v", err)
		}
		selfCheckFn = func(ctx context.Context, _ string) error {
			return DefaultSelfCheckVersion(ctx, pyLike, "0.59.161")
		}
	}

	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
		SelfCheck:      selfCheckFn,
	})
	if !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed for binary missing impl:go, got %v", err)
	}

	// Original exe must be completely untouched and no .part staging dir left behind.
	gotExe, err := os.ReadFile(f.exePath)
	if err != nil || !bytes.Equal(gotExe, f.origBytes) {
		t.Fatalf("live exe was altered despite missing impl:go: err=%v got=%q", err, gotExe)
	}
	entries, _ := os.ReadDir(f.installDir)
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".part") {
			t.Errorf("stale .part directory left behind: %s", ent.Name())
		}
	}
}

func TestUpdateCurrentSymlinkLayoutAtomicSwapAndRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX current symlink layout test runs on Unix/WSL")
	}
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	tmpRoot, evalErr := filepath.EvalSymlinks(t.TempDir())
	if evalErr != nil {
		t.Fatalf("EvalSymlinks(TempDir): %v", evalErr)
	}
	appDir := filepath.Join(tmpRoot, "app")
	if err := pf.SecureDir(appDir, filepath.Dir(appDir)); err != nil {
		t.Fatalf("SecureDir: %v", err)
	}
	oldBuild := "0.59.160-00001111"
	oldDir := filepath.Join(appDir, oldBuild)
	if err := os.MkdirAll(oldDir, 0o755); err != nil {
		t.Fatalf("mkdir oldDir: %v", err)
	}
	oldExe := filepath.Join(oldDir, "a4sx")
	if err := os.WriteFile(oldExe, []byte("#!/bin/sh\necho '0.59.160 impl:go'\n"), 0o755); err != nil {
		t.Fatalf("write oldExe: %v", err)
	}
	curLink := filepath.Join(appDir, "current")
	if err := os.Symlink(oldBuild, curLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}
	// Plant a stale .part dir to verify cleanup on start.
	stalePart := filepath.Join(appDir, "0.59.159-deadbeef.part")
	_ = os.MkdirAll(stalePart, 0o700)

	// 1. Failing self-check (missing impl:go) must NOT flip `current`.
	pyExe := []byte("#!/bin/sh\necho 0.59.161\n")
	badArchive := buildValidReleaseTarGz(t, "0.59.161", pyExe)
	badSrv, _ := f.makeReleaseServer(t, "0.59.161", badArchive, badArchive)

	_, err := Run(context.Background(), Options{
		BaseURL:        badSrv.URL,
		ExePath:        filepath.Join(curLink, "a4sx"),
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     badSrv.Client(),
	})
	if !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed on missing impl:go, got %v", err)
	}
	if tgt, _ := os.Readlink(curLink); tgt != oldBuild {
		t.Fatalf("current symlink flipped on failed self-check: got %q, want %q", tgt, oldBuild)
	}
	if _, err := os.Stat(stalePart); !os.IsNotExist(err) {
		t.Fatalf("stale .part dir was not cleaned up")
	}

	// 2. Valid Go binary (prints "0.59.161 impl:go") atomically flips `current` and preserves old build.
	goodExe := []byte("#!/bin/sh\necho '0.59.161 impl:go'\n")
	goodArchive := buildValidReleaseTarGz(t, "0.59.161", goodExe)
	goodSrv, _ := f.makeReleaseServer(t, "0.59.161", goodArchive, goodArchive)

	res, err := Run(context.Background(), Options{
		BaseURL:        goodSrv.URL,
		ExePath:        filepath.Join(curLink, "a4sx"),
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     goodSrv.Client(),
	})
	if err != nil {
		t.Fatalf("current-symlink update failed: %v", err)
	}
	wantBuild := "0.59.161-a1b2c3d4"
	if tgt, _ := os.Readlink(curLink); tgt != wantBuild {
		t.Fatalf("current symlink = %q, want %q", tgt, wantBuild)
	}
	if res.PrevPath != oldDir {
		t.Fatalf("PrevPath = %q, want %q", res.PrevPath, oldDir)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Fatalf("previous build dir was removed (needed for rollback): %v", err)
	}
}

func TestUpdateTamperedArchiveRefusedBeforeOpeningGzipOrTar(t *testing.T) {
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	signedArchive := buildValidReleaseTarGz(t, "0.59.161", []byte("good-exe"))
	// Serve exact same length of garbage (invalid gzip) so SHA-256 fails BEFORE gzip/tar open!
	tampered := bytes.Repeat([]byte("X"), len(signedArchive))
	srv, _ := f.makeReleaseServer(t, "0.59.161", signedArchive, tampered)

	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
	})
	if !errors.Is(err, release.ErrArtifactMismatch) {
		t.Fatalf("expected ErrArtifactMismatch (before opening archive), got %v", err)
	}
	gotExe, err := os.ReadFile(f.exePath)
	if err != nil || !bytes.Equal(gotExe, f.origBytes) {
		t.Fatalf("exe was modified on tampered archive: err=%v", err)
	}
}

func TestHostileTarGzArchivesRefused(t *testing.T) {
	validDir := "_a4sx-0.59.161-a1b2c3d4"
	base := []tarEntry{
		{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
		{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
		{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
	}

	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{
			name:    "path_traversal",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/../../evil", typeflag: tar.TypeReg, body: []byte("x")}),
		},
		{
			name:    "absolute_path",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: "/etc/passwd", typeflag: tar.TypeReg, body: []byte("x")}),
		},
		{
			name:    "escaping_symlink",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/escape", typeflag: tar.TypeSymlink, linkname: "../../outside"}),
		},
		{
			name:    "absolute_symlink",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/abslink", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}),
		},
		{
			name:    "hardlink_refused",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/hl", typeflag: tar.TypeLink, linkname: "a4sx"}),
		},
		{
			name:    "fifo_refused",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/pipe", typeflag: tar.TypeFifo}),
		},
		{
			name:    "device_refused",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/dev", typeflag: tar.TypeChar}),
		},
		{
			name: "setuid_bit_refused",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o4755, body: []byte("e")},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			},
		},
		{
			name:    "duplicate_entry_name",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("dup")}),
		},
		{
			name:    "wrong_top_level_file",
			entries: append(append([]tarEntry(nil), base...), tarEntry{name: "extra.sh", typeflag: tar.TypeReg, mode: 0o755, body: []byte("x")}),
		},
		{
			name: "missing_notice",
			entries: []tarEntry{
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			},
		},
		{
			name: "bad_contents_dir_name",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: "evil", typeflag: tar.TypeDir, mode: 0o755},
				{name: "evil/x", typeflag: tar.TypeReg, mode: 0o644, body: []byte("x")},
			},
		},
		{
			// B-B1: Exact chained-symlink escape vector from r4 review:
			// C/l -> .. (stage), C/l/m -> .. (parent of stage), C/l/m/pwned -> <parent>/pwned.
			name: "chained_symlink_escape",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: "_a4sx-0.59.193-12345678", typeflag: tar.TypeDir, mode: 0o755},
				{name: "_a4sx-0.59.193-12345678/l", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: "_a4sx-0.59.193-12345678/l/m", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: "_a4sx-0.59.193-12345678/l/m/pwned", typeflag: tar.TypeReg, mode: 0o644, body: []byte("pwned")},
			},
		},
		{
			// B-N1 (CVE-2025-4517 parity): symlink target traversing an earlier symlink
			// (`C/l -> ..`, then `C/m -> l/../..`) must be refused so no extracted symlink
			// resolves outside the build dir.
			name: "symlink_target_traversing_earlier_symlink",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: "_a4sx-0.59.193-12345678", typeflag: tar.TypeDir, mode: 0o755},
				{name: "_a4sx-0.59.193-12345678/l", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: "_a4sx-0.59.193-12345678/m", typeflag: tar.TypeSymlink, linkname: "l/../.."},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTarGz(t, tc.entries)
			if _, _, err := validateAndReadTarGz(raw, "a4sx"); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("case %s: expected ErrInvalidArchive, got %v", tc.name, err)
			}
		})
	}

	// Also verify end-to-end that Run refuses the chained-symlink archive and writes NOTHING outside stage.
	t.Run("chained_symlink_writes_nothing_outside_stage", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		hostile := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
			{name: "_a4sx-0.59.193-12345678", typeflag: tar.TypeDir, mode: 0o755},
			{name: "_a4sx-0.59.193-12345678/l", typeflag: tar.TypeSymlink, linkname: ".."},
			{name: "_a4sx-0.59.193-12345678/l/m", typeflag: tar.TypeSymlink, linkname: ".."},
			{name: "_a4sx-0.59.193-12345678/l/m/pwned", typeflag: tar.TypeReg, mode: 0o644, body: []byte("pwned")},
		})
		srv, _ := f.makeReleaseServer(t, "0.59.193", hostile, hostile)
		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
		})
		if !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive for chained symlink archive, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(f.installDir, "pwned")); !os.IsNotExist(err) {
			t.Fatalf("chained symlink wrote pwned into installDir!")
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(f.installDir), "pwned")); !os.IsNotExist(err) {
			t.Fatalf("chained symlink wrote pwned into parent of installDir!")
		}
	})

	// B-S2: verify group/other write bits are stripped from unpacked file modes (0666 -> 0644).
	t.Run("unpacked_mode_strips_group_other_write", func(t *testing.T) {
		raw := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o666, body: []byte("n")},
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o777, body: []byte("e")},
			{name: validDir, typeflag: tar.TypeDir, mode: 0o777},
		})
		members, _, err := validateAndReadTarGz(raw, "a4sx")
		if err != nil {
			t.Fatalf("validateAndReadTarGz: %v", err)
		}
		for _, m := range members {
			if m.mode&0o022 != 0 {
				t.Errorf("member %s retained group/other write bits: %#o", m.name, m.mode)
			}
		}
	})

	// B-N5: cleanupStalePartDirs removes only `<ver>-<8hex>.part`, never unrelated `.part` dirs.
	t.Run("cleanup_stale_part_scoped_to_pattern", func(t *testing.T) {
		dir := t.TempDir()
		ours := filepath.Join(dir, "0.59.161-deadbeef.part")
		other := filepath.Join(dir, "user-backup.part")
		_ = os.MkdirAll(ours, 0o700)
		_ = os.MkdirAll(other, 0o700)
		cleanupStalePartDirs(dir, "a4sx")
		if _, err := os.Stat(ours); !os.IsNotExist(err) {
			t.Fatalf("expected %s cleaned up", ours)
		}
		if _, err := os.Stat(other); err != nil {
			t.Fatalf("unrelated .part dir %s should NOT be removed: %v", other, err)
		}
	})

	// B-1 (CVE-2025-4517 forward-reference symlink chain):
	// `_a4sx-0.59.193-12345678/c -> a/../..` followed by `_a4sx-0.59.193-12345678/a -> .`
	// must normalize `c`'s link target to `..` so `c` resolves INSIDE the staging folder
	// (matching Python's filter="data"), never escaping to the parent of stage.
	t.Run("forward_reference_symlink_chain_normalized_inside_stage", func(t *testing.T) {
		raw := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
			{name: "_a4sx-0.59.193-12345678", typeflag: tar.TypeDir, mode: 0o755},
			{name: "_a4sx-0.59.193-12345678/c", typeflag: tar.TypeSymlink, linkname: "a/../.."},
			{name: "_a4sx-0.59.193-12345678/a", typeflag: tar.TypeSymlink, linkname: "."},
		})
		members, _, err := validateAndReadTarGz(raw, "a4sx")
		if err != nil {
			t.Fatalf("validateAndReadTarGz: %v", err)
		}
		var gotC string
		for _, m := range members {
			if m.name == "_a4sx-0.59.193-12345678/c" {
				gotC = m.linkname
			}
		}
		if gotC != ".." {
			t.Fatalf("expected normalized symlink target '..', got %q", gotC)
		}
		if runtime.GOOS != "windows" {
			stage := filepath.Join(t.TempDir(), "stage")
			if err := os.Mkdir(stage, 0o700); err != nil {
				t.Fatalf("mkdir stage: %v", err)
			}
			if err := unpackMembersIntoDir(stage, members); err != nil {
				t.Fatalf("unpackMembersIntoDir: %v", err)
			}
			resolvedStage, _ := filepath.EvalSymlinks(stage)
			resolvedC, err := filepath.EvalSymlinks(filepath.Join(stage, "_a4sx-0.59.193-12345678", "c"))
			if err != nil {
				t.Fatalf("EvalSymlinks(c): %v", err)
			}
			if resolvedC != resolvedStage {
				t.Fatalf("forward-ref symlink escaped stage: resolved=%q want=%q", resolvedC, resolvedStage)
			}
		}
	})

	// B-3 (kill M15): archive member count cap enforced.
	t.Run("archive_member_count_cap_enforced", func(t *testing.T) {
		orig := maxArchiveMembers
		maxArchiveMembers = 4
		t.Cleanup(func() { maxArchiveMembers = orig })

		raw := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
			{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			{name: validDir + "/f1", typeflag: tar.TypeReg, mode: 0o644, body: []byte("1")},
			{name: validDir + "/f2", typeflag: tar.TypeReg, mode: 0o644, body: []byte("2")},
		})
		if _, _, err := validateAndReadTarGz(raw, "a4sx"); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive when member count exceeds cap, got %v", err)
		}
	})

	// B-3 (kill M16): archive total uncompressed size cap enforced.
	t.Run("archive_total_uncompressed_size_cap_enforced", func(t *testing.T) {
		orig := maxArchiveUncompressedBytes
		maxArchiveUncompressedBytes = 100
		t.Cleanup(func() { maxArchiveUncompressedBytes = orig })

		raw := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: bytes.Repeat([]byte("A"), 60)},
			{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			{name: validDir + "/big", typeflag: tar.TypeReg, mode: 0o644, body: bytes.Repeat([]byte("B"), 60)},
		})
		if _, _, err := validateAndReadTarGz(raw, "a4sx"); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive when total uncompressed size exceeds cap, got %v", err)
		}
	})
}

func TestUnpackMembersIntoDirDirectSymlinkDefenseInDepth(t *testing.T) {
	// B-S1: Direct white-box tests feeding unpackMembersIntoDir directly (bypassing
	// validateAndReadTarGz) so the unpack-time Lstat checks (ensureNoSymlinkParent and
	// dir-onto-symlink) are exercised and pinned against mutation on both Unix and Windows.
	mkLinkOrJunction := func(t *testing.T, linkPath, target string) {
		t.Helper()
		if runtime.GOOS == "windows" {
			cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
			if os.Getenv("SystemRoot") == "" {
				cmdExe = `C:\Windows\System32\cmd.exe`
			}
			cmd := exec.Command(cmdExe, "/c", "mklink", "/J", linkPath, target)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
			}
			return
		}
		if err := os.Symlink(target, linkPath); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
	}

	t.Run("file_under_existing_symlink_parent_refused", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(root, "outside")
		stage := filepath.Join(root, "stage")
		_ = os.MkdirAll(outside, 0o755)
		_ = os.MkdirAll(filepath.Join(stage, "c"), 0o755)
		mkLinkOrJunction(t, filepath.Join(stage, "c", "l"), outside)

		err := unpackMembersIntoDir(stage, []checkedTarMember{
			{name: "c/l/pwned", typeflag: tar.TypeReg, mode: 0o644, data: []byte("nope")},
		})
		if !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive from ensureNoSymlinkParent, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(outside, "pwned")); !os.IsNotExist(statErr) {
			t.Fatalf("file was written through symlink parent into outside dir!")
		}
	})

	t.Run("dir_onto_existing_symlink_refused", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(root, "outside")
		stage := filepath.Join(root, "stage")
		_ = os.MkdirAll(outside, 0o755)
		_ = os.MkdirAll(filepath.Join(stage, "c"), 0o755)
		mkLinkOrJunction(t, filepath.Join(stage, "c", "l"), outside)

		err := unpackMembersIntoDir(stage, []checkedTarMember{
			{name: "c/l", typeflag: tar.TypeDir, mode: 0o755},
		})
		if !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive for dir onto existing symlink, got %v", err)
		}
	})

	t.Run("file_onto_existing_symlink_refused", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(root, "outside")
		stage := filepath.Join(root, "stage")
		_ = os.MkdirAll(outside, 0o755)
		_ = os.MkdirAll(filepath.Join(stage, "c"), 0o755)
		mkLinkOrJunction(t, filepath.Join(stage, "c", "l"), outside)

		err := unpackMembersIntoDir(stage, []checkedTarMember{
			{name: "c/l", typeflag: tar.TypeReg, mode: 0o644, data: []byte("nope")},
		})
		if err == nil {
			t.Fatalf("expected error for file onto existing symlink/junction, got nil")
		}
	})
}

func TestReplaceAndVerifyRollbackOnSelfCheckFailure(t *testing.T) {
	f := newTestFixture(t)
	brokenBytes := []byte("broken-a4sx-binary-v0.59.161")
	staged := filepath.Join(f.installDir, "staged-a4sx")
	if err := os.WriteFile(staged, brokenBytes, 0o755); err != nil {
		t.Fatalf("write staged: %v", err)
	}

	_, err := ReplaceAndVerify(f.exePath, staged, func(context.Context, string) error {
		return errors.New("exit_status_1")
	}, 2*time.Second)
	if err == nil {
		t.Fatal("expected rollback error, got nil")
	}
	rb, ok := IsRollbackError(err)
	if !ok {
		t.Fatalf("expected *RollbackError, got %T: %v", err, err)
	}
	if !errors.Is(err, ErrSelfCheckFailed) || rb.RestoreErr != nil {
		t.Fatalf("unexpected rollback error: %+v", rb)
	}
	if !strings.Contains(err.Error(), rb.PrevPath) || !strings.Contains(err.Error(), rb.FailedPath) {
		t.Fatalf("error message must report both prev and failed paths: %s", err.Error())
	}
	gotExe, err := os.ReadFile(f.exePath)
	if err != nil || !bytes.Equal(gotExe, f.origBytes) {
		t.Fatalf("restored exe mismatch: err=%v got=%q", err, gotExe)
	}
	gotFailed, err := os.ReadFile(f.exePath + ".failed")
	if err != nil || !bytes.Equal(gotFailed, brokenBytes) {
		t.Fatalf(".failed binary mismatch: err=%v got=%q", err, gotFailed)
	}
}

func TestUpdateDowngradeAndFloorCheckedBeforeDownload(t *testing.T) {
	t.Run("downgrade_refused_without_flag_zero_binary_download", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		archive := buildValidReleaseTarGz(t, "0.59.159", []byte("older-exe"))
		srv, downloads := f.makeReleaseServer(t, "0.59.159", archive, archive)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			AllowDowngrade: false,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
		})
		if !errors.Is(err, release.ErrDowngrade) {
			t.Fatalf("expected ErrDowngrade, got %v", err)
		}
		if downloads.Load() != 0 {
			t.Fatalf("binary must not be downloaded on refused downgrade (got %d)", downloads.Load())
		}
	})

	t.Run("downgrade_allowed_with_flag", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		archive := buildValidReleaseTarGz(t, "0.59.159", []byte("older-exe"))
		srv, downloads := f.makeReleaseServer(t, "0.59.159", archive, archive)

		res, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			AllowDowngrade: true,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck:      func(context.Context, string) error { return nil },
		})
		if err != nil {
			t.Fatalf("downgrade with AllowDowngrade=true failed: %v", err)
		}
		if res.Version != "0.59.159" || downloads.Load() != 1 {
			t.Fatalf("unexpected result: ver=%s downloads=%d", res.Version, downloads.Load())
		}
	})

	t.Run("below_floor_refused_even_with_allow_downgrade_zero_binary_download", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		archive := buildValidReleaseTarGz(t, "0.59.157", []byte("ancient-exe"))
		srv, downloads := f.makeReleaseServer(t, "0.59.157", archive, archive)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			AllowDowngrade: true,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
		})
		if !errors.Is(err, release.ErrBelowFloor) {
			t.Fatalf("expected ErrBelowFloor, got %v", err)
		}
		if downloads.Load() != 0 {
			t.Fatalf("binary must not be downloaded when below ReleaseFloor (got %d)", downloads.Load())
		}
	})
}

func TestUpdateLockContention(t *testing.T) {
	withAllowUnserved(t)
	f := newTestFixture(t)
	archive := buildValidReleaseTarGz(t, "0.59.161", []byte("new-exe"))
	srv, downloads := f.makeReleaseServer(t, "0.59.161", archive, archive)

	lock, err := AcquireLock(f.installDir)
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	defer func() { _ = lock.Release() }()

	_, err = Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
	})
	if !errors.Is(err, ErrUpdateLocked) {
		t.Fatalf("expected ErrUpdateLocked, got %v", err)
	}
	if downloads.Load() != 0 {
		t.Fatalf("expected 0 downloads when locked, got %d", downloads.Load())
	}
}

func TestHTTPSOnlyEnforcement(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:8080", "http://a4sx.com", "ftp://a4sx.com"} {
		_, err := ValidateBaseURL(u, true)
		if !allowInsecureHTTPBuild {
			if !errors.Is(err, ErrInsecureURL) {
				t.Fatalf("URL %q: expected ErrInsecureURL, got %v", u, err)
			}
		} else if strings.HasPrefix(u, "ftp://") && !errors.Is(err, ErrInsecureURL) {
			t.Fatalf("URL %q: expected ErrInsecureURL even in testkeys build, got %v", u, err)
		}
	}
	if _, err := ValidateBaseURL("http://127.0.0.1:8080", false); !errors.Is(err, ErrInsecureURL) {
		t.Fatalf("http with allowInsecure=false: expected ErrInsecureURL, got %v", err)
	}
}

func TestUpdateRefusesRedirects(t *testing.T) {
	withAllowUnserved(t)
	f := newTestFixture(t)
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"cli":"0.59.161"}`))
	}))
	t.Cleanup(other.Close)

	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redir.Close)

	_, err := Run(context.Background(), Options{
		BaseURL:        redir.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		HTTPClient:     redir.Client(),
	})
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("expected ErrRedirectRefused on 302 redirect, got %v", err)
	}
}

func TestUpdatePinnedTargetVersionMismatchRefused(t *testing.T) {
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	archive := buildValidReleaseTarGz(t, "0.59.162", []byte("mismatched"))
	srv, downloads := f.makeReleaseServerWithRouteVersion(t, "0.59.161", "0.59.162", archive, archive)

	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		TargetVersion:  "0.59.161",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
	})
	if !errors.Is(err, release.ErrVersionMismatch) {
		t.Fatalf("expected release.ErrVersionMismatch when manifest version != pinned target, got %v", err)
	}
	if downloads.Load() != 0 {
		t.Fatalf("expected 0 binary downloads on version mismatch, got %d", downloads.Load())
	}
}

func TestUpdateOversizedArtifactExceedsSignedSize(t *testing.T) {
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	signed := buildValidReleaseTarGz(t, "0.59.161", []byte("small"))
	oversized := append(append([]byte(nil), signed...), []byte("-extra-bytes-beyond-art-size")...)
	srv, _ := f.makeReleaseServer(t, "0.59.161", signed, oversized)

	_, err := Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        f.exePath,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		TrustKeys:      []release.TrustKey{f.trustKey},
		HTTPClient:     srv.Client(),
	})
	if !errors.Is(err, ErrBinaryTooLarge) {
		t.Fatalf("expected ErrBinaryTooLarge when body exceeds signed art.Size, got %v", err)
	}
}

func TestVersionEndpointStrictJSONAndBounds(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr error
	}{
		{
			name:    "plain_text_rejected",
			body:    "0.59.161\n",
			wantErr: release.ErrInvalidVersion,
		},
		{
			name:    "unknown_field_rejected",
			body:    `{"cli":"0.59.161","extra":"nope"}`,
			wantErr: release.ErrInvalidVersion,
		},
		{
			name:    "oversized_body_rejected",
			body:    `{"cli":"0.59.161"}` + strings.Repeat(" ", MaxVersionBytes+10),
			wantErr: ErrBinaryTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withAllowUnserved(t)
			f := newTestFixture(t)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)

			_, err := Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        f.exePath,
				CurrentVersion: "0.59.160",
				GOOS:           "linux",
				GOARCH:         "amd64",
				HTTPClient:     srv.Client(),
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("case %s: expected %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}
}

func TestDefaultSelfCheckAgainstRealCmdA4sx(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	outBin := filepath.Join(t.TempDir(), "a4sx")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	wantVer := "0.59.161"
	ldflags := "-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release.StampedVersionMarker=a4sx-release-stamp:" + wantVer
	cmd := exec.Command(goBin, "build", "-ldflags", ldflags, "-o", outBin, "../../cmd/a4sx")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/a4sx: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := DefaultSelfCheckVersion(ctx, outBin, wantVer); err != nil {
		t.Fatalf("DefaultSelfCheckVersion(%s) failed: %v", wantVer, err)
	}
	if err := DefaultSelfCheckVersion(ctx, outBin, "0.59.162"); !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("DefaultSelfCheckVersion with wrong expected version: expected ErrSelfCheckFailed, got %v", err)
	}
}

func TestCleanupPrevExe(t *testing.T) {
	f := newTestFixture(t)
	prev := f.exePath + ".prev"
	prevSuffixed := f.exePath + ".prev-deadbeef"
	if err := CleanupPrevExe(f.exePath); err != nil {
		t.Fatalf("CleanupPrevExe when missing: %v", err)
	}
	if err := os.WriteFile(prev, []byte("old"), 0o600); err != nil {
		t.Fatalf("write prev: %v", err)
	}
	if err := os.WriteFile(prevSuffixed, []byte("older"), 0o600); err != nil {
		t.Fatalf("write prev-suffixed: %v", err)
	}
	if err := CleanupPrevExe(f.exePath); err != nil {
		t.Fatalf("CleanupPrevExe: %v", err)
	}
	if _, err := os.Stat(prev); !os.IsNotExist(err) {
		t.Fatalf("expected .prev removed, stat err=%v", err)
	}
	if _, err := os.Stat(prevSuffixed); !os.IsNotExist(err) {
		t.Fatalf("expected .prev-deadbeef removed, stat err=%v", err)
	}
}

func TestCleanEnvStripsSecrets(t *testing.T) {
	t.Setenv("A4SX_RELEASE_KEY", "super-secret")
	t.Setenv("GITHUB_TOKEN", "ghp_secret")
	env := cleanEnv()
	for _, kv := range env {
		if strings.HasPrefix(kv, "A4SX_") || strings.HasPrefix(kv, "GITHUB_") {
			t.Fatalf("cleanEnv leaked secret env var: %s", kv)
		}
	}
}

func TestDefaultSelfCheckTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := DefaultSelfCheck(ctx, filepath.Join(t.TempDir(), "nonexistent-binary"))
	if !errors.Is(err, ErrSelfCheckFailed) {
		t.Fatalf("expected ErrSelfCheckFailed, got %v", err)
	}
}

func TestArchiveCaseFoldAndColonRejectedAndOldCleanup(t *testing.T) {
	t.Run("colon_in_path_refused", func(t *testing.T) {
		raw := buildTarGz(t, []tarEntry{
			{name: "a4sx", typeflag: tar.TypeReg, body: []byte("exe"), mode: 0o755},
			{name: "NOTICE", typeflag: tar.TypeReg, body: []byte("notice"), mode: 0o644},
			{name: "_a4sx-0.59.161-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
			{name: "_a4sx-0.59.161-deadbeef/foo:bar", typeflag: tar.TypeReg, body: []byte("ads"), mode: 0o644},
		})
		if _, _, err := validateAndReadTarGz(raw, "a4sx"); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive for colon path, got %v", err)
		}
	})

	t.Run("case_fold_duplicate_refused", func(t *testing.T) {
		raw := buildTarGz(t, []tarEntry{
			{name: "a4sx", typeflag: tar.TypeReg, body: []byte("exe"), mode: 0o755},
			{name: "NOTICE", typeflag: tar.TypeReg, body: []byte("notice"), mode: 0o644},
			{name: "_a4sx-0.59.161-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
			{name: "_a4sx-0.59.161-deadbeef/Readme.txt", typeflag: tar.TypeReg, body: []byte("a"), mode: 0o644},
			{name: "_a4sx-0.59.161-deadbeef/readme.txt", typeflag: tar.TypeReg, body: []byte("b"), mode: 0o644},
		})
		if _, _, err := validateAndReadTarGz(raw, "a4sx"); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive for case-folded duplicate, got %v", err)
		}
	})

	t.Run("stale_old_dirs_cleaned_but_unrelated_kept", func(t *testing.T) {
		noOtherA4sx(t)
		dir := t.TempDir()
		staleOld := filepath.Join(dir, ".old._a4sx-0.59.160-1234abcd.deadbeef")
		staleOldBuild := filepath.Join(dir, ".old.0.59.160-1234abcd.deadbeef")
		keepDir := filepath.Join(dir, ".old.user-backup")
		for _, d := range []string{staleOld, staleOldBuild, keepDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		cleanupStalePartDirs(dir, "a4sx")
		if _, err := os.Stat(staleOld); !os.IsNotExist(err) {
			t.Fatalf("expected %s cleaned, err=%v", staleOld, err)
		}
		if _, err := os.Stat(staleOldBuild); !os.IsNotExist(err) {
			t.Fatalf("expected %s cleaned, err=%v", staleOldBuild, err)
		}
		if _, err := os.Stat(keepDir); err != nil {
			t.Fatalf("expected unrelated %s preserved, err=%v", keepDir, err)
		}
	})

	t.Run("stale_old_notice_files_cleaned_but_unrelated_kept", func(t *testing.T) {
		dir := t.TempDir()
		staleNotice := filepath.Join(dir, ".old.NOTICE.deadbeef")
		keepBadHex := filepath.Join(dir, ".old.NOTICE.nothex")
		keepLiveNotice := filepath.Join(dir, "NOTICE")
		keepNoticeDir := filepath.Join(dir, ".old.NOTICE.cafe1234")
		for _, f := range []string{staleNotice, keepBadHex, keepLiveNotice} {
			if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(keepNoticeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cleanupStalePartDirs(dir, "a4sx")
		if _, err := os.Stat(staleNotice); !os.IsNotExist(err) {
			t.Fatalf("expected %s cleaned, err=%v", staleNotice, err)
		}
		for _, keep := range []string{keepBadHex, keepLiveNotice, keepNoticeDir} {
			if _, err := os.Stat(keep); err != nil {
				t.Fatalf("expected %s preserved, err=%v", keep, err)
			}
		}
	})
}

func TestUnpackSameFDHashMismatchFailsClosedWithZeroStagedFiles(t *testing.T) {
	goodRaw := buildTarGz(t, []tarEntry{
		{name: "NOTICE", typeflag: tar.TypeReg, body: []byte("notice"), mode: 0o644},
		{name: "a4sx", typeflag: tar.TypeReg, body: []byte("good-binary"), mode: 0o755},
		{name: "_a4sx-0.59.161-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
	})
	swappedRaw := buildTarGz(t, []tarEntry{
		{name: "NOTICE", typeflag: tar.TypeReg, body: []byte("notice"), mode: 0o644},
		{name: "a4sx", typeflag: tar.TypeReg, body: []byte("evil-binary"), mode: 0o755},
		{name: "_a4sx-0.59.161-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
	})

	members, _, err := validateTarGzStream(bytes.NewReader(goodRaw), "a4sx")
	if err != nil {
		t.Fatalf("validateTarGzStream: %v", err)
	}
	goodSum := sha256.Sum256(goodRaw)
	goodHex := hex.EncodeToString(goodSum[:])

	stageDir := filepath.Join(t.TempDir(), "stage")
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pass swapped stream with expected digest of goodRaw -> MUST fail closed with 0 staged files.
	err = unpackTarGzReaderIntoDir(bytes.NewReader(swappedRaw), stageDir, members, int64(len(goodRaw)), goodHex)
	if !errors.Is(err, release.ErrArtifactMismatch) {
		t.Fatalf("expected ErrArtifactMismatch on swapped stream, got %v", err)
	}
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		t.Fatalf("ReadDir(stageDir): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 staged files after digest mismatch, found %d: %v", len(entries), entries)
	}

	// Also verify valid stream with matching size+SHA succeeds.
	if err := unpackTarGzReaderIntoDir(bytes.NewReader(goodRaw), stageDir, members, int64(len(goodRaw)), goodHex); err != nil {
		t.Fatalf("expected matching stream to succeed, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(stageDir, "a4sx")); err != nil {
		t.Fatalf("expected staged binary after valid unpack, err=%v", err)
	}
}

func TestUpdateCleansUpTempFilesOnSuccessAndError(t *testing.T) {
	assertNoUpdateTmp := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "a4sx-update-") && strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("leftover temp file in %s: %s", dir, e.Name())
			}
		}
	}

	t.Run("error_path_cleans_tmp", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		good := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, body: []byte("n"), mode: 0o644},
			{name: "a4sx", typeflag: tar.TypeReg, body: []byte("good-bin"), mode: 0o755},
			{name: "_a4sx-0.59.161-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
		})
		tampered := append([]byte(nil), good...)
		tampered[len(tampered)-1] ^= 0xff
		srv, _ := f.makeReleaseServer(t, "0.59.161", good, tampered)
		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
		})
		if !errors.Is(err, release.ErrArtifactMismatch) {
			t.Fatalf("expected ErrArtifactMismatch, got %v", err)
		}
		assertNoUpdateTmp(t, f.installDir)
	})

	t.Run("success_path_cleans_tmp", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		good := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, body: []byte("n"), mode: 0o644},
			{name: "a4sx", typeflag: tar.TypeReg, body: []byte("good-bin"), mode: 0o755},
			{name: "_a4sx-0.59.161-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
		})
		srv, _ := f.makeReleaseServer(t, "0.59.161", good, good)
		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck:      func(context.Context, string) error { return nil },
		})
		if err != nil {
			t.Fatalf("Run success path failed: %v", err)
		}
		assertNoUpdateTmp(t, f.installDir)
	})
}
