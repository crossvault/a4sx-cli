package install

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func repoRootForInstallTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "ops", "native-install", "install-native.sh")); err != nil {
		t.Fatalf("could not locate repo root from %s: %v", wd, err)
	}
	return root
}

func systemToolEnv(extraPath ...string) []string {
	paths := append([]string(nil), extraPath...)
	if runtime.GOOS == "windows" {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		paths = append(paths, filepath.Join(sysRoot, "System32"), sysRoot, filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0"))
	} else {
		paths = append(paths, "/usr/bin", "/bin", "/usr/sbin", "/sbin")
	}
	wantPath := strings.Join(paths, string(os.PathListSeparator))
	var env []string
	for _, kv := range os.Environ() {
		upper := strings.ToUpper(kv)
		if !strings.HasPrefix(upper, "PATH=") && !strings.HasPrefix(upper, "NO_PROXY=") {
			env = append(env, kv)
		}
	}
	return append(env,
		"PATH="+wantPath,
		"NO_PROXY=127.0.0.1,localhost,::1,127.0.0.0/8",
		"no_proxy=127.0.0.1,localhost,::1,127.0.0.0/8",
	)
}

func windowsPowerShellExe() string {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

type signedReleaseFixture struct {
	version, keyID, pubPEMPath, pubJSON, artPath string
	relRaw, relSig, binRaw, binSig, artBytes     []byte
	extraArts                                    map[string][]byte
	mu                                           sync.Mutex
	requestedPaths                               []string
}

func (f *signedReleaseFixture) recordedPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requestedPaths...)
}

func makeSignedFixtureMulti(t *testing.T, version string, artifacts map[string][]byte) *signedReleaseFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	keyID, dir := "a4sx-test-key-2026", t.TempDir()
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEMPath := filepath.Join(dir, "test-pub.pem")
	_ = os.WriteFile(pubPEMPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0o600)
	pubJSONPath := filepath.Join(dir, "test-pub.json")
	pubDoc, _ := json.Marshal(map[string]any{
		"key_id": keyID, "kty": "RSA", "alg": release.SigAlgRS256,
		"n": base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
	})
	_ = os.WriteFile(pubJSONPath, pubDoc, 0o600)

	sign := func(domain string, payload []byte) []byte {
		h := sha256.New()
		h.Write([]byte(domain))
		h.Write(payload)
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h.Sum(nil))
		if err != nil {
			t.Fatalf("rsa.SignPKCS1v15: %v", err)
		}
		return release.EncodeSig(sig)
	}
	issued := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	relRaw, _ := json.Marshal(map[string]any{
		"alg": release.SigAlgRS256, "files": map[string]string{"amdx.py": strings.Repeat("a", 64), "ipc_proxy.py": strings.Repeat("b", 64)},
		"ipc_proxy_sha": strings.Repeat("b", 64), "issued_at": issued, "key_id": keyID, "version": version,
	})
	relSum := sha256.Sum256(relRaw)
	binMap := make(map[string]release.BinaryArtifact, len(artifacts))
	extraArts := make(map[string][]byte, len(artifacts))
	for platformKey, archiveBytes := range artifacts {
		artSum := sha256.Sum256(archiveBytes)
		urlPath := release.ExpectedURLPath(version, platformKey)
		binMap[platformKey] = release.BinaryArtifact{
			SHA256:  hex.EncodeToString(artSum[:]),
			Size:    int64(len(archiveBytes)),
			URLPath: urlPath,
		}
		extraArts[urlPath] = archiveBytes
	}
	binRaw, _ := json.Marshal(map[string]any{
		"alg":                     release.SigAlgRS256,
		"binaries":                binMap,
		"issued_at":               issued,
		"key_id":                  keyID,
		"release_manifest_sha256": hex.EncodeToString(relSum[:]),
		"version":                 version,
	})
	return &signedReleaseFixture{
		version: version, keyID: keyID, pubPEMPath: pubPEMPath, pubJSON: pubJSONPath,
		relRaw: relRaw, relSig: sign(release.ReleaseSigDomain, relRaw),
		binRaw: binRaw, binSig: sign(release.BinariesSigDomain, binRaw),
		extraArts: extraArts,
	}
}

func makeSignedFixture(t *testing.T, version, platformKey, urlPath string, archiveBytes []byte) *signedReleaseFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	keyID, dir := "a4sx-test-key-2026", t.TempDir()
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEMPath := filepath.Join(dir, "test-pub.pem")
	_ = os.WriteFile(pubPEMPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0o600)
	pubJSONPath := filepath.Join(dir, "test-pub.json")
	pubDoc, _ := json.Marshal(map[string]any{
		"key_id": keyID, "kty": "RSA", "alg": release.SigAlgRS256,
		"n": base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
	})
	_ = os.WriteFile(pubJSONPath, pubDoc, 0o600)

	sign := func(domain string, payload []byte) []byte {
		h := sha256.New()
		h.Write([]byte(domain))
		h.Write(payload)
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h.Sum(nil))
		if err != nil {
			t.Fatalf("rsa.SignPKCS1v15: %v", err)
		}
		return release.EncodeSig(sig)
	}
	issued := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	relRaw, _ := json.Marshal(map[string]any{
		"alg": release.SigAlgRS256, "files": map[string]string{"amdx.py": strings.Repeat("a", 64), "ipc_proxy.py": strings.Repeat("b", 64)},
		"ipc_proxy_sha": strings.Repeat("b", 64), "issued_at": issued, "key_id": keyID, "version": version,
	})
	relSum, artSum := sha256.Sum256(relRaw), sha256.Sum256(archiveBytes)
	binRaw, _ := json.Marshal(map[string]any{
		"alg": release.SigAlgRS256,
		"binaries": map[string]release.BinaryArtifact{
			platformKey: {SHA256: hex.EncodeToString(artSum[:]), Size: int64(len(archiveBytes)), URLPath: urlPath},
		},
		"issued_at": issued, "key_id": keyID, "release_manifest_sha256": hex.EncodeToString(relSum[:]), "version": version,
	})
	return &signedReleaseFixture{
		version: version, keyID: keyID, pubPEMPath: pubPEMPath, pubJSON: pubJSONPath, artPath: urlPath,
		relRaw: relRaw, relSig: sign(release.ReleaseSigDomain, relRaw),
		binRaw: binRaw, binSig: sign(release.BinariesSigDomain, binRaw), artBytes: archiveBytes,
	}
}

func (f *signedReleaseFixture) serve(t *testing.T) *httptest.Server {
	t.Helper()
	p := "/cli/" + f.version
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requestedPaths = append(f.requestedPaths, r.URL.Path)
		f.mu.Unlock()
		switch r.URL.Path {
		case "/cli/version":
			_, _ = w.Write([]byte(`{"cli":"` + f.version + `"}`))
		case p + "/release.json":
			_, _ = w.Write(f.relRaw)
		case p + "/release.json.sig":
			_, _ = w.Write(f.relSig)
		case p + "/binaries.json":
			_, _ = w.Write(f.binRaw)
		case p + "/binaries.json.sig":
			_, _ = w.Write(f.binSig)
		default:
			if f.artPath != "" && r.URL.Path == f.artPath {
				_, _ = w.Write(f.artBytes)
				return
			}
			if data, ok := f.extraArts[r.URL.Path]; ok {
				_, _ = w.Write(data)
				return
			}
			http.NotFound(w, r)
		}
	}))
}

func TestArchivePackagersDeterministicAndRejectUnsafe(t *testing.T) {
	tmp := t.TempDir()
	winSrc := filepath.Join(tmp, "win-src")
	_ = os.MkdirAll(winSrc, 0o755)
	for _, f := range []string{"a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-mesh.exe", "NOTICE"} {
		_ = os.WriteFile(filepath.Join(winSrc, f), []byte("stub-"+f), 0o644)
	}
	z1, err1 := PackageWindowsZip(winSrc, filepath.Join(tmp, "w1.zip"))
	z2, err2 := PackageWindowsZip(winSrc, filepath.Join(tmp, "w2.zip"))
	if err1 != nil || err2 != nil || z1.SHA256 != z2.SHA256 || z1.Size != z2.Size || z1.Members != 4 {
		t.Fatalf("windows zip failed/non-deterministic: %v %v %+v %+v", err1, err2, z1, z2)
	}
	if _, err := PackageWindowsZip(t.TempDir(), filepath.Join(tmp, "bad.zip")); err == nil {
		t.Fatal("expected error when required windows binaries are missing")
	}

	bundlePath := makeStubMacBundle(t, filepath.Join(tmp, "apps"), "0.59.195",
		"#!/bin/sh\necho mesh\n",
		"#!/bin/sh\necho 0.59.195 impl:go\n",
	)
	t1, err1 := PackageMacOSTarGz(bundlePath, filepath.Join(tmp, "m1.tar.gz"), "")
	t2, err2 := PackageMacOSTarGz(bundlePath, filepath.Join(tmp, "m2.tar.gz"), "")
	if err1 != nil || err2 != nil || t1.SHA256 != t2.SHA256 || t1.Size != t2.Size || t1.Members < 5 {
		t.Fatalf("macos tar.gz failed/non-deterministic: %v %v %+v %+v", err1, err2, t1, t2)
	}
}

func makeStubMacBundle(t *testing.T, destDir, version, mainContent, cliContent string) string {
	t.Helper()
	bundle := filepath.Join(destDir, DefaultMacAppDirName)
	macosDir := filepath.Join(bundle, "Contents", "MacOS")
	resDir := filepath.Join(bundle, "Contents", "Resources")
	for _, d := range []string{macosDir, resDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	plist := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>" + version + "</string></dict></plist>\n"
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(macosDir, DefaultMacExecutable), []byte(mainContent), 0o755); err != nil {
		t.Fatalf("write %s: %v", DefaultMacExecutable, err)
	}
	if err := os.WriteFile(filepath.Join(macosDir, "a4sx"), []byte(cliContent), 0o755); err != nil {
		t.Fatalf("write a4sx: %v", err)
	}
	return bundle
}

func TestPinnedRS256KeysMatchTrustGen(t *testing.T) {
	root := repoRootForInstallTest(t)
	shBytes, err := os.ReadFile(filepath.Join(root, "ops", "native-install", "install-native.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(shBytes, []byte("\r")) {
		t.Fatal("install-native.sh must use LF line endings (no CR bytes)")
	}
	psBytes, err := os.ReadFile(filepath.Join(root, "ops", "native-install", "install-native.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	keys := release.PinnedTrustKeys()
	pems := regexp.MustCompile(`(?s)-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----`).FindAll(shBytes, -1)
	if len(pems) != len(keys) {
		t.Fatalf("install-native.sh has %d PEM blocks, want %d", len(pems), len(keys))
	}
	for i, k := range keys {
		pub, err := k.RSAPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		wantDER, _ := x509.MarshalPKIXPublicKey(pub)
		if blk, _ := pem.Decode(pems[i]); blk == nil || !bytes.Equal(blk.Bytes, wantDER) {
			t.Fatalf("install-native.sh PEM %d mismatch for %s", i, k.KeyID)
		}
		if !bytes.Contains(shBytes, []byte(k.KeyID)) || !bytes.Contains(psBytes, []byte(k.KeyID)) || !bytes.Contains(psBytes, []byte(k.N)) {
			t.Fatalf("pinned key %s mismatch across scripts", k.KeyID)
		}
	}
}

func TestShippedInstallersHaveNoTestHooks(t *testing.T) {
	root := repoRootForInstallTest(t)
	forbidden := []string{
		"A4SX_TEST_",
		"--allow-insecure-loopback",
		"--test-pubkey",
		"--test-allow-non-darwin",
		"--test-enable-macos-app",
		"-AllowInsecureLoopback",
		"-TestPubKeyJson",
		"MACOS_DESKTOP_RELEASED",
	}
	envVarRE := regexp.MustCompile(`\bA4SX_[A-Z0-9_]+\b`)
	psParamBlockRE := regexp.MustCompile(`(?s)\bparam\s*\((.*?)\n\)`)
	psParamNameRE := regexp.MustCompile(`\$([A-Za-z][A-Za-z0-9_]*)`)
	shOptBlockRE := regexp.MustCompile(`(?s)while \[ "\$#" -gt 0 \]; do.*?done`)
	shLongFlagRE := regexp.MustCompile(`--[a-z][a-z0-9-]*`)

	specs := []struct {
		rel         string
		allowedEnv  map[string]bool
		allowedFlag map[string]bool
		isPS1       bool
	}{
		{
			rel: "ops/native-install/install-native.ps1",
			allowedEnv: map[string]bool{
				"A4SX_BASE":       true,
				"A4SX_VERSION":    true,
				"A4SX_NATIVE_DIR": true,
			},
			allowedFlag: map[string]bool{
				"Base":           true,
				"Version":        true,
				"InstallDir":     true,
				"AllowDowngrade": true,
			},
			isPS1: true,
		},
		{
			rel: "ops/native-install/install-native.sh",
			allowedEnv: map[string]bool{
				"A4SX_BASE":    true,
				"A4SX_VERSION": true,
				"A4SX_APP_DIR": true,
				"A4SX_BIN_DIR": true,
			},
			allowedFlag: map[string]bool{
				"--base":            true,
				"--version":         true,
				"--app-dir":         true,
				"--bin-dir":         true,
				"--allow-downgrade": true,
				"--help":            true,
			},
		},
	}

	for _, sp := range specs {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(sp.rel)))
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, tok := range forbidden {
			if strings.Contains(src, tok) {
				t.Fatalf("shipped %s must not contain test hook %q", sp.rel, tok)
			}
		}
		for _, envName := range envVarRE.FindAllString(src, -1) {
			if !sp.allowedEnv[envName] {
				t.Fatalf("shipped %s references non-allowlisted env var %q", sp.rel, envName)
			}
		}
		if sp.isPS1 {
			m := psParamBlockRE.FindStringSubmatch(src)
			if len(m) != 2 {
				t.Fatalf("shipped %s missing expected param(...) block", sp.rel)
			}
			for _, pm := range psParamNameRE.FindAllStringSubmatch(m[1], -1) {
				if !sp.allowedFlag[pm[1]] {
					t.Fatalf("shipped %s declares non-allowlisted parameter -$%s", sp.rel, pm[1])
				}
			}
		} else {
			optBlock := shOptBlockRE.FindString(src)
			if optBlock == "" {
				t.Fatalf("shipped %s missing expected option-parsing loop", sp.rel)
			}
			for _, flag := range shLongFlagRE.FindAllString(optBlock, -1) {
				if !sp.allowedFlag[flag] {
					t.Fatalf("shipped %s parses non-allowlisted CLI flag %q", sp.rel, flag)
				}
			}
		}
	}
}

func TestManualInstallScriptsSyntax(t *testing.T) {
	root := repoRootForInstallTest(t)
	if runtime.GOOS == "windows" {
		ps1 := filepath.Join(root, "ops", "native-install", "install-native.ps1")
		cmd := exec.Command(windowsPowerShellExe(), "-NoProfile", "-Command",
			"$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('"+strings.ReplaceAll(ps1, "'", "''")+"',[ref]$null,[ref]$e); if($e.Count -gt 0){ $e | ForEach-Object { $_.Message }; exit 1 }")
		cmd.Env = systemToolEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("PS 5.1 parse error: %v\n%s", err, out)
		}
		return
	}
	sh := filepath.Join(root, "ops", "native-install", "install-native.sh")
	checked := 0
	for _, shell := range []string{"/bin/sh", "/bin/bash"} {
		if _, err := os.Stat(shell); err != nil {
			continue
		}
		checked++
		cmd := exec.Command(shell, "-n", sh)
		cmd.Env = systemToolEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s -n failed: %v\n%s", shell, err, out)
		}
	}
	if checked == 0 {
		t.Fatal("neither /bin/sh nor /bin/bash found")
	}
}

func buildStubWindowsZip(t *testing.T, version string, extraEntries map[string][]byte) []byte {
	t.Helper()
	tmp := t.TempDir()
	mainGo := filepath.Join(tmp, "main.go")
	_ = os.WriteFile(mainGo, []byte(`package main
import ("fmt"; "os")
func main() { if len(os.Args) > 1 && os.Args[1] == "__version-plain" { fmt.Println("`+version+` impl:go") } }`), 0o600)
	binDir := filepath.Join(tmp, "bins")
	_ = os.MkdirAll(binDir, 0o755)
	a4sxExe := filepath.Join(binDir, "a4sx.exe")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go.exe"), "build", "-o", a4sxExe, mainGo)
	cmd.Env = systemToolEnv(filepath.Join(runtime.GOROOT(), "bin"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build stub: %v\n%s", err, out)
	}
	_ = os.WriteFile(filepath.Join(binDir, "a4sx-ipc-proxy.exe"), []byte("proxy"), 0o644)
	_ = os.WriteFile(filepath.Join(binDir, "a4sx-mesh.exe"), []byte("mesh"), 0o644)
	if len(extraEntries) == 0 {
		zp := filepath.Join(tmp, "a4sx-windows-x64.zip")
		if _, err := PackageWindowsZip(binDir, zp); err != nil {
			t.Fatalf("PackageWindowsZip: %v", err)
		}
		b, _ := os.ReadFile(zp)
		return b
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	exeBytes, _ := os.ReadFile(a4sxExe)
	w, _ := zw.Create("a4sx.exe")
	_, _ = w.Write(exeBytes)
	for name, data := range extraEntries {
		ew, _ := zw.Create(name)
		_, _ = ew.Write(data)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func makeTestHarnessPS1(t *testing.T, shippedPS1 string, fx *signedReleaseFixture) string {
	t.Helper()
	raw, err := os.ReadFile(shippedPS1)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	httpsCheck := "if ($parsedUri.Scheme -ne 'https') {"
	loopbackCheck := "if ($parsedUri.Scheme -ne 'https' -and -not ($parsedUri.Scheme -eq 'http' -and ($parsedUri.DnsSafeHost -in @('127.0.0.1', 'localhost', '::1')))) {"
	if !strings.Contains(src, httpsCheck) {
		t.Fatalf("shipped install-native.ps1 missing expected HTTPS check anchor")
	}
	src = strings.Replace(src, httpsCheck, loopbackCheck, 1)

	pubRaw, err := os.ReadFile(fx.pubJSON)
	if err != nil {
		t.Fatal(err)
	}
	var pk struct {
		KeyID string `json:"key_id"`
		N     string `json:"n"`
		E     string `json:"e"`
	}
	if err := json.Unmarshal(pubRaw, &pk); err != nil {
		t.Fatal(err)
	}
	keyInject := "\n$TrustKeys = @([pscustomobject]@{ KeyID = '" + pk.KeyID + "'; N = '" + pk.N + "'; E = '" + pk.E + "' })\n"
	anchor := "function ConvertFrom-Base64Url"
	if !strings.Contains(src, anchor) {
		t.Fatalf("shipped install-native.ps1 missing ConvertFrom-Base64Url anchor")
	}
	src = strings.Replace(src, anchor, keyInject+anchor, 1)

	out := filepath.Join(t.TempDir(), "install-native-harness.ps1")
	if err := os.WriteFile(out, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestManualInstallWindowsScriptEndToEnd(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows PowerShell 5.1 end-to-end test runs on Windows")
	}
	shippedPS1 := filepath.Join(repoRootForInstallTest(t), "ops", "native-install", "install-native.ps1")
	const ver, urlPath = "0.59.195", "/cli/0.59.195/a4sx-windows-x64.zip"
	goodZip := buildStubWindowsZip(t, ver, nil)

	runPSFile := func(scriptPath string, args ...string) (string, error) {
		cmd := exec.Command(windowsPowerShellExe(), append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath}, args...)...)
		cmd.Env = systemToolEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("pass_signed_fixture_and_downgrade_policy", func(t *testing.T) {
		fx := makeSignedFixture(t, ver, "windows-x64", urlPath, goodZip)
		srv := fx.serve(t)
		defer srv.Close()
		harness := makeTestHarnessPS1(t, shippedPS1, fx)
		dst := filepath.Join(t.TempDir(), "native")
		if out, err := runPSFile(harness, "-Base", srv.URL, "-InstallDir", dst); err != nil {
			t.Fatalf("install-native.ps1 failed: %v\n%s", err, out)
		}
		for _, want := range []string{"a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-mesh.exe", "install-manifest.json"} {
			if _, err := os.Stat(filepath.Join(dst, want)); err != nil {
				t.Fatalf("missing installed file %s: %v", want, err)
			}
		}
		// The installer and the app accept what the script recorded, and find the app and the proxy in it.
		m, err := ReadManifest(filepath.Join(dst, ManifestFileName))
		if err != nil {
			t.Fatalf("manifest written by the script: %v", err)
		}
		if err := ValidateManifestScope(m, ManifestScope{InstallDir: dst}); err != nil || !manifestHasFile(m, filepath.Join(dst, TrayExeName())) {
			t.Fatalf("manifest written by the script: files=%v err=%v", m.Files, err)
		}
		d, err := ReadDesktopInstall(filepath.Join(dst, DesktopInstallFileName))
		if err != nil || ValidateDesktopInstallScope(d, dst) != nil || !desktopInstallHasFile(d, filepath.Join(dst, ProxyExeName())) {
			t.Fatalf("desktop record written by the script: %+v err=%v", d, err)
		}
		// Downgrade to 0.59.194 must be refused without -AllowDowngrade and allowed with -AllowDowngrade.
		const oldVer, oldPath = "0.59.194", "/cli/0.59.194/a4sx-windows-x64.zip"
		oldZip := buildStubWindowsZip(t, oldVer, nil)
		fxOld := makeSignedFixture(t, oldVer, "windows-x64", oldPath, oldZip)
		srvOld := fxOld.serve(t)
		defer srvOld.Close()
		harnessOld := makeTestHarnessPS1(t, shippedPS1, fxOld)
		if out, err := runPSFile(harnessOld, "-Base", srvOld.URL, "-InstallDir", dst); err == nil || !strings.Contains(out, "refusing downgrade") {
			t.Fatalf("expected downgrade refusal, got err=%v out=%s", err, out)
		}
		if out, err := runPSFile(harnessOld, "-Base", srvOld.URL, "-InstallDir", dst, "-AllowDowngrade"); err != nil {
			t.Fatalf("expected -AllowDowngrade to succeed: %v\n%s", err, out)
		}
	})

	refusals := []struct {
		name    string
		archive []byte
		mutate  func(*signedReleaseFixture)
		wantMsg string
	}{
		{"refuse_bad_release_sig", goodZip, func(f *signedReleaseFixture) { f.relSig = []byte(strings.Repeat("A", len(f.relSig)-1) + "\n") }, "RS256 signature verification failed"},
		{"refuse_bad_binaries_sig", goodZip, func(f *signedReleaseFixture) { f.binSig = []byte(strings.Repeat("B", len(f.binSig)-1) + "\n") }, "RS256 signature verification failed"},
		{"refuse_tampered_archive_sha", goodZip, func(f *signedReleaseFixture) {
			b := append([]byte(nil), f.artBytes...)
			b[len(b)-1] ^= 0xff
			f.artBytes = b
		}, "checksum mismatch"},
		{"refuse_zip_traversal", buildStubWindowsZip(t, ver, map[string][]byte{"../evil.txt": []byte("pwn")}), nil, "path traversal"},
		{"refuse_zip_ads_colon", buildStubWindowsZip(t, ver, map[string][]byte{"a4sx.exe:evil": []byte("pwn")}), nil, "unsafe zip entry path"},
		{"refuse_zip_case_collision", buildStubWindowsZip(t, ver, map[string][]byte{"NOTICE": []byte("1"), "notice": []byte("2")}), nil, "case-colliding"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeSignedFixture(t, ver, "windows-x64", urlPath, tc.archive)
			if tc.mutate != nil {
				tc.mutate(fx)
			}
			srv := fx.serve(t)
			defer srv.Close()
			harness := makeTestHarnessPS1(t, shippedPS1, fx)
			dst := filepath.Join(t.TempDir(), "native")
			out, err := runPSFile(harness, "-Base", srv.URL, "-InstallDir", dst)
			if err == nil || !strings.Contains(out, tc.wantMsg) {
				t.Fatalf("expected %q, got err=%v out=%s", tc.wantMsg, err, out)
			}
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Fatalf("install dir must not exist after %s", tc.name)
			}
		})
	}

	t.Run("shipped_refuse_non_https_urls", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "native")
		for _, bad := range []string{"http://example.com", "http://127.0.0.1:9"} {
			if out, err := runPSFile(shippedPS1, "-Base", bad, "-InstallDir", dst); err == nil || !strings.Contains(out, "non-HTTPS") {
				t.Fatalf("expected non-HTTPS refusal for %s, got err=%v out=%s", bad, err, out)
			}
		}
	})

	t.Run("shipped_refuse_unc_and_mixed_separator_paths", func(t *testing.T) {
		for _, badDir := range []string{`\\server\share`, `//server/share`, `\/server\share`, `/\server\share`, `\??\C:\temp`, `/??/C:/temp`} {
			if out, err := runPSFile(shippedPS1, "-Base", "https://127.0.0.1:9", "-InstallDir", badDir); err == nil || !strings.Contains(out, "UNC or device") {
				t.Fatalf("expected UNC/device refusal for %q, got err=%v out=%s", badDir, err, out)
			}
		}
	})
}

func buildStubMacOSTarGz(t *testing.T, version string, inject func(*tar.Writer)) []byte {
	t.Helper()
	tmp := t.TempDir()
	if inject == nil {
		bundlePath := makeStubMacBundle(t, filepath.Join(tmp, "apps"), version,
			"#!/bin/sh\necho mesh\n",
			"#!/bin/sh\nif [ \"$1\" = \"__version-plain\" ]; then echo \""+version+" impl:go\"; exit 0; fi\n",
		)
		tgz := filepath.Join(tmp, "a4sx-macos-arm64.tar.gz")
		if _, err := PackageMacOSTarGz(bundlePath, tgz, ""); err != nil {
			t.Fatalf("PackageMacOSTarGz: %v", err)
		}
		b, _ := os.ReadFile(tgz)
		return b
	}
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, f := range []struct {
		n, c string
		m    int64
	}{
		{DefaultMacAppDirName + "/Contents/Info.plist", "<plist/>", 0o644},
		{DefaultMacAppDirName + "/Contents/MacOS/a4sx", "#!/bin/sh\necho " + version + " impl:go\n", 0o755},
		{DefaultMacAppDirName + "/Contents/MacOS/" + DefaultMacExecutable, "#!/bin/sh\necho mesh\n", 0o755},
	} {
		_ = tw.WriteHeader(&tar.Header{Name: f.n, Mode: f.m, Size: int64(len(f.c)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.c))
	}
	inject(tw)
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func buildStubMacOSTarGzWithoutMesh(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, f := range []struct {
		n, c string
		m    int64
	}{
		{DefaultMacAppDirName + "/Contents/Info.plist", "<plist/>", 0o644},
		{DefaultMacAppDirName + "/Contents/MacOS/a4sx", "#!/bin/sh\necho " + version + " impl:go\n", 0o755},
	} {
		_ = tw.WriteHeader(&tar.Header{Name: f.n, Mode: f.m, Size: int64(len(f.c)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.c))
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func mustReplaceOnce(t *testing.T, src, old, replacement string) string {
	t.Helper()
	if n := strings.Count(src, old); n != 1 {
		t.Fatalf("expected anchor %q to appear once, found %d times", old, n)
	}
	return strings.Replace(src, old, replacement, 1)
}

func makeTestHarnessSH(t *testing.T, shippedSH string, fx *signedReleaseFixture) string {
	t.Helper()
	return makeTestHarnessSHWithArch(t, shippedSH, fx, "arm64", false)
}

func makeTestHarnessSHWithArch(t *testing.T, shippedSH string, fx *signedReleaseFixture, fakeArch string, rosetta bool) string {
	t.Helper()
	raw, err := os.ReadFile(shippedSH)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	// Strip root refusal only in temp test-harness copy so E2E subtests pass on root-run gate hosts.
	src = mustReplaceOnce(t, src,
		`[ "$(id -u)" -ne 0 ] || die "refusing to run as root." "Run this installer as your normal user account."`,
		`:`)
	// Bypass Darwin uname -s check and pin HOST_ARCH / Rosetta sysctl so all arch branches are tested deterministically.
	src = mustReplaceOnce(t, src, `[ "$(uname -s 2>/dev/null)" = "Darwin" ] || die "this installer is for macOS (arm64 / x86_64)."`, `:`)
	src = mustReplaceOnce(t, src, `HOST_ARCH=$(uname -m 2>/dev/null || printf unknown)`, `HOST_ARCH="`+fakeArch+`"`)
	rosettaVal := "0"
	if rosetta {
		rosettaVal = "1"
	}
	src = mustReplaceOnce(t, src,
		`$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null || printf 0)`,
		rosettaVal)
	// Allow loopback HTTP in test harness copy only.
	src = mustReplaceOnce(t, src,
		`  *) die "refusing non-HTTPS base URL: $BASE" "Only https:// URLs are accepted." ;;`,
		"  http://127.0.0.1:*|http://localhost:*|http://\\[::1\\]:*) ;;\n  *) die \"refusing non-HTTPS base URL: $BASE\" \"Only https:// URLs are accepted.\" ;;")
	src = mustReplaceOnce(t, src, `--proto '=https' --tlsv1.2`, `--proto '=https,http'`)
	if fx != nil {
		src = mustReplaceOnce(t, src, "write_pinned_keys\n", "write_pinned_keys\nKEY_LIST=\""+fx.keyID+"="+fx.pubPEMPath+"\"\n")
	}
	out := filepath.Join(t.TempDir(), "install-native-harness.sh")
	if err := os.WriteFile(out, []byte(src), 0o700); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestManualInstallMacOSScriptEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh end-to-end test runs on macOS/Linux (and in WSL)")
	}
	shippedSH := filepath.Join(repoRootForInstallTest(t), "ops", "native-install", "install-native.sh")
	const ver, urlPath = "0.59.195", "/cli/0.59.195/a4sx-macos-arm64.tar.gz"
	goodTgz := buildStubMacOSTarGz(t, ver, nil)

	runSHFile := func(scriptPath string, args ...string) (string, error) {
		cmd := exec.Command("/bin/sh", append([]string{scriptPath}, args...)...)
		cmd.Env = systemToolEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("shipped_refuse_root", func(t *testing.T) {
		// Verify the unmodified shipped install-native.sh refuses root (either real euid==0 or fake id shim returning 0).
		// Use non-routable loopback base https://127.0.0.1:9 so even a regressed root check can never hit the network.
		cmd := exec.Command("/bin/sh", shippedSH, "--base", "https://127.0.0.1:9")
		if os.Geteuid() == 0 {
			cmd.Env = systemToolEnv()
		} else {
			fakeBin := t.TempDir()
			if err := os.WriteFile(filepath.Join(fakeBin, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd.Env = systemToolEnv(fakeBin)
		}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "refusing to run as root") {
			t.Fatalf("expected root refusal from shipped install-native.sh, got err=%v out=%s", err, string(out))
		}
	})

	t.Run("refuse_data_driven_unreleased_macos", func(t *testing.T) {
		// When signed binaries.json has no macos-arm64 entry at all, refuse with platform download line.
		fx := makeSignedFixture(t, ver, "windows-x64", "/cli/0.59.195/a4sx-windows-x64.zip", []byte("winzip"))
		srv := fx.serve(t)
		defer srv.Close()
		harness := makeTestHarnessSH(t, shippedSH, fx)
		out, err := runSHFile(harness, "--base", srv.URL)
		const want = "a4sx: there's no signed a4sx download for macos-arm64 yet. Nothing was installed."
		if err == nil || strings.TrimSpace(out) != want {
			t.Fatalf("expected %q, got err=%v out=%q", want, err, out)
		}
	})

	t.Run("select_macos_arm64_and_rosetta", func(t *testing.T) {
		cases := []struct {
			name    string
			arch    string
			rosetta bool
		}{
			{"arm64", "arm64", false},
			{"aarch64", "aarch64", false},
			{"x86_64_under_rosetta", "x86_64", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fx := makeSignedFixtureMulti(t, ver, map[string][]byte{
					"macos-arm64": goodTgz,
					"macos-x64":   []byte("unused-x64"),
				})
				srv := fx.serve(t)
				defer srv.Close()
				harness := makeTestHarnessSHWithArch(t, shippedSH, fx, tc.arch, tc.rosetta)
				appDir, binDir := filepath.Join(t.TempDir(), "Applications"), filepath.Join(t.TempDir(), "bin")
				out, err := runSHFile(harness, "--base", srv.URL, "--app-dir", appDir, "--bin-dir", binDir)
				if err != nil {
					t.Fatalf("install-native.sh failed for %s: %v\n%s", tc.name, err, out)
				}
				paths := fx.recordedPaths()
				wantArt := "/cli/" + ver + "/a4sx-macos-arm64.tar.gz"
				sawArm64 := false
				for _, p := range paths {
					if p == wantArt {
						sawArm64 = true
					}
					if strings.HasSuffix(p, "macos-x64.tar.gz") {
						t.Fatalf("expected macos-arm64 selection for %s, but downloaded %s", tc.name, p)
					}
				}
				if !sawArm64 {
					t.Fatalf("expected download of %s, recorded paths: %v", wantArt, paths)
				}
				for _, rel := range []string{
					filepath.Join(DefaultMacAppDirName, "Contents", "Info.plist"),
					filepath.Join(DefaultMacAppDirName, "Contents", "MacOS", "a4sx"),
					filepath.Join(DefaultMacAppDirName, "Contents", "MacOS", DefaultMacExecutable),
				} {
					fi, err := os.Lstat(filepath.Join(appDir, rel))
					if err != nil || !fi.Mode().IsRegular() {
						t.Fatalf("expected regular file %s, err=%v mode=%v", rel, err, fi)
					}
				}
			})
		}
	})

	t.Run("select_macos_x64", func(t *testing.T) {
		for _, arch := range []string{"x86_64", "amd64"} {
			t.Run(arch, func(t *testing.T) {
				fx := makeSignedFixtureMulti(t, ver, map[string][]byte{
					"macos-arm64": []byte("unused-arm64"),
					"macos-x64":   goodTgz,
				})
				srv := fx.serve(t)
				defer srv.Close()
				harness := makeTestHarnessSHWithArch(t, shippedSH, fx, arch, false)
				appDir, binDir := filepath.Join(t.TempDir(), "Applications"), filepath.Join(t.TempDir(), "bin")
				out, err := runSHFile(harness, "--base", srv.URL, "--app-dir", appDir, "--bin-dir", binDir)
				if err != nil {
					t.Fatalf("install-native.sh macos-x64 failed for %s: %v\n%s", arch, err, out)
				}
				wantArt := "/cli/" + ver + "/a4sx-macos-x64.tar.gz"
				found := false
				for _, p := range fx.recordedPaths() {
					if p == wantArt {
						found = true
					}
					if strings.HasSuffix(p, "macos-arm64.tar.gz") {
						t.Fatalf("expected macos-x64 selection for %s, but downloaded %s", arch, p)
					}
				}
				if !found {
					t.Fatalf("expected download of %s, recorded paths: %v", wantArt, fx.recordedPaths())
				}
				meshPath := filepath.Join(appDir, DefaultMacAppDirName, "Contents", "MacOS", DefaultMacExecutable)
				fi, err := os.Lstat(meshPath)
				if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
					t.Fatalf("expected executable regular %s, err=%v fi=%v", DefaultMacExecutable, err, fi)
				}
			})
		}
	})

	t.Run("refuse_unsupported_arch", func(t *testing.T) {
		harness := makeTestHarnessSHWithArch(t, shippedSH, nil, "i386", false)
		out, err := runSHFile(harness, "--base", "https://127.0.0.1:9")
		if err == nil || !strings.Contains(out, "unsupported macOS architecture: i386") {
			t.Fatalf("expected unsupported architecture refusal, got err=%v out=%s", err, out)
		}
	})

	t.Run("refuse_missing_a4sx_mesh_preserves_existing_app", func(t *testing.T) {
		badTgz := buildStubMacOSTarGzWithoutMesh(t, ver)
		fx := makeSignedFixtureMulti(t, ver, map[string][]byte{
			"macos-arm64": badTgz,
		})
		srv := fx.serve(t)
		defer srv.Close()
		harness := makeTestHarnessSHWithArch(t, shippedSH, fx, "arm64", false)

		appDir := filepath.Join(t.TempDir(), "Applications")
		binDir := filepath.Join(t.TempDir(), "bin")
		existingBundle := makeStubMacBundle(t, appDir, "0.59.190",
			"#!/bin/sh\necho old-mesh\n",
			"#!/bin/sh\nif [ \"$1\" = \"__version-plain\" ]; then echo \"0.59.190 impl:go\"; exit 0; fi\n",
		)
		sentinelPath := filepath.Join(existingBundle, "Contents", "Resources", "existing-sentinel.txt")
		const sentinelContent = "must-remain-untouched"
		if err := os.WriteFile(sentinelPath, []byte(sentinelContent), 0o644); err != nil {
			t.Fatal(err)
		}

		out, err := runSHFile(harness, "--base", srv.URL, "--app-dir", appDir, "--bin-dir", binDir)
		if err == nil || !strings.Contains(out, "archive missing required bundle files") {
			t.Fatalf("expected missing required bundle files refusal, got err=%v out=%s", err, out)
		}
		got, err := os.ReadFile(sentinelPath)
		if err != nil || string(got) != sentinelContent {
			t.Fatalf("existing app bundle was modified after refusal: err=%v got=%q", err, string(got))
		}
	})

	t.Run("pass_signed_fixture_and_downgrade_policy", func(t *testing.T) {
		fx := makeSignedFixture(t, ver, "macos-arm64", urlPath, goodTgz)
		srv := fx.serve(t)
		defer srv.Close()
		harness := makeTestHarnessSH(t, shippedSH, fx)
		appDir, binDir := filepath.Join(t.TempDir(), "Applications"), filepath.Join(t.TempDir(), "bin")
		if out, err := runSHFile(harness, "--base", srv.URL, "--app-dir", appDir, "--bin-dir", binDir); err != nil {
			t.Fatalf("install-native.sh failed: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(appDir, DefaultMacAppDirName, "Contents", "Info.plist")); err != nil {
			t.Fatalf("missing Info.plist: %v", err)
		}
		lc := exec.Command(filepath.Join(binDir, "a4sx"), "__version-plain")
		lc.Env = systemToolEnv()
		if linkOut, err := lc.CombinedOutput(); err != nil || strings.TrimSpace(string(linkOut)) != ver+" impl:go" {
			t.Fatalf("symlink self-check failed: %v %q", err, string(linkOut))
		}
		// Downgrade to 0.59.194 must be refused without --allow-downgrade and allowed with --allow-downgrade.
		const oldVer, oldPath = "0.59.194", "/cli/0.59.194/a4sx-macos-arm64.tar.gz"
		oldTgz := buildStubMacOSTarGz(t, oldVer, nil)
		fxOld := makeSignedFixture(t, oldVer, "macos-arm64", oldPath, oldTgz)
		srvOld := fxOld.serve(t)
		defer srvOld.Close()
		harnessOld := makeTestHarnessSH(t, shippedSH, fxOld)
		if out, err := runSHFile(harnessOld, "--base", srvOld.URL, "--app-dir", appDir, "--bin-dir", binDir); err == nil || !strings.Contains(out, "refusing downgrade") {
			t.Fatalf("expected downgrade refusal, got err=%v out=%s", err, out)
		}
		if out, err := runSHFile(harnessOld, "--base", srvOld.URL, "--app-dir", appDir, "--bin-dir", binDir, "--allow-downgrade"); err != nil {
			t.Fatalf("expected --allow-downgrade to succeed: %v\n%s", err, out)
		}
	})

	refusals := []struct {
		name    string
		archive []byte
		mutate  func(*signedReleaseFixture)
		wantMsg string
	}{
		{"refuse_bad_release_sig", goodTgz, func(f *signedReleaseFixture) { f.relSig = []byte(strings.Repeat("A", len(f.relSig)-1) + "\n") }, "RS256 signature verification failed"},
		{"refuse_bad_binaries_sig", goodTgz, func(f *signedReleaseFixture) { f.binSig = []byte(strings.Repeat("B", len(f.binSig)-1) + "\n") }, "RS256 signature verification failed"},
		{"refuse_tampered_archive_sha", goodTgz, func(f *signedReleaseFixture) {
			b := append([]byte(nil), f.artBytes...)
			b[len(b)-1] ^= 0xff
			f.artBytes = b
		}, "SHA-256 mismatch"},
		{"refuse_tar_traversal", buildStubMacOSTarGz(t, ver, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "../evil", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte("pwn"))
		}), nil, "refused traversal"},
		{"refuse_tar_escaping_symlink", buildStubMacOSTarGz(t, ver, func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: DefaultMacAppDirName + "/Contents/escape", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "../../../etc/passwd"})
		}), nil, "refused symlink"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeSignedFixture(t, ver, "macos-arm64", urlPath, tc.archive)
			if tc.mutate != nil {
				tc.mutate(fx)
			}
			srv := fx.serve(t)
			defer srv.Close()
			harness := makeTestHarnessSH(t, shippedSH, fx)
			appDir, binDir := filepath.Join(t.TempDir(), "Applications"), filepath.Join(t.TempDir(), "bin")
			out, err := runSHFile(harness, "--base", srv.URL, "--app-dir", appDir, "--bin-dir", binDir)
			if err == nil || !strings.Contains(out, tc.wantMsg) {
				t.Fatalf("expected %q, got err=%v out=%s", tc.wantMsg, err, out)
			}
			if _, err := os.Stat(appDir); !os.IsNotExist(err) {
				t.Fatalf("appDir must not exist after %s", tc.name)
			}
		})
	}

	t.Run("refuse_non_https_urls", func(t *testing.T) {
		// On non-Darwin or root hosts use a copy that skips only uname/root so the shipped HTTPS check is exercised.
		script := shippedSH
		if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || os.Geteuid() == 0 {
			raw, _ := os.ReadFile(shippedSH)
			s := string(raw)
			if os.Geteuid() == 0 {
				s = mustReplaceOnce(t, s, `[ "$(id -u)" -ne 0 ] || die "refusing to run as root." "Run this installer as your normal user account."`, `:`)
			}
			if runtime.GOOS != "darwin" || (runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64") {
				s = mustReplaceOnce(t, s, `[ "$(uname -s 2>/dev/null)" = "Darwin" ] || die "this installer is for macOS (arm64 / x86_64)."`, `:`)
				s = mustReplaceOnce(t, s, `HOST_ARCH=$(uname -m 2>/dev/null || printf unknown)`, `HOST_ARCH="arm64"`)
			}
			script = filepath.Join(t.TempDir(), "shipped-https-check.sh")
			_ = os.WriteFile(script, []byte(s), 0o700)
		}
		for _, bad := range []string{"http://example.com", "http://127.0.0.1:9"} {
			if out, err := runSHFile(script, "--base", bad); err == nil || !strings.Contains(out, "non-HTTPS") {
				t.Fatalf("expected non-HTTPS refusal for %s, got err=%v out=%s", bad, err, out)
			}
		}
	})
}
