//go:build windows

package agyattach

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsPathContainmentBoundary(t *testing.T) {
	root := `C:\Users\alice\AppData\Local\Programs\Antigravity`
	if !pathWithinRootCaseInsensitive(`c:\users\alice\appdata\local\programs\antigravity\resources\bin\language_server.exe`, root) {
		t.Fatal("expected valid case-insensitive subpath to match")
	}
	for _, bad := range []string{
		`C:\Users\alice\AppData\Local\Programs\AntigravityEvil\resources\bin\language_server.exe`,
		`C:\Users\alice\AppData\Local\Programs\Antigravity`,
		`C:\Program Files\Antigravity\resources\bin\language_server.exe`,
		`D:\Users\alice\AppData\Local\Programs\Antigravity\language_server.exe`,
	} {
		if pathWithinRootCaseInsensitive(bad, root) {
			t.Errorf("expected %q to be outside %q", bad, root)
		}
	}
}

func TestWindowsRealAntigravityBinaryAndShareLock(t *testing.T) {
	bin := DefaultBinaryPath()
	if bin == "" {
		t.Skip("LOCALAPPDATA unset")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("Antigravity binary not installed at %s", bin)
	}

	v := &Verifier{}
	tr, err := v.Verify(bin)
	if err != nil {
		t.Fatalf("Verify(%s) failed: %v", bin, err)
	}
	defer tr.Close()

	if !strings.Contains(tr.SignerSubject, ExpectedSignerCN) {
		t.Fatalf("SignerSubject %q missing %q", tr.SignerSubject, ExpectedSignerCN)
	}
	if tr.IssuerCN != AllowedIssuingCAs[0] {
		t.Fatalf("IssuerCN = %q, want %q", tr.IssuerCN, AllowedIssuingCAs[0])
	}
	if tr.Handle == nil {
		t.Fatal("expected held Handle to be non-nil")
	}

	// While tr.Handle is held (FILE_SHARE_READ only), a writer MUST fail with a sharing violation!
	p16, err := windows.UTF16PtrFromString(tr.Path)
	if err != nil {
		t.Fatal(err)
	}
	wh, werr := windows.CreateFile(
		p16,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if werr == nil {
		_ = windows.CloseHandle(wh)
		t.Fatal("expected writer open to fail with sharing violation while TrustResult handle is held")
	}
	if !errors.Is(werr, windows.ERROR_SHARING_VIOLATION) && !errors.Is(werr, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("expected sharing violation, got %v", werr)
	}

	// While still holding the handle, ProbeVersionGate MUST succeed on the real binary!
	if err := ProbeVersionGate(context.Background(), tr.Path); err != nil {
		t.Fatalf("ProbeVersionGate on real language_server.exe failed: %v", err)
	}

	// Pinning a different CA list MUST fail closed with ErrWrongIssuerCA!
	vBadCA := &Verifier{AllowedCAs: []string{"Some Other CA"}}
	if tr2, err := vBadCA.Verify(bin); !errors.Is(err, ErrWrongIssuerCA) {
		tr2.Close()
		t.Fatalf("wrong CA allow-list err = %v, want ErrWrongIssuerCA", err)
	}
}

func TestWindowsNegativeTrustCases(t *testing.T) {
	fakeRoot := filepath.Join(t.TempDir(), "Antigravity")
	binDir := filepath.Join(fakeRoot, "resources", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{InstallRoot: fakeRoot}

	// 1. .bat / .cmd wrapper rejected immediately
	batPath := filepath.Join(binDir, "language_server.bat")
	if err := os.WriteFile(batPath, []byte("@echo off\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tr, err := v.Verify(batPath); !errors.Is(err, ErrWrapperForbidden) {
		tr.Close()
		t.Fatalf(".bat err = %v, want ErrWrapperForbidden", err)
	}

	// 2. Unsigned dummy .exe inside fake root fails closed
	unsignedExe := filepath.Join(binDir, "unsigned.exe")
	if err := os.WriteFile(unsignedExe, []byte("MZnot-a-signed-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tr, err := v.Verify(unsignedExe); !errors.Is(err, ErrUntrustedBinary) {
		tr.Close()
		t.Fatalf("unsigned exe err = %v, want ErrUntrustedBinary", err)
	}

	// 3. Real Microsoft-signed Windows system binary outside root -> ErrOutsideInstallRoot
	sysExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	if _, err := os.Stat(sysExe); err != nil {
		sysExe = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	}
	if _, err := os.Stat(sysExe); err == nil {
		if tr, err := v.Verify(sysExe); !errors.Is(err, ErrOutsideInstallRoot) {
			tr.Close()
			t.Fatalf("system exe outside root err = %v, want ErrOutsideInstallRoot", err)
		}

		// 4. Same signed Microsoft binary copied INSIDE fake root -> fails closed (wrong signer or catalog-only untrusted)
		copiedExe := filepath.Join(binDir, "ms_signed.exe")
		if err := copyFile(sysExe, copiedExe); err != nil {
			t.Fatal(err)
		}
		if tr, err := v.Verify(copiedExe); err == nil {
			tr.Close()
			t.Fatal("expected Microsoft-signed binary inside fake root to fail closed")
		} else if !errors.Is(err, ErrWrongSigner) && !errors.Is(err, ErrUntrustedBinary) {
			t.Fatalf("unexpected error for Microsoft binary inside fake root: %v", err)
		}
	}

	// 5. Directory junction inside fake root pointing outside -> ErrOutsideInstallRoot (works without admin!)
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.exe")
	if err := os.WriteFile(outsideFile, []byte("MZoutside"), 0o600); err != nil {
		t.Fatal(err)
	}
	juncDir := filepath.Join(fakeRoot, "junc")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", juncDir, outsideDir).CombinedOutput(); err == nil {
		if tr, err := v.Verify(filepath.Join(juncDir, "outside.exe")); !errors.Is(err, ErrOutsideInstallRoot) {
			tr.Close()
			t.Fatalf("junction outside root err = %v, want ErrOutsideInstallRoot", err)
		}
	} else {
		t.Logf("mklink /J skipped: %v (%s)", err, out)
	}

	// 6. Sibling directory prefix trap (AntigravityEvil vs Antigravity) -> ErrOutsideInstallRoot
	siblingDir := fakeRoot + "Evil"
	if err := os.MkdirAll(siblingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	siblingExe := filepath.Join(siblingDir, "language_server.exe")
	if err := os.WriteFile(siblingExe, []byte("MZevil"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tr, err := v.Verify(siblingExe); !errors.Is(err, ErrOutsideInstallRoot) {
		tr.Close()
		t.Fatalf("sibling dir trap err = %v, want ErrOutsideInstallRoot", err)
	}
}

func TestWindowsRevocationFailureSplitCodes(t *testing.T) {
	if wtdRevCheckChainExcl != 0x00000080 {
		t.Fatalf("wtdRevCheckChainExcl = 0x%x, want 0x80 (WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT)", wtdRevCheckChainExcl)
	}
	if isRevocationOfflineCode(certERevoked) {
		t.Fatal("CERT_E_REVOKED must NEVER be treated as offline revocation")
	}
	for _, code := range []uint32{certERevocationFailure, cryptENoRevocationCheck, cryptERevocationOffline} {
		if !isRevocationOfflineCode(code) {
			t.Errorf("code 0x%08x should be treated as revocation offline/unknown", code)
		}
	}
	if isRevocationOfflineCode(0x800B0100) { // TRUST_E_NOSIGNATURE
		t.Fatal("TRUST_E_NOSIGNATURE must NOT be treated as offline revocation")
	}
}

func makeTestCertPair(t *testing.T, leafCN, leafO, issuerCN string) (*x509.Certificate, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: issuerCN, Organization: []string{"Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: leafCN, Organization: []string{leafO}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return leafCert, caCert
}

func TestVerifyHandleAuthenticodeAllFailureClasses(t *testing.T) {
	origRun, origClose, origExtract := wvtRunFn, wvtCloseFn, wvtExtractChainFn
	t.Cleanup(func() {
		wvtRunFn, wvtCloseFn, wvtExtractChainFn = origRun, origClose, origExtract
	})
	wvtCloseFn = func(windows.Handle) {}

	defaultCA := AllowedIssuingCAs[0]
	goodLeaf, goodCA := makeTestCertPair(t, ExpectedSignerCN, ExpectedSignerO, defaultCA)
	wrongSignerLeaf, _ := makeTestCertPair(t, "Contoso Corp", "Contoso Corp", defaultCA)
	wrongCALeaf, wrongCA := makeTestCertPair(t, ExpectedSignerCN, ExpectedSignerO, "Evil Untrusted CA")

	// 1. Revoked -> ErrRevoked, MUST NOT attempt offline second pass.
	calls := 0
	wvtRunFn = func(_ windows.Handle, _ *uint16, revChecks, provFlags uint32) (uint32, windows.Handle) {
		calls++
		if calls == 1 && provFlags != wtdRevCheckChainExcl {
			t.Errorf("first pass provFlags = 0x%x, want 0x%x", provFlags, wtdRevCheckChainExcl)
		}
		return certERevoked, 0
	}
	wvtExtractChainFn = func(windows.Handle, []string) (string, string, error) {
		t.Fatal("extract must not run on revoked status")
		return "", "", nil
	}
	if _, _, _, err := verifyHandleAuthenticode(0, `C:\Antigravity\language_server.exe`, AllowedIssuingCAs); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked err = %v, want ErrRevoked", err)
	}
	if calls != 1 {
		t.Fatalf("revoked must not run second pass; calls=%d", calls)
	}

	// 2. Offline revocation -> second pass with cache-only flag + valid Google/DigiCert chain -> offline=true.
	calls = 0
	wvtRunFn = func(_ windows.Handle, _ *uint16, revChecks, provFlags uint32) (uint32, windows.Handle) {
		calls++
		if calls == 1 {
			return cryptERevocationOffline, 1
		}
		if revChecks != wtdRevokeNone || provFlags != (wtdRevCheckNone|wtdCacheOnlyRetrieval) {
			t.Errorf("second pass flags = (%d, 0x%x), want (%d, 0x%x)", revChecks, provFlags, wtdRevokeNone, wtdRevCheckNone|wtdCacheOnlyRetrieval)
		}
		return 0, 2
	}
	wvtExtractChainFn = func(_ windows.Handle, cas []string) (string, string, error) {
		return checkCertChain(goodLeaf, goodCA, cas)
	}
	off, subj, iss, err := verifyHandleAuthenticode(0, `C:\Antigravity\language_server.exe`, AllowedIssuingCAs)
	if err != nil || !off || !strings.Contains(subj, ExpectedSignerCN) || iss != defaultCA || calls != 2 {
		t.Fatalf("offline valid pass = (off=%v subj=%q iss=%q err=%v calls=%d)", off, subj, iss, err, calls)
	}

	// 3. Offline revocation + wrong signer -> strictly ErrWrongSigner.
	calls = 0
	wvtExtractChainFn = func(_ windows.Handle, cas []string) (string, string, error) {
		return checkCertChain(wrongSignerLeaf, goodCA, cas)
	}
	if _, _, _, err := verifyHandleAuthenticode(0, `C:\Antigravity\language_server.exe`, AllowedIssuingCAs); !errors.Is(err, ErrWrongSigner) {
		t.Fatalf("offline wrong signer err = %v, want ErrWrongSigner", err)
	}

	// 4. Offline revocation + wrong CA -> strictly ErrWrongIssuerCA.
	calls = 0
	wvtExtractChainFn = func(_ windows.Handle, cas []string) (string, string, error) {
		return checkCertChain(wrongCALeaf, wrongCA, cas)
	}
	if _, _, _, err := verifyHandleAuthenticode(0, `C:\Antigravity\language_server.exe`, AllowedIssuingCAs); !errors.Is(err, ErrWrongIssuerCA) {
		t.Fatalf("offline wrong CA err = %v, want ErrWrongIssuerCA", err)
	}

	// 5. Online valid WVT + wrong signer -> strictly ErrWrongSigner.
	wvtRunFn = func(windows.Handle, *uint16, uint32, uint32) (uint32, windows.Handle) { return 0, 3 }
	wvtExtractChainFn = func(_ windows.Handle, cas []string) (string, string, error) {
		return checkCertChain(wrongSignerLeaf, goodCA, cas)
	}
	if _, _, _, err := verifyHandleAuthenticode(0, `C:\Antigravity\language_server.exe`, AllowedIssuingCAs); !errors.Is(err, ErrWrongSigner) {
		t.Fatalf("online wrong signer err = %v, want ErrWrongSigner", err)
	}

	// 6. Online valid WVT + Google signer + wrong CA -> strictly ErrWrongIssuerCA.
	wvtExtractChainFn = func(_ windows.Handle, cas []string) (string, string, error) {
		return checkCertChain(wrongCALeaf, wrongCA, cas)
	}
	if _, _, _, err := verifyHandleAuthenticode(0, `C:\Antigravity\language_server.exe`, AllowedIssuingCAs); !errors.Is(err, ErrWrongIssuerCA) {
		t.Fatalf("online wrong CA err = %v, want ErrWrongIssuerCA", err)
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func TestWindowsDefaultBinaryPathCandidates(t *testing.T) {
	// 1. No candidate files present -> falls back to language_server.exe.
	emptyRoot := filepath.Join(t.TempDir(), "Antigravity")
	wantFallback := filepath.Join(emptyRoot, "resources", "bin", "language_server.exe")
	if got := defaultBinaryPathInRoot(emptyRoot); got != wantFallback {
		t.Fatalf("empty root: got %q, want %q", got, wantFallback)
	}

	// 2. Only language_server_windows_x64.exe present -> resolves to x64 binary.
	x64Root := filepath.Join(t.TempDir(), "Antigravity")
	x64BinDir := filepath.Join(x64Root, "resources", "bin")
	if err := os.MkdirAll(x64BinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	x64Bin := filepath.Join(x64BinDir, "language_server_windows_x64.exe")
	if err := os.WriteFile(x64Bin, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultBinaryPathInRoot(x64Root); got != x64Bin {
		t.Fatalf("x64 candidate: got %q, want %q", got, x64Bin)
	}

	// 3. Only language_server_windows_arm64.exe present -> resolves to arm64 binary.
	armRoot := filepath.Join(t.TempDir(), "Antigravity")
	armBinDir := filepath.Join(armRoot, "resources", "bin")
	if err := os.MkdirAll(armBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	armBin := filepath.Join(armBinDir, "language_server_windows_arm64.exe")
	if err := os.WriteFile(armBin, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultBinaryPathInRoot(armRoot); got != armBin {
		t.Fatalf("arm64 candidate: got %q, want %q", got, armBin)
	}

	// 4. Directory named language_server.exe is skipped in favor of real x64 file.
	dirSkipRoot := filepath.Join(t.TempDir(), "Antigravity")
	dirSkipBinDir := filepath.Join(dirSkipRoot, "resources", "bin")
	if err := os.MkdirAll(filepath.Join(dirSkipBinDir, "language_server.exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirSkipX64 := filepath.Join(dirSkipBinDir, "language_server_windows_x64.exe")
	if err := os.WriteFile(dirSkipX64, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultBinaryPathInRoot(dirSkipRoot); got != dirSkipX64 {
		t.Fatalf("skip dir candidate: got %q, want %q", got, dirSkipX64)
	}

	// 5. DefaultBinaryPath honors LOCALAPPDATA and resolves x64 candidate.
	localApp := t.TempDir()
	laBinDir := filepath.Join(localApp, "Programs", "Antigravity", "resources", "bin")
	if err := os.MkdirAll(laBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	laX64 := filepath.Join(laBinDir, "language_server_windows_x64.exe")
	if err := os.WriteFile(laX64, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", localApp)
	if got := DefaultBinaryPath(); got != laX64 {
		t.Fatalf("DefaultBinaryPath(): got %q, want %q", got, laX64)
	}
}
