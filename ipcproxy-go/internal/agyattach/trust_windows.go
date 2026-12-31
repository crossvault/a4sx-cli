//go:build windows

package agyattach

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wtdUINone            = 2
	wtdRevokeNone        = 0
	wtdRevokeWholeChain  = 1
	wtdChoiceFile        = 1
	wtdStateActionVerify = 1
	wtdStateActionClose  = 2
	wtdRevCheckNone      = 0x00000010
	// WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080 (0x40 is WTD_REVOCATION_CHECK_CHAIN).
	wtdRevCheckChainExcl  = 0x00000080
	wtdCacheOnlyRetrieval = 0x00001000

	certERevoked            uint32 = 0x800B010C
	certERevocationFailure  uint32 = 0x800B010E
	cryptENoRevocationCheck uint32 = 0x80092012
	cryptERevocationOffline uint32 = 0x80092013
)

var (
	modWintrust                        = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust                 = modWintrust.NewProc("WinVerifyTrust")
	procWTHelperProvDataFromStateData  = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain   = modWintrust.NewProc("WTHelperGetProvCertFromChain")

	// WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
	actionGenericVerifyV2 = windows.GUID{
		Data1: 0x00AAC56B, Data2: 0xCD44, Data3: 0x11D0,
		Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
	}

	// Test seams for verifyHandleAuthenticode failure-class coverage (production defaults below).
	wvtRunFn          = runWinVerifyTrust
	wvtCloseFn        = closeWinTrustState
	wvtExtractChainFn = extractAndCheckCertChain
)

type winTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          windows.Handle
	pgKnownSubject *windows.GUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

type cryptProviderCert struct {
	cbStruct uint32
	pCert    *windows.CertContext
}

// windowsLanguageServerCandidates lists the allowlisted Windows language_server basenames
// (matching agyplugin's Windows host allowlist) in resolution preference order.
var windowsLanguageServerCandidates = []string{
	"language_server.exe",
	"language_server_windows_x64.exe",
	"language_server_windows_arm64.exe",
}

// DefaultBinaryPath returns the default Windows Antigravity language_server binary path
// inside %LOCALAPPDATA%\Programs\Antigravity\resources\bin, probing the allowlisted
// candidate basenames and falling back to language_server.exe when none exist yet.
func DefaultBinaryPath() string {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return ""
	}
	return defaultBinaryPathInRoot(filepath.Join(localAppData, "Programs", "Antigravity"))
}

func defaultBinaryPathInRoot(installRoot string) string {
	if installRoot == "" {
		return ""
	}
	binDir := filepath.Join(installRoot, "resources", "bin")
	for _, name := range windowsLanguageServerCandidates {
		p := filepath.Join(binDir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return filepath.Join(binDir, windowsLanguageServerCandidates[0])
}

// Verify opens path with FILE_SHARE_READ only (no write/delete sharing), confirms canonical
// containment inside %LOCALAPPDATA%\Programs\Antigravity (or v.InstallRoot), runs WinVerifyTrust
// on the open handle verifying CN=Google LLC / O=Google LLC and an allowed issuing CA, and returns
// TrustResult holding the open handle until the caller invokes Close().
func (v *Verifier) Verify(path string) (*TrustResult, error) {
	if path == "" {
		return nil, ErrOutsideInstallRoot
	}
	if isWrapperExt(path) {
		return nil, ErrWrapperForbidden
	}
	root, err := v.canonicalInstallRoot()
	if err != nil {
		return nil, err
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOutsideInstallRoot, err)
	}
	// Share mode MUST be FILE_SHARE_READ ONLY (no FILE_SHARE_WRITE, no FILE_SHARE_DELETE) to prevent TOCTOU swap.
	h, err := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedBinary, err)
	}
	keepOpen := false
	defer func() {
		if !keepOpen {
			_ = windows.CloseHandle(h)
		}
	}()

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil || fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return nil, ErrUntrustedBinary
	}
	canonicalPath, err := finalPathFromHandle(h)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOutsideInstallRoot, err)
	}
	if isWrapperExt(canonicalPath) {
		return nil, ErrWrapperForbidden
	}
	if !pathWithinRootCaseInsensitive(canonicalPath, root) {
		return nil, fmt.Errorf("%w: %s", ErrOutsideInstallRoot, canonicalPath)
	}

	revOffline, signerSubj, issuerCN, err := verifyHandleAuthenticode(h, canonicalPath, v.allowedCAs())
	if err != nil {
		return nil, err
	}
	ident := FileIdentity{
		Volume: fi.VolumeSerialNumber, IndexHigh: fi.FileIndexHigh, IndexLow: fi.FileIndexLow,
		SizeHigh: fi.FileSizeHigh, SizeLow: fi.FileSizeLow,
		MtimeNano: (int64(fi.LastWriteTime.HighDateTime) << 32) | int64(fi.LastWriteTime.LowDateTime),
	}
	keepOpen = true
	return &TrustResult{
		Path: canonicalPath, Handle: os.NewFile(uintptr(h), canonicalPath),
		Identity: ident, RevocationOffline: revOffline, SignerSubject: signerSubj, IssuerCN: issuerCN,
	}, nil
}

func (v *Verifier) canonicalInstallRoot() (string, error) {
	root := ""
	if v != nil {
		root = v.InstallRoot
	}
	if root == "" {
		localAppData := os.Getenv("LOCALAPPDATA")
		if localAppData == "" {
			return "", ErrInstallRootUnset
		}
		root = filepath.Join(localAppData, "Programs", "Antigravity")
	}
	p16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", ErrOutsideInstallRoot
	}
	h, err := windows.CreateFile(p16, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOutsideInstallRoot, err)
	}
	defer windows.CloseHandle(h)
	return finalPathFromHandle(h)
}

func finalPathFromHandle(h windows.Handle) (string, error) {
	const volumeNameDOS = 0x0
	buf := make([]uint16, 4096)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameDOS)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		if n, err = windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameDOS); err != nil {
			return "", err
		}
	}
	return stripWinExtendedPrefix(windows.UTF16ToString(buf[:n])), nil
}

func stripWinExtendedPrefix(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + p[len(`\\?\UNC\`):]
	}
	return strings.TrimPrefix(p, `\\?\`)
}

func pathWithinRootCaseInsensitive(target, root string) bool {
	tLow := strings.ToLower(filepath.Clean(target))
	rLow := strings.ToLower(filepath.Clean(root))
	rel, err := filepath.Rel(rLow, tLow)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	prefix := rLow
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(tLow, prefix)
}

func verifyHandleAuthenticode(h windows.Handle, canonicalPath string, allowedCAs []string) (bool, string, string, error) {
	pathPtr, err := windows.UTF16PtrFromString(canonicalPath)
	if err != nil {
		return false, "", "", ErrUntrustedBinary
	}
	status, stateData := wvtRunFn(h, pathPtr, wtdRevokeWholeChain, wtdRevCheckChainExcl)
	if status == 0 {
		defer wvtCloseFn(stateData)
		subj, iss, cerr := wvtExtractChainFn(stateData, allowedCAs)
		return false, subj, iss, cerr
	}
	wvtCloseFn(stateData)

	if status == certERevoked {
		return false, "", "", ErrRevoked
	}
	if !isRevocationOfflineCode(status) {
		return false, "", "", fmt.Errorf("%w: %s", ErrUntrustedBinary, fmt.Sprintf(UntrustedSignatureWindowsFmt, status))
	}
	// Fail-open ONLY when revocation status is offline/unknown while chain + validity + Google LLC + CA pass (§41.J.2 Q1).
	status2, stateData2 := wvtRunFn(h, pathPtr, wtdRevokeNone, wtdRevCheckNone|wtdCacheOnlyRetrieval)
	defer wvtCloseFn(stateData2)
	if status2 != 0 {
		return false, "", "", fmt.Errorf("%w (offline=0x%08x)", ErrUntrustedBinary, status2)
	}
	subj, iss, cerr := wvtExtractChainFn(stateData2, allowedCAs)
	if cerr != nil {
		return false, "", "", cerr
	}
	return true, subj, iss, nil
}

func isRevocationOfflineCode(status uint32) bool {
	return status == certERevocationFailure || status == cryptENoRevocationCheck || status == cryptERevocationOffline
}

func runWinVerifyTrust(h windows.Handle, pathPtr *uint16, revChecks, provFlags uint32) (uint32, windows.Handle) {
	fileInfo := winTrustFileInfo{cbStruct: uint32(unsafe.Sizeof(winTrustFileInfo{})), pcwszFilePath: pathPtr, hFile: h}
	wtd := winTrustData{
		cbStruct: uint32(unsafe.Sizeof(winTrustData{})), dwUIChoice: wtdUINone, fdwRevocationChecks: revChecks,
		dwUnionChoice: wtdChoiceFile, pFile: &fileInfo, dwStateAction: wtdStateActionVerify, dwProvFlags: provFlags,
	}
	guid := actionGenericVerifyV2
	r1, _, _ := procWinVerifyTrust.Call(^uintptr(0), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&wtd)))
	return uint32(r1), wtd.hWVTStateData
}

func closeWinTrustState(stateData windows.Handle) {
	if stateData == 0 {
		return
	}
	wtd := winTrustData{
		cbStruct: uint32(unsafe.Sizeof(winTrustData{})), dwUIChoice: wtdUINone,
		dwUnionChoice: wtdChoiceFile, dwStateAction: wtdStateActionClose, hWVTStateData: stateData,
	}
	guid := actionGenericVerifyV2
	_, _, _ = procWinVerifyTrust.Call(^uintptr(0), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&wtd)))
}

func extractAndCheckCertChain(stateData windows.Handle, allowedCAs []string) (string, string, error) {
	if stateData == 0 {
		return "", "", ErrUntrustedBinary
	}
	provData, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(stateData))
	if provData == 0 {
		return "", "", ErrUntrustedBinary
	}
	signer, _, _ := procWTHelperGetProvSignerFromChain.Call(provData, 0, 0, 0)
	if signer == 0 {
		return "", "", ErrUntrustedBinary
	}
	leafCert, err := parseChainCert(signer, 0)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrUntrustedBinary, err)
	}
	issuerCert, err := parseChainCert(signer, 1)
	if err != nil {
		return "", "", fmt.Errorf("%w: no issuer", ErrWrongIssuerCA)
	}
	return checkCertChain(leafCert, issuerCert, allowedCAs)
}

func checkCertChain(leafCert, issuerCert *x509.Certificate, allowedCAs []string) (string, string, error) {
	if leafCert == nil {
		return "", "", ErrUntrustedBinary
	}
	hasOrg := false
	for _, o := range leafCert.Subject.Organization {
		if o == ExpectedSignerO {
			hasOrg = true
			break
		}
	}
	if leafCert.Subject.CommonName != ExpectedSignerCN || !hasOrg {
		return "", "", fmt.Errorf("%w: %s", ErrWrongSigner, leafCert.Subject.String())
	}
	if issuerCert == nil {
		return "", "", fmt.Errorf("%w: no issuer", ErrWrongIssuerCA)
	}
	issuerCN := issuerCert.Subject.CommonName
	if issuerCN == "" || issuerCN != leafCert.Issuer.CommonName || !isAllowedCA(issuerCN, allowedCAs) {
		return "", "", fmt.Errorf("%w: %q", ErrWrongIssuerCA, issuerCN)
	}
	return leafCert.Subject.String(), issuerCN, nil
}

func parseChainCert(signer uintptr, idx uint32) (*x509.Certificate, error) {
	ptr, _, _ := procWTHelperGetProvCertFromChain.Call(signer, uintptr(idx))
	if ptr == 0 {
		return nil, fmt.Errorf("cert %d absent", idx)
	}
	// ptr points into unmanaged WinVerifyTrust memory (not Go heap), valid until WTD_STATEACTION_CLOSE.
	pc := *(**cryptProviderCert)(unsafe.Pointer(&ptr))
	if pc == nil || pc.pCert == nil || pc.pCert.EncodedCert == nil || pc.pCert.Length == 0 {
		return nil, fmt.Errorf("cert %d empty", idx)
	}
	der := make([]byte, pc.pCert.Length)
	copy(der, unsafe.Slice(pc.pCert.EncodedCert, pc.pCert.Length))
	return x509.ParseCertificate(der)
}
