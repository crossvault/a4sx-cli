//go:build windows

package status

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func isPrivateWindowsHandleACL(h windows.Handle) bool {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false
	}
	currentUserSID := tu.User.Sid.String()

	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	if !isTrustedWindowsOwner(owner.String(), currentUserSID) {
		return false
	}
	return !sddlGrantsNonOwnerWrite(sd.String(), currentUserSID)
}

// verifyBundledSiblingFile opens path without following reparse points/symlinks
// (FILE_FLAG_OPEN_REPARSE_POINT), verifies attributes, regular-file type, and Windows
// owner/DACL on that exact open handle, and streams SHA-256 directly from the same handle.
func verifyBundledSiblingFile(path, goos, expectedHex string) (bundledFileStamp, error) {
	if hasControlRune(path) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || !filepath.IsAbs(clean) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if goos == "windows" && !strings.EqualFold(filepath.Ext(clean), ".exe") {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	lfi, err := os.Lstat(clean)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(clean) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if !isTrustedExecutableDir(filepath.Dir(clean)) {
		return bundledFileStamp{}, errBundledFileUntrusted
	}

	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	// Transfer handle ownership to os.File so Close() always releases it cleanly.
	f := os.NewFile(uintptr(h), clean)
	defer func() { _ = f.Close() }()

	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if bhfi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if !isPrivateWindowsHandleACL(h) {
		return bundledFileStamp{}, errBundledFileUntrusted
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	if !hashAndCompareReader(f, expectedHex) {
		return bundledFileStamp{}, errBundledFileMismatch
	}
	return bundledFileStamp{
		path:    clean,
		size:    fi.Size(),
		modTime: fi.ModTime(),
		sha256:  strings.TrimSpace(expectedHex),
	}, nil
}
