//go:build windows

package status

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

// DefaultInstallDir returns %LOCALAPPDATA%\Programs\a4sx\native, matching the native Windows installer.
func DefaultInstallDir() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		local = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(local, "Programs", "a4sx", "native"), nil
}

// isReparseOrSymlink fails closed: any stat/UTF16/GetFileAttributes error returns true.
func isReparseOrSymlink(path string) bool {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return true
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func isPrivateWindowsACL(path string) bool {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false
	}
	currentUserSID := tu.User.Sid.String()

	sd, err := windows.GetNamedSecurityInfo(
		path,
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

func isPrivateInstallDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(dir) {
		return false
	}
	return isPrivateWindowsACL(dir)
}

func isPrivateInstallFile(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(path) {
		return false
	}
	return isPrivateWindowsACL(path)
}

func isTrustedExecutableDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(dir) {
		return false
	}
	return isPrivateWindowsACL(dir)
}

func isTrustedMacApplicationsDir(dir string) bool {
	return isTrustedExecutableDir(dir)
}

func isTrustedExecutableFile(path, goos string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlinkFn(path) {
		return false
	}
	return isPrivateWindowsACL(path)
}

func isBuiltinLocalAdminSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	return strings.HasPrefix(s, "S-1-5-21-") && strings.HasSuffix(s, "-500")
}

// isTrustedWindowsOwner reports whether principalSID is SYSTEM (SY / S-1-5-18),
// Builtin Administrators (BA / S-1-5-32-544), or the current user (treating SDDL
// alias "LA" as matching currentUserSID ONLY when currentUserSID is S-1-5-21-...-500).
func isTrustedWindowsOwner(principalSID, currentUserSID string) bool {
	got := strings.ToUpper(strings.TrimSpace(principalSID))
	want := strings.ToUpper(strings.TrimSpace(currentUserSID))
	switch got {
	case "SY", "S-1-5-18", "BA", "S-1-5-32-544", trustedInstallerSID:
		return true
	case "LA":
		return isBuiltinLocalAdminSID(want)
	default:
		return want != "" && got == want
	}
}

// sddlGrantsNonOwnerWrite returns true (fail-closed) if the SDDL has a missing, empty,
// or null DACL (D:NO_ACCESS_CONTROL), or if any non-Deny ACE grants write, delete,
// WRITE_DAC, WRITE_OWNER, FILE_DELETE_CHILD, or generic write/all rights to any trustee
// outside {currentUserSID, SY (S-1-5-18), BA (S-1-5-32-544)}.
// Note: ConvertSecurityDescriptorToStringSecurityDescriptor (called by sd.String()) abbreviates
// S-1-5-21-<machine>-500 to "LA", so "LA" is matched against currentUserSID ONLY when
// currentUserSID is S-1-5-21-...-500 (never blindly allowed for non--500 users).
func sddlGrantsNonOwnerWrite(sddl, currentUserSID string) bool {
	dIdx := strings.Index(sddl, "D:")
	if dIdx < 0 {
		return true
	}
	dacl := sddl[dIdx+2:]
	if sIdx := strings.Index(dacl, "S:"); sIdx >= 0 {
		dacl = dacl[:sIdx]
	}
	if dacl == "" || strings.HasPrefix(strings.ToUpper(dacl), "NO_ACCESS_CONTROL") {
		return true
	}
	wantOwner := strings.ToUpper(strings.TrimSpace(currentUserSID))
	aceCount := 0
	for {
		open := strings.IndexByte(dacl, '(')
		if open < 0 {
			break
		}
		depth := 0
		closeIdx := -1
		for i := open; i < len(dacl); i++ {
			switch dacl[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					closeIdx = i
				}
			}
			if closeIdx >= 0 {
				break
			}
		}
		if closeIdx < 0 {
			return true
		}
		ace := dacl[open+1 : closeIdx]
		dacl = dacl[closeIdx+1:]
		aceCount++
		parts := strings.Split(ace, ";")
		if len(parts) < 6 {
			return true
		}
		aceType := strings.ToUpper(strings.TrimSpace(parts[0]))
		if aceType == "D" || aceType == "OD" || aceType == "XD" {
			continue
		}
		if !sddlRightsIncludeWrite(parts[2]) {
			continue
		}
		trustee := strings.ToUpper(strings.TrimSpace(parts[5]))
		// CREATOR OWNER, inherit-only: grants nothing on this object, only to whoever may create something below it.
		if (trustee == "CO" || trustee == "S-1-3-0") && sddlFlagsHave(parts[1], "IO") {
			continue
		}
		if !isTrustedWindowsOwner(trustee, wantOwner) {
			return true
		}
	}
	return aceCount == 0
}

// trustedInstallerSID is NT SERVICE\TrustedInstaller, the owner of C:\Program Files. Only Windows itself runs as it.
const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// sddlFlagsHave reports whether the two-letter ACE flags hold flag.
func sddlFlagsHave(flags, flag string) bool {
	f := strings.ToUpper(strings.TrimSpace(flags))
	for i := 0; i+1 < len(f); i += 2 {
		if f[i:i+2] == flag {
			return true
		}
	}
	return false
}

func sddlRightsIncludeWrite(rights string) bool {
	r := strings.ToUpper(strings.TrimSpace(rights))
	if r == "" {
		return false
	}
	if strings.HasPrefix(r, "0X") {
		v, err := strconv.ParseUint(r[2:], 16, 32)
		if err != nil {
			return true
		}
		const fileDeleteChild = 0x00000040
		const writeMask = uint64(windows.GENERIC_ALL | windows.GENERIC_WRITE |
			windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
			windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
			fileDeleteChild | windows.DELETE |
			windows.WRITE_DAC | windows.WRITE_OWNER)
		return v&writeMask != 0
	}
	if len(r)%2 != 0 {
		return true
	}
	for i := 0; i+1 < len(r); i += 2 {
		switch r[i : i+2] {
		case "GR", "GX", "FR", "FX", "RC":
		default:
			return true
		}
	}
	return false
}
