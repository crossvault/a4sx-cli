//go:build windows

package harness

// Windows AF_UNIX socket path checks: enforce sun_path length <= pf.SockPathMax (107), verify parent directories
// have no symlinks, junctions, or reparse points and safe/owner-only DACLs, and verify the endpoint itself via
// pf.IsOwnedPrivateUnixSocket. Fails closed on any error.

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// sidTrustedInstaller is NT SERVICE\TrustedInstaller, which owns Windows OS-managed top-level directories.
const sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// winBroadSIDs are well-known non-private principals that must never hold write rights on any ancestor directory
// leading to a private socket: Everyone, Interactive, Anonymous, Authenticated Users, BUILTIN\Users, Guests.
var winBroadSIDs = map[string]bool{
	"S-1-1-0":      true, // Everyone
	"S-1-5-4":      true, // Interactive
	"S-1-5-7":      true, // Anonymous Logon
	"S-1-5-11":     true, // Authenticated Users
	"S-1-5-32-545": true, // BUILTIN\Users
	"S-1-5-32-546": true, // BUILTIN\Guests
}

// winCheckDirHandle opens dir without following reparse points and verifies on that single handle that it is a
// real directory (never a symlink, junction, or other reparse point). When leaf is true (the socket's immediate
// parent), it enforces an owner-only private DACL (pf.OwnedPrivateHandle(h, 0o077)); for higher ancestors it
// enforces a trusted owner (us, SYSTEM, Administrators, or TrustedInstaller), refuses NULL DACLs, and refuses any
// write ACE granted to broad non-private principals.
func winCheckDirHandle(dir string, leaf bool) bool {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(
		p,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	if leaf {
		return pf.OwnedPrivateHandle(h, 0o077)
	}
	me, err := pf.UserSID()
	if err != nil || me == "" {
		return false
	}
	owner, aces, nullDACL, err := pf.ReadACLHandle(h)
	if err != nil || nullDACL {
		return false
	}
	if owner != me && owner != pf.SIDSystem && owner != pf.SIDAdministrators && owner != sidTrustedInstaller {
		return false
	}
	for _, a := range aces {
		if a.Type == 1 || a.Flags&0x08 != 0 {
			continue
		}
		if a.Type != 0 {
			return false
		}
		if a.Mask&pf.ACLWriteBits != 0 && winBroadSIDs[a.SID] {
			return false
		}
	}
	return true
}

// winSafeParentDirs verifies every directory component below the drive root down to dir: none may be a symlink,
// junction, or other reparse point; intermediate ancestors must not grant broad write access, and the immediate
// parent dir must have an owner-only private DACL (0o077).
func winSafeParentDirs(dir string) bool {
	vol := filepath.VolumeName(dir)
	if len(vol) != 2 || vol[1] != ':' {
		return false
	}
	root := vol + string(os.PathSeparator)
	if dir == root || !strings.HasPrefix(dir, root) {
		return false
	}
	rest := strings.TrimPrefix(dir, root)
	if rest == "" {
		return false
	}
	parts := strings.Split(rest, string(os.PathSeparator))
	cur := vol
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		cur = cur + string(os.PathSeparator) + part
		if !winCheckDirHandle(cur, i == len(parts)-1) {
			return false
		}
	}
	return true
}

// SocketPath validates path as a private AF_UNIX socket owned by the current user on Windows.
func SocketPath(path string) (string, bool) {
	if path == "" || strings.ContainsRune(path, 0) {
		return "", false
	}
	if _, err := pfUid(); err != nil {
		return "", false
	}
	absPath, err := filepath.Abs(path)
	if err != nil || len(absPath) > pf.SockPathMax {
		return "", false
	}
	vol := filepath.VolumeName(absPath)
	if len(vol) != 2 || vol[1] != ':' {
		return "", false
	}
	parent := filepath.Dir(absPath)
	if parent == absPath || !winSafeParentDirs(parent) {
		return "", false
	}
	if !pf.IsOwnedPrivateUnixSocket(absPath) {
		return "", false
	}
	return absPath, true
}
