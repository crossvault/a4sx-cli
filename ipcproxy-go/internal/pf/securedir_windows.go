//go:build windows

package pf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// SecureDir creates (with a private DACL) or verifies every directory component below stopAt down to path.
// Each component must be a real directory (never a reparse point/symlink/junction or file) private to this user.
// If an existing directory is owned by us and nobody else has write access (only overly broad read perms),
// its DACL is repaired to private (matching Python _pf_win_dir_private 0.21.2).
func SecureDir(path, stopAt string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absBase, err := filepath.Abs(stopAt)
	if err != nil {
		return err
	}
	rel, ok := relWithinWin(absBase, absPath)
	if !ok {
		return fmt.Errorf(NotRealDirTextPf, absPath)
	}
	if rel == "." {
		return checkSecureComponent(absPath)
	}
	cur := absBase
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if err := MkdirPrivate(cur); err != nil && !errors.Is(err, os.ErrExist) && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return err
		}
		if err := checkSecureComponent(cur); err != nil {
			return err
		}
	}
	return nil
}

func checkSecureComponent(cur string) error {
	fi, err := os.Lstat(cur)
	if err != nil {
		return err
	}
	if isReparse(cur) || !fi.IsDir() {
		return fmt.Errorf(NotRealDirTextPf, cur)
	}
	if OwnedPrivatePath(cur, 0o077) {
		return nil
	}
	// N1: repair an existing directory owned by us where nobody else has write access (0o022).
	if OwnedPrivatePath(cur, 0o022) && repairPrivateDirACL(cur) == nil && OwnedPrivatePath(cur, 0o077) {
		return nil
	}
	return fmt.Errorf(WinDirNotPrivateText, cur)
}

func repairPrivateDirACL(path string) error {
	return repairPrivateACL(path, true)
}

// IsReparsePoint reports whether path has Windows FILE_ATTRIBUTE_REPARSE_POINT (symlink, junction, etc.).
func IsReparsePoint(path string) bool {
	return isReparse(path)
}

func relWithinWin(base, target string) (string, bool) {
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	lb := strings.ToLower(cleanBase)
	lt := strings.ToLower(cleanTarget)
	if lb == lt {
		return ".", true
	}
	sep := string(filepath.Separator)
	prefix := lb
	if !strings.HasSuffix(prefix, sep) {
		prefix += sep
	}
	if strings.HasPrefix(lt, prefix) {
		if len(cleanBase) == len(lb) && len(cleanTarget) == len(lt) {
			return cleanTarget[len(prefix):], true
		}
		rel, err := filepath.Rel(lb, lt)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+sep) {
			return "", false
		}
		return rel, true
	}
	return "", false
}

func repairPrivateACL(path string, isDir bool) error {
	me, err := UserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(PrivateSDDL(me, isDir))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("missing_dacl")
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		p,
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != isDir {
		return fmt.Errorf(NotRealDirTextPf, path)
	}
	if !isDir && info.NumberOfLinks > 1 {
		return fmt.Errorf(NotRealDirTextPf, path)
	}
	return windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}

// TightenPrivateTree tightens ACLs to private (current user + SYSTEM, protected DACL)
// for root and every regular file or directory inside it. It refuses fail-closed on
// foreign owners, symlinks, junctions, or non-AF_UNIX reparse points, and never elevates.
// Existing owned private AF_UNIX sockets are left untouched.
func TightenPrivateTree(root string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	me, err := UserSID()
	if err != nil {
		return err
	}
	fi, err := os.Lstat(absRoot)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || isReparse(absRoot) || !fi.IsDir() {
		return fmt.Errorf(NotRealDirTextPf, absRoot)
	}
	if err := checkOwnerAndTighten(absRoot, true, me); err != nil {
		return err
	}
	return tightenWalk(absRoot, me)
}

func tightenWalk(dir, me string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		p := filepath.Join(dir, ent.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf(NotRealDirTextPf, p)
		}
		if isReparse(p) {
			if !fi.IsDir() && IsOwnedPrivateUnixSocket(p) {
				continue
			}
			return fmt.Errorf(NotRealDirTextPf, p)
		}
		if fi.IsDir() {
			if err := checkOwnerAndTighten(p, true, me); err != nil {
				return err
			}
			if err := tightenWalk(p, me); err != nil {
				return err
			}
			continue
		}
		if fi.Mode().IsRegular() {
			if err := checkOwnerAndTighten(p, false, me); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkOwnerAndTighten(path string, isDir bool, me string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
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
		return err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != isDir {
		_ = windows.CloseHandle(h)
		return fmt.Errorf(NotRealDirTextPf, path)
	}
	owner, _, _, err := ReadACLHandle(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if owner != me && owner != SIDSystem && owner != SIDAdministrators {
		_ = windows.CloseHandle(h)
		return errors.New("foreign_owner")
	}
	if OwnedPrivateHandle(h, 0o077) {
		_ = windows.CloseHandle(h)
		return nil
	}
	_ = windows.CloseHandle(h)
	if err := repairPrivateACL(path, isDir); err != nil {
		return err
	}
	if !OwnedPrivatePath(path, 0o077) {
		return fmt.Errorf(WinDirNotPrivateText, path)
	}
	return nil
}
