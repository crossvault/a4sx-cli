//go:build unix

package pf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var currentEuid = os.Geteuid

// SecureDir creates (0700) or verifies every directory component below stopAt down to path.
// Each component must be a real directory (not a symlink or file) owned by this user, with mode 0700.
func SecureDir(path, stopAt string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absBase, err := filepath.Abs(stopAt)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absBase, absPath)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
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
		if err := os.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := checkSecureComponent(cur); err != nil {
			return err
		}
	}
	return nil
}

func checkSecureComponent(cur string) error {
	return checkSecureComponentWith(cur, currentEuid(), os.Chmod, os.Lstat)
}

func checkSecureComponentWith(cur string, me int, chmod func(string, os.FileMode) error, lstat func(string) (os.FileInfo, error)) error {
	fi, err := lstat(cur)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf(NotRealDirTextPf, cur)
	}
	uid := FileUid(fi)
	if uid != me {
		return fmt.Errorf(DirOwnerUidText, cur, uid, me)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := chmod(cur, 0o700); err != nil {
			return err
		}
		// Re-stat after chmod so filesystems where chmod is a silent no-op (e.g. WSL DrvFs
		// without `metadata`, leaving mode 0777) fail closed.
		fi2, err := lstat(cur)
		if err != nil {
			return err
		}
		if fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
			return fmt.Errorf(NotRealDirTextPf, cur)
		}
		if uid2 := FileUid(fi2); uid2 != me {
			return fmt.Errorf(DirOwnerUidText, cur, uid2, me)
		}
		if fi2.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s is not private (mode %04o after chmod 0700)", cur, fi2.Mode().Perm())
		}
	}
	return nil
}

// TightenPrivateTree tightens POSIX permissions on root and every regular file or directory
// inside it so nobody else has read, write, or execute access. Directories become 0700 and
// regular files are masked with 0700 (tighten-only, never adding bits). It refuses
// fail-closed on symlinks and foreign owners.
func TightenPrivateTree(root string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	me := currentEuid()
	fi, err := os.Lstat(absRoot)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf(NotRealDirTextPf, absRoot)
	}
	if uid := FileUid(fi); uid != me {
		return errors.New("foreign_owner")
	}
	if err := tightenUnixEntry(absRoot, fi, true, me); err != nil {
		return err
	}
	return tightenUnixWalk(absRoot, me)
}

func tightenUnixWalk(dir string, me int) error {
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
		if uid := FileUid(fi); uid != me {
			return errors.New("foreign_owner")
		}
		if fi.IsDir() {
			if err := tightenUnixEntry(p, fi, true, me); err != nil {
				return err
			}
			if err := tightenUnixWalk(p, me); err != nil {
				return err
			}
			continue
		}
		if fi.Mode().IsRegular() {
			if err := tightenUnixEntry(p, fi, false, me); err != nil {
				return err
			}
		}
	}
	return nil
}

func tightenUnixEntry(path string, fi os.FileInfo, isDir bool, me int) error {
	perm := fi.Mode().Perm()
	want := perm & 0o700
	if isDir {
		want = 0o700
	}
	if perm == want {
		return nil
	}
	if isDir && perm&0o077 == 0 {
		// Already private (e.g. 0500); avoid loosening read-only dirs.
		return nil
	}
	if err := os.Chmod(path, want); err != nil {
		return err
	}
	fi2, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi2.Mode()&os.ModeSymlink != 0 || fi2.IsDir() != isDir {
		return fmt.Errorf(NotRealDirTextPf, path)
	}
	if FileUid(fi2) != me {
		return errors.New("foreign_owner")
	}
	if fi2.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is not private (mode %04o after chmod)", path, fi2.Mode().Perm())
	}
	return nil
}

// IsReparsePoint always returns false on POSIX (symlink checks use os.Lstat / os.ModeSymlink).
func IsReparsePoint(string) bool {
	return false
}
