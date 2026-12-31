//go:build !windows

package agyplugin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Test seams for Unix root-refusal and macOS system root alias verification.
var (
	euidFn                 = os.Geteuid
	fileUIDFunc            = defaultFileUID
	darwinRootAliasCheckFn = isDarwinSystemRootAlias
)

func defaultFileUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

func isDarwinSystemRootAlias(cur string, fi os.FileInfo) bool {
	if runtime.GOOS != "darwin" || fi == nil || fi.Mode()&os.ModeSymlink == 0 {
		return false
	}
	var wantRel, wantAbs string
	switch cur {
	case "/var":
		wantRel, wantAbs = "private/var", "/private/var"
	case "/tmp":
		wantRel, wantAbs = "private/tmp", "/private/tmp"
	case "/etc":
		wantRel, wantAbs = "private/etc", "/private/etc"
	default:
		return false
	}
	uid, ok := defaultFileUID(fi)
	if !ok || uid != 0 || fi.Mode().Perm()&0o002 != 0 {
		return false
	}
	linkTarget, err := os.Readlink(cur)
	if err != nil || (linkTarget != wantRel && linkTarget != wantAbs) {
		return false
	}
	for _, sysDir := range []string{"/private", wantAbs} {
		sfi, err := os.Lstat(sysDir)
		if err != nil || sfi.Mode()&os.ModeSymlink != 0 || !sfi.IsDir() {
			return false
		}
		suid, sok := defaultFileUID(sfi)
		if !sok || suid != 0 {
			return false
		}
	}
	return true
}

func checkPathRootOwned(path string, targetIsDir bool) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	clean := filepath.Clean(absPath)
	if clean == "/" {
		return nil
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := ""
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		cur += "/" + seg
		isLast := i == len(segs)-1
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if (!isLast || targetIsDir) && darwinRootAliasCheckFn(cur, fi) {
				continue
			}
			uid, ok := fileUIDFunc(fi)
			if !ok || uid != 0 {
				return fmt.Errorf("%w: %s", ErrRootRefused, cur)
			}
			return fmt.Errorf("symlink_refused: %s", cur)
		}
		uid, ok := fileUIDFunc(fi)
		if !ok || uid != 0 {
			return fmt.Errorf("%w: %s", ErrRootRefused, cur)
		}
	}
	return nil
}

// checkNotRootMutatingUserOwned refuses (with ErrRootRefused) when running as root (euid == 0)
// and any existing component from "/" down through pluginDir or its managed targets is owned
// by a non-root UID.
func checkNotRootMutatingUserOwned(pluginDir string) error {
	if euidFn() != 0 {
		return nil
	}
	if err := checkPathRootOwned(pluginDir, true); err != nil {
		return err
	}
	if _, err := os.Lstat(pluginDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, rel := range []string{"plugin.json", "mcp_config.json", "hooks.json", agyInstallRecord, "rules", "rules/AGENTS.md", "skills", "skills/a4sx-mesh", "skills/a4sx-mesh/SKILL.md"} {
		full := filepath.Join(pluginDir, filepath.FromSlash(rel))
		fi, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		uid, ok := fileUIDFunc(fi)
		if !ok || uid != 0 {
			return fmt.Errorf("%w: %s", ErrRootRefused, full)
		}
	}
	return nil
}

// openReadOnlyNoFollowNonBlock opens path read-only without following symlinks and with
// O_NONBLOCK so a FIFO/named pipe cannot hang install/uninstall/hook callers.
func openReadOnlyNoFollowNonBlock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("symlink_refused: %s", path)
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openLockFileNoFollow opens or creates the exclusive lock file without following symlinks,
// using O_NONBLOCK so a FIFO at path cannot hang, and verifies the opened file is regular.
func openLockFileNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("symlink_refused: %s", path)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s", errNotRegular, path)
	}
	_ = f.Chmod(0o600)
	return f, nil
}

func isPermissionOrReadOnlyErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EROFS)
}

func checkNotSymlinkOrJunction(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if darwinRootAliasCheckFn(filepath.Clean(path), fi) {
			return nil
		}
		return fmt.Errorf("symlink_refused: %s", path)
	}
	return nil
}

// safeUnlinkRel unlinks a regular file at rel below rootDir using O_NOFOLLOW directory
// handles (openat + unlinkat) to eliminate parent-directory swap races.
func safeUnlinkRel(rootDir, rel string) error {
	cleanRel := filepath.ToSlash(filepath.Clean(rel))
	if filepath.IsAbs(rel) || strings.HasPrefix(cleanRel, "/") {
		return fmt.Errorf("invalid_rel_path: %s", rel)
	}
	parts := strings.Split(cleanRel, "/")
	if len(parts) == 0 || parts[0] == "" || parts[0] == "." || parts[0] == ".." {
		return fmt.Errorf("invalid_rel_path: %s", rel)
	}
	dirfd, err := unix.Open(rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("symlink_refused: %s", rootDir)
		}
		return err
	}
	defer func() {
		if dirfd >= 0 {
			_ = unix.Close(dirfd)
		}
	}()
	for _, seg := range parts[:len(parts)-1] {
		nextfd, err := unix.Openat(dirfd, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return fmt.Errorf("symlink_refused: %s", filepath.Join(rootDir, filepath.FromSlash(rel)))
			}
			return err
		}
		_ = unix.Close(dirfd)
		dirfd = nextfd
	}
	base := parts[len(parts)-1]
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("symlink_refused: %s", filepath.Join(rootDir, filepath.FromSlash(rel)))
	}
	if err := unix.Unlinkat(dirfd, base, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}
