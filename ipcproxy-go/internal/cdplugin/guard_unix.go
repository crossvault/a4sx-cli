//go:build !windows

package cdplugin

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

// Test seams for Unix root-refusal verification.
var (
	geteuidFunc = os.Geteuid
	fileUIDFunc = defaultFileUID
)

func defaultFileUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// isDarwinSystemRootAlias reports whether cur is one of macOS's canonical root-owned
// top-level directory symlinks (/var -> private/var, /tmp -> private/tmp, /etc -> private/etc)
// whose real OS owner is root (uid 0), not world-writable, and whose /private/<name> target
// is a real root-owned directory.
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

// checkPathNoSymlinks walks every component of path from "/" down to path via os.Lstat:
//   - Always refuses a symlink on the target itself AND (for file targets) on its immediate
//     parent directory (filepath.Dir(path)), except canonical macOS depth-1 root aliases
//     (/var, /tmp, /etc -> /private/*) when checking a directory target.
//   - For strict ancestors above filepath.Dir(target):
//   - when running as root (euid == 0): refuses any symlink except canonical macOS
//     root-owned depth-1 aliases (/var, /tmp, /etc).
//   - when running as an ordinary user (euid != 0): allows a symlink only when Lstat
//     proves the symlink itself is owned by euid or root (uid == 0) (or is a canonical
//     macOS depth-1 root alias); refuses symlinks owned by any other UID or whose owner
//     cannot be read.
//   - Any existing non-symlink strict ancestor (or path itself when targetIsDir is true)
//     must be a directory.
func checkPathNoSymlinks(path string, targetIsDir bool) error {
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
	noLinkFrom := len(segs) - 1
	if !targetIsDir {
		noLinkFrom = len(segs) - 2
	}
	if noLinkFrom < 0 {
		noLinkFrom = 0
	}
	euid := geteuidFunc()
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
			if i < noLinkFrom {
				if isDarwinSystemRootAlias(cur, fi) {
					continue
				}
				if euid != 0 {
					uid, ok := fileUIDFunc(fi)
					if ok && (uid == 0 || (euid > 0 && uint32(euid) == uid)) {
						continue
					}
				}
				return wrapPathErr(ErrSymlinkRefused, cur)
			}
			if (!isLast || targetIsDir) && isDarwinSystemRootAlias(cur, fi) {
				continue
			}
			return wrapPathErr(ErrSymlinkRefused, cur)
		}
		if (!isLast || targetIsDir) && !fi.IsDir() {
			return wrapPathErr(ErrPathRefused, cur)
		}
	}
	return nil
}

// checkPathRootOwned walks every existing component of path from "/" down to path via
// os.Lstat when running as root (euid == 0), refusing with ErrRootRefused if any existing
// component is owned by a non-root UID, and refusing with ErrSymlinkRefused if any
// root-owned component is a symlink (except canonical macOS system root aliases).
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
			if (!isLast || targetIsDir) && isDarwinSystemRootAlias(cur, fi) {
				continue
			}
			uid, ok := fileUIDFunc(fi)
			if !ok || uid != 0 {
				return wrapPathErr(ErrRootRefused, cur)
			}
			return wrapPathErr(ErrSymlinkRefused, cur)
		}
		uid, ok := fileUIDFunc(fi)
		if !ok || uid != 0 {
			return wrapPathErr(ErrRootRefused, cur)
		}
	}
	return nil
}

// checkNotRootMutatingUserOwned refuses (with ErrRootRefused) when running as root (euid == 0)
// and any existing component from "/" down through parentDir or targetPath is owned by a non-root UID.
func checkNotRootMutatingUserOwned(parentDir, targetPath string) error {
	if geteuidFunc() != 0 {
		return nil
	}
	if parentDir != "" {
		if err := checkPathRootOwned(parentDir, true); err != nil {
			return err
		}
	}
	if targetPath != "" {
		if err := checkPathRootOwned(targetPath, false); err != nil {
			return err
		}
	}
	return nil
}

func checkNotSymlinkOrJunction(path string) error {
	return checkPathNoSymlinks(path, false)
}

// openReadOnlyNoFollowNonBlock opens path read-only without following symlinks and
// with O_NONBLOCK so a FIFO/named pipe at path cannot hang the caller (N1).
func openReadOnlyNoFollowNonBlock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, wrapPathErr(ErrSymlinkRefused, path)
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}
