//go:build !windows

package agyplugin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/unix"
)

// Test seams for simulating foreign-owned symlinks and root fchown.
var (
	symlinkOwnerCheckFunc func(path string, ownerUID uint32, allowedUIDs map[uint32]bool) bool
	geteuidFunc           = os.Geteuid
	fchownFunc            = unix.Fchown
)

func resolveHooksFileForUninstall(targetPath, stopAt string) (resolvedHooksPath, error) {
	walkPaths, absTarget, err := walkComponentsBelow(targetPath, stopAt)
	if err != nil {
		return resolvedHooksPath{}, err
	}
	allowed := map[uint32]bool{
		0:                     true,
		uint32(geteuidFunc()): true,
		uint32(os.Getuid()):   true,
	}
	if geteuidFunc() == 0 && strings.TrimSpace(stopAt) != "" {
		if absStop, serr := filepath.Abs(stopAt); serr == nil {
			var sst unix.Stat_t
			if unix.Stat(absStop, &sst) == nil {
				allowed[sst.Uid] = true
			}
		}
	}
	isAllowedOwner := func(p string, uid uint32) bool {
		if symlinkOwnerCheckFunc != nil {
			return symlinkOwnerCheckFunc(p, uid, allowed)
		}
		return allowed[uid]
	}

	firstLinkDir := ""
	var links []string
	for i, cur := range walkPaths {
		isLeaf := i == len(walkPaths)-1
		var st unix.Stat_t
		if lerr := unix.Lstat(cur, &st); lerr != nil {
			if errors.Is(lerr, unix.ENOENT) || errors.Is(lerr, unix.ENOTDIR) {
				if len(links) > 0 {
					for _, lp := range links {
						fi, serr := os.Stat(lp)
						if serr != nil || !fi.IsDir() {
							return resolvedHooksPath{}, &HookJunctionBlockedError{Dir: firstLinkDir, File: targetPath, Uncheckable: true, Cause: serr}
						}
					}
					return resolvedHooksPath{Exists: false, BehindLink: true, LinkDir: firstLinkDir}, nil
				}
				return resolvedHooksPath{Exists: false}, nil
			}
			if firstLinkDir != "" {
				return resolvedHooksPath{}, &HookJunctionBlockedError{Dir: firstLinkDir, File: targetPath, Uncheckable: true, Cause: lerr}
			}
			return resolvedHooksPath{}, lerr
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			if !isLeaf {
				if fi, lfiErr := os.Lstat(cur); lfiErr == nil && darwinRootAliasCheckFn(filepath.Clean(cur), fi) {
					continue
				}
			}
			if firstLinkDir == "" {
				firstLinkDir = cur
			}
			if !isAllowedOwner(cur, st.Uid) {
				return resolvedHooksPath{}, &HookJunctionBlockedError{Dir: firstLinkDir, File: targetPath, Uncheckable: true, Cause: fmt.Errorf("%w: %s", errForeignSymlink, cur)}
			}
			links = append(links, cur)
		}
		if isLeaf {
			if firstLinkDir != "" {
				return resolvedHooksPath{RealPath: absTarget, Exists: true, BehindLink: true, LinkDir: firstLinkDir}, nil
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				return resolvedHooksPath{}, fmt.Errorf("not_regular_file: %s", cur)
			}
			return resolvedHooksPath{RealPath: absTarget, Exists: true}, nil
		}
	}
	return resolvedHooksPath{Exists: false}, nil
}

// resolveOwnedFilePath walks targetPath component by component, following symlinks owned by
// the current user or root (and stopAt's owner when running as root), while refusing any
// foreign-owned symlink. If any component or symlink target does not exist, returns ("", false, nil).
func resolveOwnedFilePath(targetPath, stopAt string) (string, bool, error) {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", false, err
	}
	allowed := map[uint32]bool{
		0:                     true,
		uint32(geteuidFunc()): true,
		uint32(os.Getuid()):   true,
	}
	if geteuidFunc() == 0 && strings.TrimSpace(stopAt) != "" {
		if absStop, serr := filepath.Abs(stopAt); serr == nil {
			var sst unix.Stat_t
			if unix.Stat(absStop, &sst) == nil {
				allowed[sst.Uid] = true
			}
		}
	}

	isAllowedOwner := func(p string, uid uint32) bool {
		if symlinkOwnerCheckFunc != nil {
			return symlinkOwnerCheckFunc(p, uid, allowed)
		}
		return allowed[uid]
	}

	splitParts := func(p string) []string {
		raw := strings.Split(p, string(filepath.Separator))
		out := make([]string, 0, len(raw))
		for _, part := range raw {
			if part != "" && part != "." {
				out = append(out, part)
			}
		}
		return out
	}

	cur := string(filepath.Separator)
	queue := splitParts(absTarget)
	hops := 0
	for len(queue) > 0 {
		part := queue[0]
		queue = queue[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		var st unix.Stat_t
		if err := unix.Lstat(next, &st); err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
				return "", false, nil
			}
			return "", true, err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			if !isAllowedOwner(next, st.Uid) {
				return "", true, fmt.Errorf("%w: %s", errForeignSymlink, next)
			}
			hops++
			if hops > 40 {
				return "", true, fmt.Errorf("symlink_loop: %s", next)
			}
			dest, rerr := os.Readlink(next)
			if rerr != nil {
				return "", true, rerr
			}
			destParts := splitParts(dest)
			if filepath.IsAbs(dest) {
				cur = string(filepath.Separator)
			}
			newQueue := make([]string, 0, len(destParts)+len(queue))
			newQueue = append(newQueue, destParts...)
			newQueue = append(newQueue, queue...)
			queue = newQueue
			continue
		}
		cur = next
	}
	return cur, true, nil
}

func readRegularBoundedNonBlock(realPath string, maxBytes int64) ([]byte, fileMeta, bool, error) {
	return readRegularBounded(realPath, maxBytes, false)
}

func readRegularBoundedFollow(path string, maxBytes int64) ([]byte, bool, error) {
	raw, _, exists, err := readRegularBounded(path, maxBytes, true)
	return raw, exists, err
}

// readRegularBounded opens path non-blocking so FIFOs/pipes never hang, verifies it is a
// regular file, captures original mode+owner metadata, and reads up to maxBytes.
func readRegularBounded(path string, maxBytes int64, follow bool) ([]byte, fileMeta, bool, error) {
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC
	if !follow {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Open(path, flags, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fileMeta{}, false, nil
		}
		return nil, fileMeta{}, true, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fileMeta{}, true, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fileMeta{}, true, fmt.Errorf("not_regular_file: %s", path)
	}
	meta := fileMeta{
		Mode:     os.FileMode(st.Mode & 0o777),
		UID:      int(st.Uid),
		GID:      int(st.Gid),
		HasOwner: true,
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, meta, true, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, meta, true, fmt.Errorf("file_too_large: %s", path)
	}
	return raw, meta, true, nil
}

func checkFileWritableReal(realPath string, meta fileMeta) error {
	if meta.Mode&0o200 == 0 {
		return fmt.Errorf("read_only: %s", realPath)
	}
	fd, err := unix.Open(realPath, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	return nil
}

func replaceFilePreserveMetaCompare(realPath string, expectedSHA [32]byte, origMeta fileMeta, newData []byte) error {
	dir := filepath.Dir(realPath)
	var tmpPath string
	var f *os.File
	for i := 0; i < 16; i++ {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		cand := filepath.Join(dir, "."+filepath.Base(realPath)+"."+hex.EncodeToString(rnd[:])+".tmp")
		fd, err := unix.Open(cand, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err == nil {
			tmpPath = cand
			f = os.NewFile(uintptr(fd), cand)
			break
		}
		if !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	if f == nil {
		return os.ErrExist
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(newData); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if geteuidFunc() == 0 && origMeta.HasOwner {
		if err := fchownFunc(int(f.Fd()), origMeta.UID, origMeta.GID); err != nil {
			_ = f.Close()
			return err
		}
	}
	mode := origMeta.Mode
	if mode == 0 {
		mode = 0o600
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	if beforeReplaceHook != nil {
		beforeReplaceHook(realPath)
	}
	curRaw, _, exists, err := readRegularBoundedNonBlock(realPath, MaxHooksLifecycleFileSize)
	if err != nil || !exists {
		return ErrConcurrentModification
	}
	if sha256.Sum256(curRaw) != expectedSHA {
		return ErrConcurrentModification
	}

	if err := pf.Replace(tmpPath, realPath); err != nil {
		return err
	}
	keep = true
	return nil
}
