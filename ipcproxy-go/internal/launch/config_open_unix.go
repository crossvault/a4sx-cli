//go:build !windows

package launch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Test seams for ancestor symlink owner checks (used by unit tests on Unix).
var (
	ancestorEuidFn    = os.Geteuid
	ancestorLinkUidFn = func(fi os.FileInfo) int { return pf.FileUid(fi) }
)

// openConfigReadOnly opens a config file read-only without blocking on FIFOs/named pipes,
// following symlinks cleanly so the caller can inspect f.Stat() on the opened descriptor.
func openConfigReadOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

// checkAncestorDirLinks validates every existing ancestor from dir up to root.
// On Unix, a symlinked ancestor directory is permitted only when euid != 0 and the
// symlink itself is owned by euid or root (uid 0), matching #3782's policy.
func checkAncestorDirLinks(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	euid := ancestorEuidFn()
	cur := filepath.Clean(abs)
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				uid := ancestorLinkUidFn(fi)
				if euid == 0 || (uid != euid && uid != 0) {
					return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(cur)))
				}
			} else if !fi.IsDir() {
				return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(cur)))
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// validateMeshDirTarget verifies that an existing meshDir (following trusted ancestor links)
// resolves to a real directory owned by the running user, tightening non-0700 perms (e.g. 0755)
// to 0700 when owned by the running user. Re-stats after chmod so filesystems where chmod is
// a silent no-op (e.g. WSL DrvFs without `metadata`, leaving mode 0777) fail closed.
func validateMeshDirTarget(meshDir string) error {
	if _, err := os.Lstat(meshDir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	realDir, err := filepath.EvalSymlinks(meshDir)
	if err != nil {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(meshDir)))
	}
	fi, err := os.Lstat(realDir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(meshDir)))
	}
	uid := pf.FileUid(fi)
	euid := os.Geteuid()
	if uid != euid {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotPrivateText, cli.Tilde(meshDir)))
	}
	if fi.Mode().Perm() != 0o700 {
		return tightenMeshDirWith(realDir, meshDir, euid, os.Chmod, os.Lstat)
	}
	return nil
}

func tightenMeshDirWith(
	realDir, meshDir string,
	euid int,
	chmod func(string, os.FileMode) error,
	lstat func(string) (os.FileInfo, error),
) error {
	if err := chmod(realDir, 0o700); err != nil {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotPrivateText, cli.Tilde(meshDir)))
	}
	fi2, err := lstat(realDir)
	if err != nil || !fi2.IsDir() || fi2.Mode()&os.ModeSymlink != 0 {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(meshDir)))
	}
	if pf.FileUid(fi2) != euid || fi2.Mode().Perm()&0o077 != 0 {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotPrivateText, cli.Tilde(meshDir)))
	}
	return nil
}

// checkAndTightenDefaultIslandFile validates ownership & permissions on the already-opened
// default-island file descriptor:
//   - refuses files owned by another user
//   - refuses group/world-writable files (mode & 0022 != 0) naming the exact permissions
//   - tightens owner-owned non-writable files with group/other read bits (e.g. 0644) to 0600 via f.Chmod
//     and re-stats so silent no-op chmod (e.g. WSL DrvFs without `metadata`) fails closed.
func checkAndTightenDefaultIslandFile(f *os.File, st os.FileInfo, path string) error {
	return tightenDefaultIslandWith(st, path, os.Geteuid(), f.Chmod, f.Stat)
}

func tightenDefaultIslandWith(
	st os.FileInfo,
	path string,
	euid int,
	chmod func(os.FileMode) error,
	stat func() (os.FileInfo, error),
) error {
	uid := pf.FileUid(st)
	if uid != euid {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
	}
	perm := st.Mode().Perm()
	if perm&0o022 != 0 {
		return cli.Exit(cli.Format(TextDefaultIslandWritableByOthers,
			"prog", cli.Prog, "path", cli.Tilde(path), "mode", fmt.Sprintf("%04o", perm)))
	}
	if perm&0o077 != 0 {
		if err := chmod(0o600); err != nil {
			return cli.Exit(cli.Format(TextDefaultIslandTightenFailed,
				"prog", cli.Prog, "path", cli.Tilde(path), "mode", fmt.Sprintf("%04o", perm), "why", cli.Clean(err.Error(), 120)))
		}
		st2, err := stat()
		if err != nil {
			return cli.Exit(cli.Format(TextDefaultIslandTightenFailed,
				"prog", cli.Prog, "path", cli.Tilde(path), "mode", fmt.Sprintf("%04o", perm), "why", cli.Clean(err.Error(), 120)))
		}
		if pf.FileUid(st2) != euid {
			return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
		}
		if perm2 := st2.Mode().Perm(); perm2&0o077 != 0 {
			return cli.Exit(cli.Format(TextDefaultIslandTightenFailed,
				"prog", cli.Prog, "path", cli.Tilde(path), "mode", fmt.Sprintf("%04o", perm2), "why", "permissions remained wide after chmod"))
		}
	}
	return nil
}
