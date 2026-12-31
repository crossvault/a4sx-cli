//go:build !windows

package cli

import (
	"os"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// sharingViolation is Windows-only: POSIX opens don't exclude each other.
func sharingViolation(error) bool { return false }

// openNonblock opens path read-only with O_NONBLOCK (a FIFO planted there never blocks the open or a read), a link
// followed (pf_open_regular(follow=True)).
func openNonblock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

func decodeReplace(b []byte) string { return pyjson.DecodeReplace(b) }

// policyOpenFlags opens a policy file read-only without blocking on FIFOs or leaking the fd across exec.
const policyOpenFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC

// openNoFollow opens path read-only without following a link, O_NONBLOCK (amdx's _mesh_read_small open).
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
}

// ownedPrivate is pf_owned_private on POSIX: ours, and no bit of mask for group and others.
func ownedPrivate(_ string, fi os.FileInfo, mask os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode().Perm()&mask == 0
}

// createPrivate makes a new file 0600, never through a link (O_EXCL|O_NOFOLLOW); os.ErrExist when it is there.
func createPrivate(path string) (*os.File, error) {
	return openFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
}

// openFile is os.OpenFile (tests wrap it to see a file's mode the instant it is created).
var openFile = os.OpenFile

// openLockFile opens an existing lock file read-write, not through a link.
func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

// dirOursPrivate: a folder of ours; POSIX makes it 0700 if it isn't (amdx's _ipc_secure_dir chmod).
// Re-stats after chmod so filesystems where chmod is a silent no-op (e.g. WSL DrvFs without `metadata`,
// leaving mode 0777) fail closed instead of proceeding and wiping cells.json.
func dirOursPrivate(path string, fi os.FileInfo) bool {
	return dirOursPrivateWith(path, fi, os.Getuid(), os.Chmod, os.Lstat)
}

func dirOursPrivateWith(path string, fi os.FileInfo, uid int, chmod func(string, os.FileMode) error, lstat func(string) (os.FileInfo, error)) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid {
		return false
	}
	if fi.Mode().Perm() != 0o700 {
		if err := chmod(path, 0o700); err != nil {
			return false
		}
		fi2, err := lstat(path)
		if err != nil || fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
			return false
		}
		st2, ok := fi2.Sys().(*syscall.Stat_t)
		if !ok || int(st2.Uid) != uid || fi2.Mode().Perm()&0o077 != 0 {
			return false
		}
	}
	return true
}

// isReparseDir is Windows-only; POSIX symlinks are caught by os.ModeSymlink.
func isReparseDir(string) bool { return false }
