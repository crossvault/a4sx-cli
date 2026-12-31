//go:build unix

package pf

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
)

// Uid is who "we" are in ownership checks (never an error on POSIX).
func Uid() (int, error) { return os.Getuid(), nil }

// IsSelfOrDescendant: is `pid` the process `root` or one below it (at most 64 steps up)?
func IsSelfOrDescendant(pid, root int) bool {
	for i := 0; i < 64; i++ {
		if pid == root {
			return true
		}
		if pid <= 1 {
			return false
		}
		p, err := PPid(pid)
		if err != nil {
			return false
		}
		pid = p
	}
	return false
}

// LockNB takes an exclusive flock on fd without waiting.
func LockNB(fd uintptr) error {
	err := unix.Flock(int(fd), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrLocked
	}
	return err
}

// Ino is the inode of a stat result.
func Ino(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// InoAt is the identity of the file at path that fi is the stat of: the inode on POSIX (st_ino).
func InoAt(_ string, fi os.FileInfo) uint64 { return Ino(fi) }

// InoOf is the identity of the open file f: its inode on POSIX.
func InoOf(f *os.File) uint64 {
	fi, err := f.Stat()
	if err != nil {
		return 0
	}
	return Ino(fi)
}

// FileUid is the owner uid of a stat result.
func FileUid(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// FileGid is the group of the file fi is the stat of (st_gid), -1 when unknown.
func FileGid(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

// AccessW is os.access(p, os.W_OK).
func AccessW(p string) bool { return unix.Access(p, unix.W_OK) == nil }

// Umask sets the process file creation mask and returns the previous value.
func Umask(mask int) int { return syscall.Umask(mask) }

// OpenNoFollow opens path without following a trailing symlink.
func OpenNoFollow(path string, flags int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flags|syscall.O_NOFOLLOW, perm)
}

// OpenRegularRead is cli/ipc_proxy.py pf_open_regular (read-only, nofollow): opens path with
// O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC so a FIFO or device never blocks open(), verifies fstat is a
// regular file, then clears O_NONBLOCK before returning the file.
func OpenRegularRead(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EINVAL}
	}
	if fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err == nil && fl&syscall.O_NONBLOCK != 0 {
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl&^syscall.O_NONBLOCK)
	}
	return f, nil
}

// OpenDir opens a folder to list it. Anything else there is ENOTDIR at once: opening a named pipe would wait for a writer.
func OpenDir(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// CloseOnExec marks fd close-on-exec so child processes do not inherit it.
func CloseOnExec(fd int) { syscall.CloseOnExec(fd) }

// Terminate requests graceful termination of a child process.
func Terminate(p *os.Process) {
	if p != nil {
		_ = p.Signal(syscall.SIGTERM)
	}
}

// NotifyStop subscribes ch to termination signals. SIGHUP too: at a reboot or the end of a login session systemd sends it
// right after SIGTERM, and unhandled it would end the program at once. Started with nohup it stays ignored.
func NotifyStop(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGTERM)
	if !signal.Ignored(syscall.SIGHUP) {
		signal.Notify(ch, syscall.SIGHUP)
	}
}

// IsPrivateOwned reports whether fi is a directory owned by us with no group/other bits set.
func IsPrivateOwned(fi os.FileInfo) bool {
	return fi.IsDir() && FileUid(fi) == os.Getuid() && fi.Mode().Perm()&0o077 == 0
}

// TightenOwnedDir tightens a directory owned by us to 0700 if group/other bits are set.
func TightenOwnedDir(path string) {
	if fi, err := os.Lstat(path); err == nil && fi.IsDir() && FileUid(fi) == os.Getuid() && fi.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(path, 0o700)
	}
}

// CheckSecureDir validates ownership and 0700 mode for SecureDirs; returns "" when valid or a refusal message.
func CheckSecureDir(fi os.FileInfo, cur string) string {
	if uid := FileUid(fi); uid != os.Getuid() {
		return fmt.Sprintf(DirOwnerUidText, cur, uid, os.Getuid())
	}
	if m := fi.Mode().Perm(); m != 0o700 {
		return fmt.Sprintf(DirModeText, cur, fmt.Sprintf("0o%o", uint32(m)))
	}
	return ""
}

// DefaultRegistry returns (registry dir, base dir that must already exist and be ours) on POSIX.
func DefaultRegistry(island string) (string, string) {
	uid := os.Getuid()
	for _, base := range []string{hostpath.RunUser(), os.Getenv("XDG_RUNTIME_DIR")} {
		if base != "" {
			if fi, err := os.Stat(base); err == nil && fi.IsDir() && AccessW(base) {
				return filepath.Join(base, "a4sx-mesh", island), base
			}
		}
	}
	return filepath.Join(hostpath.Tmp(), "a4sx-mesh-"+strconv.Itoa(uid), island), hostpath.Tmp()
}

// RotateFile atomically renames src over dst.
func RotateFile(src, dst string) error {
	return os.Rename(src, dst)
}
