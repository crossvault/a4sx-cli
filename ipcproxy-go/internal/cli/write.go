package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// EnsurePrivateDir is amdx's _ipc_secure_dir: create (private: 0700, or the private DACL on Windows) or reuse every
// folder below base down to path; each must be a real folder of ours. POSIX tightens one of ours to 0700 as Python
// does; Windows refuses a folder of ours that isn't private (the Python CLI repairs it; this build doesn't change
// an ACL it didn't create).
func EnsurePrivateDir(path, base string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	base, err = filepath.Abs(base)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return Exit(Prog + ": " + fmt.Sprintf(DirNotBelowText, path, base))
	}
	if err := os.MkdirAll(base, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	cur := base
	if rel == "." {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || isReparseDir(cur) {
			return Exit(Prog + ": " + fmt.Sprintf(DirNotRealText, cur))
		}
		if !dirOursPrivate(cur, fi) {
			return Exit(Prog + ": " + fmt.Sprintf(DirNotPrivateText, cur))
		}
		return nil
	}
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		if err := pf.MkdirPrivate(cur); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || isReparseDir(cur) {
			return Exit(Prog + ": " + fmt.Sprintf(DirNotRealText, cur))
		}
		if !dirOursPrivate(cur, fi) {
			return Exit(Prog + ": " + fmt.Sprintf(DirNotPrivateText, cur))
		}
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// WritePrivate is amdx's _ipc_write_private / pf_write_private: path replaced by data through a fresh, exclusively
// created temp file (0600, or the private DACL on Windows, made so at create time), fsynced, renamed over it. The
// temp file never outlives a failure.
func WritePrivate(path string, data []byte) error {
	tmp := path + "." + randHex(8) + ".tmp"
	f, err := createPrivate(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return pf.ReplacePrivateState(tmp, path)
}

// CreatePrivateFile creates path exclusively, never through a link, private from the start (0600, or the private
// DACL on Windows): the file must not exist yet.
func CreatePrivateFile(path string) (*os.File, error) { return createPrivate(path) }

// FileLock is an exclusive lock on a lock file (amdx's pf_lock: flock, or a one-byte LockFileEx at offset 0 on
// Windows, which is where Python's msvcrt.locking takes it), held until Unlock.
type FileLock struct{ f *os.File }

// Lock opens (creating it private) the lock file at path and waits for its exclusive lock. On Windows an open that
// meets another process's create handle (a sharing violation, for an instant) is tried again.
func Lock(path string) (*FileLock, error) {
	f, err := openLock(path)
	for err != nil && sharingViolation(err) {
		time.Sleep(50 * time.Millisecond)
		f, err = openLock(path)
	}
	if err != nil {
		return nil, err
	}
	for {
		err := pf.LockNB(f.Fd())
		if err == nil {
			return &FileLock{f}, nil
		}
		if !errors.Is(err, pf.ErrLocked) {
			f.Close()
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TryLock is Lock without waiting: (nil, pf.ErrLocked) when another process holds it, or (Windows) holds the file
// itself for the instant of its create.
func TryLock(path string) (*FileLock, error) {
	f, err := openLock(path)
	if err != nil {
		if sharingViolation(err) {
			return nil, pf.ErrLocked
		}
		return nil, err
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		f.Close()
		return nil, err
	}
	return &FileLock{f}, nil
}

// openLock opens a lock file for locking: made private at create time when it is new, then always opened shared
// (Python's os.open): on Windows the create's handle shares nothing, so holding it would turn every other process's
// open into a sharing violation instead of a wait (or "busy").
func openLock(path string) (*os.File, error) {
	if f, err := createPrivate(path); err == nil {
		f.Close()
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return openLockFile(path)
}

// Unlock releases the lock (closing the file releases it).
func (l *FileLock) Unlock() {
	if l != nil && l.f != nil {
		l.f.Close()
		l.f = nil
	}
}
