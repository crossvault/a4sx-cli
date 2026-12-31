// Package fsx holds the proxy's small file helpers (ipc_proxy.py atomic_json, unlink_if_ino, _open_private):
// the same file names, modes and replace-by-rename steps, so either implementation can read the other's files.
package fsx

import (
	"os"
	"strconv"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var (
	unlinkRetryDelays = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond, 200 * time.Millisecond}
	unlinkRetrySleep  = time.Sleep
)

// AtomicJSON writes text to "<path>.<pid>.tmp", fsyncs it and renames it over path; returns the new inode.
func AtomicJSON(path, text string) (uint64, error) {
	tmp := path + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := pf.ReplacePrivateState(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return pf.InoAt(path, fi), nil
}

// UnlinkIfIno removes path only if it is still the file we created (same inode).
// On Windows sharing violations (WinError 32 / file held open), retries briefly over a bounded window.
func UnlinkIfIno(path string, ino uint64) {
	if path == "" || ino == 0 {
		return
	}
	for i := 0; i <= len(unlinkRetryDelays); i++ {
		if i > 0 {
			unlinkRetrySleep(unlinkRetryDelays[i-1])
		}
		fi, err := os.Stat(path)
		if err != nil {
			return
		}
		if pf.InoAt(path, fi) != ino {
			return
		}
		err = os.Remove(path)
		if err == nil || os.IsNotExist(err) {
			return
		}
		if i < len(unlinkRetryDelays) && isRetryableUnlinkErr(err) {
			continue
		}
		return
	}
}

// OpenPrivate opens path for writing (append or truncate) as 0600, never through a symlink. On POSIX it tightens
// an existing wider file; on Windows a new file is created private (pf.OpenNoFollow) and an existing one keeps its
// ACL (Chmod does nothing there): callers use fresh random temp names, and readers refuse wide files.
func OpenPrivate(path string, appendMode bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := pf.OpenNoFollow(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Chmod(0o600)
	return f, nil
}

// WritePrivateReplace writes text to tmp (0600) and renames it over path.
func WritePrivateReplace(tmp, path, text string) error {
	f, err := OpenPrivate(tmp, false)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := pf.Replace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
