//go:build !windows

package harness

import (
	"os"
	"runtime"
	"strconv"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// GrokHomePrivate is main_run's --grok-home check (a folder of ours, mode 0700: no group or other bits), made on the
// opened handle (O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK: a link, a non-folder or a FIFO swapped in is refused, never
// waited on) instead of a path looked up twice. A user that can't be told (pf.Uid's error) is a refusal.
func GrokHomePrivate(home string) bool {
	uid, err := pfUid()
	if err != nil {
		return false
	}
	f, err := pf.OpenNoFollow(home, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.IsDir() && pf.OwnedPrivateFile(f, fi, uid, 0o077)
}

// openNonblockNoFollow opens path read-only, never through a link and never waiting on a FIFO (O_NONBLOCK).
func openNonblockNoFollow(path string) (*os.File, error) {
	return pf.OpenNoFollow(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// openRegular is pf_open_regular: path opened O_NOFOLLOW|O_NONBLOCK, and only when it is a regular file.
func openRegular(path string) (*os.File, error) {
	f, err := openNonblockNoFollow(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, syscall.EINVAL
	}
	return f, nil
}

// grokLive is Proxy._grok_live on POSIX: Linux needs the entry's pid_start, equal to /proc's start (field 22) of
// the pid, so a reused pid isn't taken; elsewhere (macOS) os.kill(pid, 0).
func grokLive(pid int, start *int64) bool {
	if pid <= 0 {
		return false
	}
	if runtime.GOOS == "linux" {
		if start == nil {
			return false
		}
		s, err := pf.ProcStart(pid)
		if err != nil {
			return false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		return err == nil && n == *start
	}
	return syscall.Kill(pid, 0) == nil
}

// grokLiveWhy is used by GrokLeaderWhy on Windows; on POSIX GrokLeaderWhy checks leader.sock directly.
func grokLiveWhy(pid int, start *int64) string {
	if grokLive(pid, start) {
		return ""
	}
	return "leader_owner"
}
