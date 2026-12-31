//go:build !windows

package cellcmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var (
	errNotRegular = errors.New("not_regular") // never shown: callers only test for an error
	errTooLarge   = errors.New("too_large")   // never shown: callers only test for an error
)

// openRegular is amdx's pf_open_regular (read-only): never through a link, never waiting on a FIFO, a regular file only.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}

// ownedPrivate is pf_owned_private(path, st, mask) on POSIX.
func ownedPrivate(_ string, fi os.FileInfo, mask os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode().Perm()&mask == 0
}

// createExcl makes a new file 0600, never through a link (O_EXCL|O_NOFOLLOW); os.ErrExist when it is there.
func createExcl(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
}

// pidRuns is amdx's _agent_host_pid_alive without a start: os.kill(pid, 0) (EPERM: it runs).
func pidRuns(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// oneLink: POSIX reads of the agent host's files don't ask for one name (amdx checks it on Windows only).
func oneLink(*os.File) bool { return true }

// pyOSError is str() of the OSError Python raises for err (an errno): "[Errno N] Strerror: 'path'".
func pyOSError(err error, path string) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		path = pe.Path
	}
	var en syscall.Errno
	if !errors.As(err, &en) {
		return err
	}
	msg := fmt.Sprintf("[Errno %d] %s", int(en), pf.StrError(en))
	if path != "" {
		msg += ": " + cli.PyRepr(path)
	}
	return errors.New(msg)
}

// ahWriteInDir is amdx's _agent_host_private_write on POSIX: <d>/<name> written 0600 and renamed into place, all
// through one descriptor of d opened without following a link (O_DIRECTORY|O_NOFOLLOW) and checked as a private
// directory of ours, so d can't be swapped for a link between the check and the write.
func ahWriteInDir(d, name string, data []byte, errOut io.Writer) error {
	if err := os.MkdirAll(filepath.Dir(d), 0o700); err != nil {
		return pyOSError(err, "")
	}
	if err := unix.Mkdir(d, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return pyOSError(err, d)
	}
	// Close widened permissions on <state>/a4sx/agent-host via fd and notify once (parity with Python CLI).
	nw, old := cli.CfgDirs()
	_ = pf.CloseFolderAndNotifyWithOptions(d, cli.StateA4sx(), errOut, pf.FolderPermOptions{
		RootDir:          cli.StateA4sx(),
		FallbackNoteDirs: []string{nw, old},
		JSONOutput:       cli.IsJSONInvocation(),
	})
	dfd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return pyOSError(err, d)
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if err := unix.Fstat(dfd, &st); err != nil {
		return pyOSError(err, "")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Getuid() || st.Mode&0o077 != 0 {
		return errors.New(cli.AHNotPrivateDirText)
	}
	rb := make([]byte, 8)
	_, _ = rand.Read(rb)
	tmp := "." + name + "." + hex.EncodeToString(rb) + ".tmp"
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return pyOSError(err, tmp)
	}
	werr := writeAll(fd, data)
	if werr == nil {
		if err := unix.Fsync(fd); err != nil {
			werr = pyOSError(err, "")
		}
	}
	unix.Close(fd)
	if werr == nil {
		if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
			werr = pyOSError(err, "")
		}
	}
	if werr != nil {
		_ = unix.Unlinkat(dfd, tmp, 0)
	}
	return werr
}

// writeAll is amdx's _ah_write_all: a short write is continued, no progress is an error.
func writeAll(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if err != nil {
			return pyOSError(err, "")
		}
		if n <= 0 {
			return errors.New("[Errno 28] " + cli.AHDiskFullText)
		}
		data = data[n:]
	}
	return nil
}
