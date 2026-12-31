//go:build windows

package cellcmd

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var (
	errNotRegular = errors.New("not_regular") // never shown: callers only test for an error
	errTooLarge   = errors.New("too_large")   // never shown: callers only test for an error
)

// openRegular is amdx's pf_open_regular (read-only): no link or reparse point, a regular file only.
func openRegular(path string) (*os.File, error) {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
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

// ownedPrivate is pf_owned_private(path, st, mask) on Windows: by the file's owner and DACL.
func ownedPrivate(path string, _ os.FileInfo, mask os.FileMode) bool {
	return pf.OwnedPrivatePath(path, int(mask))
}

// createExcl makes a new file with the private DACL (you and SYSTEM); os.ErrExist when it is there.
func createExcl(path string) (*os.File, error) {
	f, err := pf.CreatePrivate(path)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) && errors.Is(pe.Err, os.ErrExist) {
			return nil, os.ErrExist
		}
	}
	return f, err
}

// pidRuns is amdx's _agent_host_pid_alive without a start (pf_win_proc_start): a process that can't be opened or
// has exited doesn't run.
func pidRuns(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code == 259
}

// oneLink: the open file has exactly one name.
func oneLink(f *os.File) bool {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) != nil {
		return false
	}
	return info.NumberOfLinks <= 1
}

// ahWriteInDir: Windows writes the agent host's files through cli.WritePrivate after the folder's ACL check
// (ahWritePrivate); this POSIX path is never taken there.
func ahWriteInDir(string, string, []byte, io.Writer) error { return errors.ErrUnsupported }
