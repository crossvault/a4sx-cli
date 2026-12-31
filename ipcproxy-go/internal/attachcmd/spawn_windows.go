//go:build windows

package attachcmd

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	createNewProcessGroup  = 0x00000200
	createNoWindow         = 0x08000000
	createBreakawayFromJob = 0x01000000
)

// startDetached starts cmd with no console window, in its own process group, out of this process's job (once more
// without the breakaway when the job forbids it: ERROR_ACCESS_DENIED); files' handles are inherited (only those).
// Each is marked inheritable first (amdx's _pf_win_inheritable): os/exec lists AdditionalInheritedHandles unchanged
// in the child's PROC_THREAD_ATTRIBUTE_HANDLE_LIST, and CreateProcess refuses a non-inheritable handle there
// (ERROR_INVALID_PARAMETER). The handle list still keeps them from every other child.
func startDetached(cmd *exec.Cmd, files []*os.File) error {
	var hs []syscall.Handle
	for _, f := range files {
		h := windows.Handle(f.Fd())
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return err
		}
		hs = append(hs, syscall.Handle(h))
	}
	base := uint32(createNoWindow | createNewProcessGroup)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: base | createBreakawayFromJob, HideWindow: true,
		AdditionalInheritedHandles: hs}
	err := cmd.Start()
	if err != nil && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		*cmd = *cloneCmdWithoutBreakaway(cmd, base, hs)
		return cmd.Start()
	}
	return err
}

func cloneCmdWithoutBreakaway(cmd *exec.Cmd, base uint32, hs []syscall.Handle) *exec.Cmd {
	c2 := exec.Command(cmd.Path, cmd.Args[1:]...)
	c2.Dir = cmd.Dir
	c2.Env, c2.Stdin, c2.Stdout, c2.Stderr = cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr
	c2.SysProcAttr = &syscall.SysProcAttr{CreationFlags: base, HideWindow: true, AdditionalInheritedHandles: hs}
	return c2
}

// openLogAppend opens a log for appending; a new one is created with the private DACL at create time.
func openLogAppend(path string) (*os.File, error) {
	if f, err := pf.CreatePrivate(path); err == nil {
		f.Close()
	}
	return pf.OpenNoFollow(path, os.O_WRONLY|os.O_APPEND, 0)
}

// inheritFD is the handle value the child gets for a file in `files` (Windows handles keep their value).
func inheritFD(_ int, f *os.File) string { return itoa(int(f.Fd())) }

// exitCodeOf is Popen's returncode: the exit code (TerminateProcess's code included).
func exitCodeOf(ps *os.ProcessState) int { return ps.ExitCode() }
