//go:build windows

package cli

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
)

// attachUITokenFilePlatform marks r inheritable and adds its HANDLE to cmd.SysProcAttr.AdditionalInheritedHandles
// while preserving any existing SysProcAttr flags (e.g. HideWindow / CreationFlags).
// Returns A4SX_UI_TOKEN_HANDLE and the decimal Windows HANDLE value (NOT fd 3).
func attachUITokenFilePlatform(cmd *exec.Cmd, r *os.File) (envName, envVal string, err error) {
	h := windows.Handle(r.Fd())
	if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return "", "", err
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.AdditionalInheritedHandles = append(cmd.SysProcAttr.AdditionalInheritedHandles, syscall.Handle(h))
	return EnvUITokenHandle, strconv.FormatUint(uint64(h), 10), nil
}

// closeOnExecUITokenFD is a no-op on Windows because pipe handles are closed immediately
// after reading via os.NewFile(...).Close() and are not marked inheritable on the child.
func closeOnExecUITokenFD(uint64) {}
