//go:build windows

package status

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
)

// hideConsole: amdx runs without a console window (CREATE_NO_WINDOW).
func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

// isElevated reports whether the current Windows process token is elevated (Administrator).
func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// procStart is the process's creation time as the FILETIME integer Claude Code and a4sx record (procStart,
// proc_start), or "" when it isn't running.
func procStart(pid int) string {
	if pid <= 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) == nil && code != 259 { // STILL_ACTIVE
		return ""
	}
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return ""
	}
	return strconv.FormatUint(uint64(c.HighDateTime)<<32|uint64(c.LowDateTime), 10)
}

// procCmdline returns a best-effort non-secret executable path for pid using PROCESS_QUERY_LIMITED_INFORMATION.
func procCmdline(pid int) string {
	if pid <= 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// windowsExplorerPath resolves explorer.exe inside the Windows directory (GetWindowsDirectoryW)
// so PATH or CWD hijacking cannot intercept folder opens.
func windowsExplorerPath() (string, error) {
	dir, err := windows.GetWindowsDirectory()
	if err != nil {
		return "", internalErr("resolve Windows directory: " + err.Error())
	}
	if dir == "" {
		return "", internalErr("resolve Windows directory: empty path")
	}
	return filepath.Join(dir, "explorer.exe"), nil
}

// windowsRundll32Path resolves rundll32.exe inside System32 (GetSystemDirectoryW)
// so PATH or CWD hijacking cannot intercept browser URL opens.
func windowsRundll32Path() (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", internalErr("resolve System32 directory: " + err.Error())
	}
	if dir == "" {
		return "", internalErr("resolve System32 directory: empty path")
	}
	return filepath.Join(dir, "rundll32.exe"), nil
}
