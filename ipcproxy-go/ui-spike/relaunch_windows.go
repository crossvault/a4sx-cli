//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"golang.org/x/sys/windows"
)

const (
	winDetachedBaseFlags      uint32 = windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS
	winDetachedBreakawayFlags uint32 = winDetachedBaseFlags | windows.CREATE_BREAKAWAY_FROM_JOB
	winStillActive            uint32 = 259
	winMBOK                   uint32 = 0x00000000
	winMBIconWarning          uint32 = 0x00000030
)

var (
	user32DLL       = windows.NewLazySystemDLL("user32.dll")
	procMessageBoxW = user32DLL.NewProc("MessageBoxW")
)

func startDetachedWindows(exe string, args []string, startFn func(exe string, args []string, creationFlags uint32) error) error {
	err := startFn(exe, args, winDetachedBreakawayFlags)
	if err != nil && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return startFn(exe, args, winDetachedBaseFlags)
	}
	return err
}

func isReparsePointPath(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func startDetachedSelf(exe string, args []string) error {
	install.BlockRealInTests("app restart")
	if err := validateExistingRegularNonSymlink(exe, "windows"); err != nil {
		return err
	}
	return startDetachedWindows(exe, args, func(exe string, args []string, creationFlags uint32) error {
		cmd := exec.Command(exe, args...)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: creationFlags,
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
		return nil
	})
}

// waitForProcessExit waits on the real Windows process handle via OpenProcess + WaitForSingleObject
// up to maxWait. Returns true if the process exited (or was already gone), false if timed out.
func waitForProcessExit(pid int, maxWait time.Duration) bool {
	if pid <= 0 || pid == os.Getpid() {
		return true
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return true
		}
		if !status.ProcessAlive(pid) {
			return true
		}
		return pollProcessExit(pid, maxWait, status.ProcessAlive)
	}
	defer windows.CloseHandle(h)

	if maxWait <= 0 {
		var code uint32
		return windows.GetExitCodeProcess(h, &code) == nil && code != winStillActive
	}

	deadline := time.Now().Add(maxWait)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			var code uint32
			return windows.GetExitCodeProcess(h, &code) == nil && code != winStillActive
		}
		ms := rem.Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		if ms >= int64(windows.INFINITE) {
			ms = int64(windows.INFINITE) - 1
		}
		event, waitErr := windows.WaitForSingleObject(h, uint32(ms))
		switch event {
		case windows.WAIT_OBJECT_0, windows.WAIT_ABANDONED:
			return true
		case uint32(windows.WAIT_TIMEOUT):
			var code uint32
			if windows.GetExitCodeProcess(h, &code) == nil && code != winStillActive {
				return true
			}
			if time.Now().Before(deadline) {
				continue
			}
			return false
		default:
			_ = waitErr
			var code uint32
			if windows.GetExitCodeProcess(h, &code) == nil && code != winStillActive {
				return true
			}
			return pollProcessExit(pid, time.Until(deadline), status.ProcessAlive)
		}
	}
}

func showRestartTimeoutAlert(title, body string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, body)
	titlePtr, err1 := windows.UTF16PtrFromString(title)
	bodyPtr, err2 := windows.UTF16PtrFromString(body)
	if err1 != nil || err2 != nil {
		return
	}
	_, _, _ = procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(bodyPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		uintptr(winMBOK|winMBIconWarning),
	)
}
