//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"golang.org/x/sys/windows"
)

const winMsgClose = 0x0010

var (
	procEnumWindows              = user32DLL.NewProc("EnumWindows")
	procIsWindowVisible          = user32DLL.NewProc("IsWindowVisible")
	procGetWindowThreadProcessId = user32DLL.NewProc("GetWindowThreadProcessId")
	procPostMessageW             = user32DLL.NewProc("PostMessageW")
)

type winCloseEnumState struct {
	pid  uint32
	sent int
}

var (
	winCloseEnumMu   sync.Mutex
	winCloseEnumCur  *winCloseEnumState
	winCloseEnumOnce sync.Once
	winCloseEnumCB   uintptr
)

// getWinCloseEnumCallback allocates the Windows EnumWindows callback EXACTLY ONCE
// via sync.Once so Go's fixed Windows callback slot table is never leaked.
func getWinCloseEnumCallback() uintptr {
	winCloseEnumOnce.Do(func() {
		winCloseEnumCB = syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
			st := winCloseEnumCur
			if st == nil {
				return 0
			}
			vis, _, _ := procIsWindowVisible.Call(hwnd)
			if vis == 0 {
				return 1
			}
			var wpid uint32
			_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&wpid)))
			if wpid == st.pid {
				r1, _, _ := procPostMessageW.Call(hwnd, winMsgClose, 0, 0)
				if r1 != 0 {
					st.sent++
				}
			}
			return 1
		})
	})
	return winCloseEnumCB
}

// verifyWindowsHandleIdentity verifies owner SID and process creation time on an open handle.
func verifyWindowsHandleIdentity(h windows.Handle, target restartTargetProc) error {
	if target.PID <= 0 || target.StartTimeUnixNano <= 0 {
		return errors.New("pid_start_time_mismatch")
	}
	mySID := defaultCurrentUserID()
	if mySID == "" {
		return errors.New("owner_mismatch")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return errors.New("owner_mismatch")
	}
	tu, err := tok.GetTokenUser()
	_ = tok.Close()
	if err != nil || tu == nil || tu.User.Sid == nil || !strings.EqualFold(tu.User.Sid.String(), mySID) {
		return errors.New("owner_mismatch")
	}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return errors.New("pid_start_time_mismatch")
	}
	if creation.Nanoseconds() != target.StartTimeUnixNano {
		return errors.New("pid_start_time_mismatch")
	}
	return nil
}

// postWMCloseToPID posts WM_CLOSE ONLY to visible top-level windows belonging to pid.
func postWMCloseToPID(pid uint32) int {
	winCloseEnumMu.Lock()
	defer winCloseEnumMu.Unlock()
	st := &winCloseEnumState{pid: pid}
	winCloseEnumCur = st
	defer func() { winCloseEnumCur = nil }()
	cb := getWinCloseEnumCallback()
	_, _, _ = procEnumWindows.Call(cb, 0)
	return st.sent
}

// defaultGracefulCloseApp posts WM_CLOSE ONLY to visible top-level windows belonging
// to the verified PID on Windows (never TerminateProcess!). When 0 visible windows
// are reached, returns errNoVisibleWindow so callers never route to "End anyway".
func defaultGracefulCloseApp(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("app_restart_close")
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(target.PID))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return errProcessGone
		}
		return err
	}
	defer windows.CloseHandle(h)
	if err := verifyWindowsHandleIdentity(h, target); err != nil {
		return err
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err == nil && exitCode != 259 {
		return errProcessGone
	}
	if closedCount := postWMCloseToPID(uint32(target.PID)); closedCount == 0 {
		if err := windows.GetExitCodeProcess(h, &exitCode); err == nil && exitCode != 259 {
			return errProcessGone
		}
		return errNoVisibleWindow
	}
	return nil
}

// defaultGracefulCloseClaude sends graceful WM_CLOSE to visible windows for the
// verified a4sx-owned CLI cell PID (never TerminateProcess!).
func defaultGracefulCloseClaude(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("claude_restart_close")
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(target.PID))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return errProcessGone
		}
		return err
	}
	defer windows.CloseHandle(h)
	if err := verifyWindowsHandleIdentity(h, target); err != nil {
		return err
	}
	if closedCount := postWMCloseToPID(uint32(target.PID)); closedCount == 0 {
		return errNoVisibleWindow
	}
	return nil
}

// defaultForceEndProc terminates a verified PID ONLY after the user confirmed the
// second question, re-verifying owner SID and creation time on the opened handle
// right before calling TerminateProcess.
func defaultForceEndProc(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("proc_force_end")
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(target.PID))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(h)
	if err := verifyWindowsHandleIdentity(h, target); err != nil {
		return err
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err == nil && exitCode != 259 {
		return nil
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		if gerr := windows.GetExitCodeProcess(h, &exitCode); gerr == nil && exitCode != 259 {
			return nil
		}
		return err
	}
	return nil
}

// defaultRelaunchApp starts the exact previously-running executable path on Windows
// with a4sx environment variables and secrets scrubbed.
func defaultRelaunchApp(_ context.Context, spec AppRelaunchSpec) error {
	install.BlockRealInTests("app_restart_relaunch")
	exe := strings.TrimSpace(spec.ExePath)
	if exe == "" || !filepath.IsAbs(exe) || strings.ContainsRune(exe, 0) {
		return errors.New("invalid_exe_path")
	}
	if _, err := os.Stat(exe); err != nil {
		return err
	}
	cmd := exec.Command(exe)
	if len(spec.Env) > 0 {
		cmd.Env = scrubA4SXEnv(spec.Env)
	} else {
		cmd.Env = scrubA4SXEnv(os.Environ())
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winDetachedBaseFlags,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
