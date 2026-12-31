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
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"golang.org/x/sys/windows"
)

var (
	updateAdvapi32DLL  = windows.NewLazySystemDLL("advapi32.dll")
	procWinAccessCheck = updateAdvapi32DLL.NewProc("AccessCheck")
	procWinMapGenMask  = updateAdvapi32DLL.NewProc("MapGenericMask")
)

type winGenericMapping struct {
	GenericRead    uint32
	GenericWrite   uint32
	GenericExecute uint32
	GenericAll     uint32
}

// defaultRealPathWritable performs a strictly read-only Windows ACL check
// (GetNamedSecurityInfo + AccessCheck) on both the target binary and its parent
// directory so protected locations like C:\Program Files or read-only binaries
// are never falsely reported writable.
func defaultRealPathWritable(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" || strings.ContainsRune(p, 0) {
		return false
	}
	if _, err := os.Stat(p); err != nil {
		return false
	}
	pUTF16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(pUTF16)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_READONLY != 0 {
		return false
	}
	dir := filepath.Dir(p)
	if dir == "" {
		return false
	}
	const winFileAddFile uint32 = 0x0002
	return winACLAllowsWrite(p, windows.FILE_WRITE_DATA) && winACLAllowsWrite(dir, winFileAddFile)
}

func winACLAllowsWrite(target string, desired uint32) bool {
	sd, err := windows.GetNamedSecurityInfo(
		target,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return false
	}
	var procTok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &procTok); err != nil {
		return false
	}
	defer procTok.Close()

	var impTok windows.Token
	if err := windows.DuplicateTokenEx(
		procTok,
		windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY,
		nil,
		windows.SecurityImpersonation,
		windows.TokenImpersonation,
		&impTok,
	); err != nil {
		return false
	}
	defer impTok.Close()

	gm := winGenericMapping{
		GenericRead:    windows.FILE_GENERIC_READ,
		GenericWrite:   windows.FILE_GENERIC_WRITE,
		GenericExecute: windows.FILE_GENERIC_EXECUTE,
		GenericAll:     windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF,
	}
	_, _, _ = procWinMapGenMask.Call(uintptr(unsafe.Pointer(&desired)), uintptr(unsafe.Pointer(&gm)))

	privBuf := make([]byte, 256)
	privLen := uint32(len(privBuf))
	var granted uint32
	var accessStatus uint32
	r1, _, _ := procWinAccessCheck.Call(
		uintptr(unsafe.Pointer(sd)),
		uintptr(impTok),
		uintptr(desired),
		uintptr(unsafe.Pointer(&gm)),
		uintptr(unsafe.Pointer(&privBuf[0])),
		uintptr(unsafe.Pointer(&privLen)),
		uintptr(unsafe.Pointer(&granted)),
		uintptr(unsafe.Pointer(&accessStatus)),
	)
	return r1 != 0 && accessStatus != 0
}

type updateWinJob struct {
	mu sync.Mutex
	h  windows.Handle
}

// newUpdateJob creates a Windows Job Object WITHOUT JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
// so closing the handle after a successful update leaves surviving background
// helpers (such as Codex's restarted background server) running, while timeout
// or cancel can still terminate the entire process tree via TerminateJobObject.
func newUpdateJob() *updateWinJob {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil
	}
	return &updateWinJob{h: h}
}

func (j *updateWinJob) assignPID(pid int) {
	if j == nil || pid <= 0 {
		return
	}
	j.mu.Lock()
	h := j.h
	j.mu.Unlock()
	if h == 0 {
		return
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return
	}
	_ = windows.AssignProcessToJobObject(h, ph)
	_ = windows.CloseHandle(ph)
}

func (j *updateWinJob) closeOnly() {
	if j == nil {
		return
	}
	j.mu.Lock()
	h := j.h
	j.h = 0
	j.mu.Unlock()
	if h == 0 {
		return
	}
	_ = windows.CloseHandle(h)
}

func (j *updateWinJob) terminateAndClose() {
	if j == nil {
		return
	}
	j.mu.Lock()
	h := j.h
	j.h = 0
	j.mu.Unlock()
	if h == 0 {
		return
	}
	_ = windows.TerminateJobObject(h, 1)
	_ = windows.CloseHandle(h)
}

// defaultGracefulCloseUpdateCell stops a verified a4sx-owned CLI cell on Windows
// without relying on WM_CLOSE (console CLI programs have no visible window).
// It opens ONE handle, verifies current-user SID and process creation time on
// that handle, and terminates with exit code 15 (matching a4sx's own
// cli.SignalVerified on Windows).
func defaultGracefulCloseUpdateCell(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("update_cell_stop")
	return stopVerifiedUpdateCellWindows(target)
}

func stopVerifiedUpdateCellWindows(target restartTargetProc) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(target.PID))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return errors.New("process_gone")
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil || code != 259 {
		return nil
	}
	if err := verifyWindowsHandleIdentity(h, target); err != nil {
		return err
	}
	return windows.TerminateProcess(h, 15)
}

// runProgramUpdaterWithWaitDelay executes an allowlisted updater command directly
// (no shell), bounds stdout/stderr pipe drainage via cmd.WaitDelay, and attaches
// a Windows Job Object without KILL_ON_JOB_CLOSE so surviving background helpers
// stay alive after a clean exit while timeout or cancel kills the entire tree.
func runProgramUpdaterWithWaitDelay(
	ctx context.Context,
	waitDelay time.Duration,
	env []string,
	dir string,
	bin string,
	args ...string,
) ([]byte, error) {
	if strings.TrimSpace(bin) == "" || strings.ContainsRune(bin, 0) {
		return nil, errors.New("invalid_updater_bin")
	}
	if waitDelay <= 0 {
		waitDelay = defaultUpdaterWaitDelay
	}

	job := newUpdateJob()
	defer job.closeOnly()

	buf := newLimitedUpdaterBuffer(maxUpdaterOutputBytes)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = nil
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.WaitDelay = waitDelay
	if len(env) > 0 {
		cmd.Env = env
	}
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW,
	}
	cmd.Cancel = func() error {
		job.terminateAndClose()
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if cmd.Process != nil {
		job.assignPID(cmd.Process.Pid)
	}

	err := cmd.Wait()
	out := buf.Bytes()
	if ctx.Err() != nil {
		job.terminateAndClose()
		return out, ctx.Err()
	}
	job.closeOnly()
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		return out, nil
	}
	return out, err
}
