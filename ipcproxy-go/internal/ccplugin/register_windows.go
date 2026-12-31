//go:build windows

package ccplugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// assignProcessToJobFunc is overridable in unit tests to verify fail-closed handling (N1).
var assignProcessToJobFunc = windows.AssignProcessToJobObject

func resumeProcessThreads(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)

	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	if err := windows.Thread32First(snap, &te); err != nil {
		return err
	}
	resumed := 0
	for {
		if te.OwnerProcessID == pid {
			th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
			if err != nil {
				return err
			}
			_, rErr := windows.ResumeThread(th)
			_ = windows.CloseHandle(th)
			if rErr != nil {
				return rErr
			}
			resumed++
		}
		if err := windows.Thread32Next(snap, &te); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return err
		}
	}
	if resumed == 0 {
		return fmt.Errorf("no threads found for suspended pid %d", pid)
	}
	return nil
}

func runClaudeStep(ctx context.Context, claude string, step []string) (stdout, stderr string, err error) {
	// Do NOT set JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: closing the job handle after a
	// successful step must not kill surviving grandchildren (N1; matches Python).
	// Instead, terminateJob() is called explicitly only on timeout, cancel, or error.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return "", "", err
	}

	var closeOnce sync.Once
	closeJob := func() {
		closeOnce.Do(func() {
			if job != 0 {
				_ = windows.CloseHandle(job)
				job = 0
			}
		})
	}
	terminateJob := func() {
		if job != 0 {
			_ = windows.TerminateJobObject(job, 1)
			closeJob()
		}
	}
	defer closeJob()

	cmd := exec.Command(claude, step...)
	cmd.Stdin = nil
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_SUSPENDED,
	}
	if err := cmd.Start(); err != nil {
		return "", "", err
	}

	abortSuspended := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		terminateJob()
		_ = cmd.Wait()
	}

	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		abortSuspended()
		return "", "", err
	}
	assignErr := assignProcessToJobFunc(job, h)
	_ = windows.CloseHandle(h)
	if assignErr != nil {
		abortSuspended()
		return "", "", assignErr
	}

	if err := resumeProcessThreads(uint32(cmd.Process.Pid)); err != nil {
		abortSuspended()
		return "", "", err
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	select {
	case err = <-waitDone:
		if errors.Is(err, exec.ErrWaitDelay) {
			err = nil
		}
		outStr, errStr := outBuf.String(), errBuf.String()
		if err != nil && !strings.Contains(strings.ToLower(outStr+"\n"+errStr), "already") {
			terminateJob()
		}
		return outStr, errStr, err
	case <-ctx.Done():
		terminateJob()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-waitDone
		return outBuf.String(), errBuf.String(), ctx.Err()
	}
}
