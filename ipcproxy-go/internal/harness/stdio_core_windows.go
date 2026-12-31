//go:build windows

package harness

import (
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

type stdioProc interface {
	kill()
	release()
}

type stdioWinProc struct {
	job  windows.Handle
	proc windows.Handle
}

func (p *stdioWinProc) kill() {
	if p == nil {
		return
	}
	if p.job != 0 {
		_ = windows.TerminateJobObject(p.job, 1)
	}
	if p.proc != 0 {
		_ = windows.TerminateProcess(p.proc, 1)
	}
}

func (p *stdioWinProc) release() {
	if p == nil {
		return
	}
	if p.job != 0 {
		_ = windows.CloseHandle(p.job)
		p.job = 0
	}
	if p.proc != 0 {
		_ = windows.CloseHandle(p.proc)
		p.proc = 0
	}
}

func stdioStartProcFlags() uint32 {
	return uint32(windows.CREATE_SUSPENDED |
		windows.CREATE_NEW_PROCESS_GROUP |
		windows.CREATE_NO_WINDOW |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.EXTENDED_STARTUPINFO_PRESENT)
}

// stdioStartProc launches exe with args as a direct child in a fresh Windows Job Object
// (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) using CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread
// so no descendant can escape even on crash or force-close.
func stdioStartProc(exe string, args []string, cwd string, env []string, stderr io.Writer) (int, stdioProc, io.WriteCloser, io.ReadCloser, func(), error) {
	exePath, err := exec.LookPath(exe)
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	appName, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	fullArgs := make([]string, 0, len(args)+1)
	fullArgs = append(fullArgs, exePath)
	fullArgs = append(fullArgs, args...)
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(fullArgs))
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	var curDir *uint16
	if cwd != "" {
		curDir, err = windows.UTF16PtrFromString(cwd)
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
	}
	envBlock, err := createWinEnvBlock(pf.NoCurrentDirPrograms(append([]string{}, env...)))
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}

	job, err := newKillOnCloseJob()
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	closeJob := true
	defer func() {
		if closeJob {
			_ = windows.CloseHandle(job)
		}
	}()

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return 0, nil, nil, nil, nil, err
	}

	var stderrR, stderrW *os.File
	if stderr != nil {
		stderrR, stderrW, err = os.Pipe()
		if err != nil {
			_ = stdinR.Close()
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			return 0, nil, nil, nil, nil, err
		}
	} else {
		stderrW, err = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			_ = stdinR.Close()
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			return 0, nil, nil, nil, nil, err
		}
	}

	cleanupPipes := func() {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrW.Close()
		if stderrR != nil {
			_ = stderrR.Close()
		}
	}

	inheritHandles := []windows.Handle{
		windows.Handle(stdinR.Fd()),
		windows.Handle(stdoutW.Fd()),
		windows.Handle(stderrW.Fd()),
	}
	for _, h := range inheritHandles {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			cleanupPipes()
			return 0, nil, nil, nil, nil, err
		}
	}

	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		cleanupPipes()
		return 0, nil, nil, nil, nil, err
	}
	if err := al.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&inheritHandles[0]),
		uintptr(len(inheritHandles))*unsafe.Sizeof(inheritHandles[0]),
	); err != nil {
		al.Delete()
		cleanupPipes()
		return 0, nil, nil, nil, nil, err
	}

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = inheritHandles[0]
	si.StdOutput = inheritHandles[1]
	si.StdErr = inheritHandles[2]
	si.ProcThreadAttributeList = al.List()

	var pi windows.ProcessInformation
	flags := stdioStartProcFlags()
	err = windows.CreateProcess(
		appName,
		cmdLine,
		nil,
		nil,
		true,
		flags,
		&envBlock[0],
		curDir,
		&si.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(inheritHandles)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(curDir)
	al.Delete()
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if err != nil {
		_ = stdinW.Close()
		_ = stdoutR.Close()
		if stderrR != nil {
			_ = stderrR.Close()
		}
		return 0, nil, nil, nil, nil, err
	}

	if err := grokAssignJobHook(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		if stderrR != nil {
			_ = stderrR.Close()
		}
		return 0, nil, nil, nil, nil, err
	}

	curProc := windows.CurrentProcess()
	var termHandle windows.Handle
	if err := windows.DuplicateHandle(curProc, pi.Process, curProc, &termHandle, windows.PROCESS_TERMINATE, false, 0); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		if stderrR != nil {
			_ = stderrR.Close()
		}
		return 0, nil, nil, nil, nil, err
	}

	if _, err := grokResumeThreadHook(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(termHandle)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = stdinW.Close()
		_ = stdoutR.Close()
		if stderrR != nil {
			_ = stderrR.Close()
		}
		return 0, nil, nil, nil, nil, err
	}
	_ = windows.CloseHandle(pi.Thread)

	var stderrDone chan struct{}
	if stderrR != nil {
		stderrDone = make(chan struct{})
		go func() {
			defer close(stderrDone)
			_, _ = io.Copy(stderr, stderrR)
			if c, ok := stderr.(io.Closer); ok {
				_ = c.Close()
			}
			_ = stderrR.Close()
		}()
	}

	closeJob = false
	waitHandle := pi.Process
	waitFn := func() {
		defer windows.CloseHandle(waitHandle)
		_, _ = windows.WaitForSingleObject(waitHandle, windows.INFINITE)
		if stderrDone != nil {
			timer := time.NewTimer(1 * time.Second)
			select {
			case <-stderrDone:
				timer.Stop()
			case <-timer.C:
				_ = stderrR.Close()
				<-stderrDone
			}
		}
	}
	return int(pi.ProcessId), &stdioWinProc{job: job, proc: termHandle}, stdinW, stdoutR, waitFn, nil
}
