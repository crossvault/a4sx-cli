//go:build windows

package harness

import (
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const winStillActive = 259 // STILL_ACTIVE

// Test hooks for verifying CREATE_SUSPENDED failure cleanup paths without needing kernel fault injection.
var (
	grokAssignJobHook    = windows.AssignProcessToJobObject
	grokResumeThreadHook = windows.ResumeThread
)

// grokSysProcAttr isolates the bridge in its own Windows process group so console Ctrl+C events
// sent to our process group do not reach it (matching start_new_session=True on POSIX), and
// suppresses flashing console windows via HideWindow + CREATE_NO_WINDOW.
func grokSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW,
	}
}

// grokProc tracks a Windows Job Object (and optional duplicated PROCESS_TERMINATE handle) holding
// the bridge subprocess tree so teardown terminates both the bridge and any descendants it spawned.
type grokProc struct {
	mu   sync.Mutex
	job  windows.Handle
	proc windows.Handle
}

func newKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// grokStartCmd starts `exe agent --leader stdio` suspended (CREATE_SUSPENDED), assigns the new
// process to a fresh KILL_ON_JOB_CLOSE Job Object before any child instruction executes, and only
// then resumes its primary thread. On AssignProcessToJobObject or ResumeThread failure, the
// suspended child is terminated and all handles are closed cleanly so no grandchild can escape.
func grokStartCmd(exe, home, auth string) (*exec.Cmd, *grokProc, io.WriteCloser, io.ReadCloser, func(), error) {
	exePath, err := exec.LookPath(exe)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	appName, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	args := []string{exePath, "agent", "--leader", "stdio"}
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	env := GrokBridgeEnv(home, auth, os.Environ())
	envBlock, err := createWinEnvBlock(env)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}

	job, err := newKillOnCloseJob()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	closeJob := true
	defer func() {
		if closeJob {
			_ = windows.CloseHandle(job)
		}
	}()

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, nil, nil, nil, nil, err
	}
	nulFile, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, nil, nil, nil, nil, err
	}
	closeParentPipes := true
	defer func() {
		if closeParentPipes {
			_ = stdinW.Close()
			_ = stdoutR.Close()
		}
	}()

	inheritHandles := []windows.Handle{
		windows.Handle(stdinR.Fd()),
		windows.Handle(stdoutW.Fd()),
		windows.Handle(nulFile.Fd()),
	}
	for _, h := range inheritHandles {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			_ = stdinR.Close()
			_ = stdoutW.Close()
			_ = nulFile.Close()
			return nil, nil, nil, nil, nil, err
		}
	}

	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		_ = stdinR.Close()
		_ = stdoutW.Close()
		_ = nulFile.Close()
		return nil, nil, nil, nil, nil, err
	}
	if err := al.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&inheritHandles[0]),
		uintptr(len(inheritHandles))*unsafe.Sizeof(inheritHandles[0]),
	); err != nil {
		al.Delete()
		_ = stdinR.Close()
		_ = stdoutW.Close()
		_ = nulFile.Close()
		return nil, nil, nil, nil, nil, err
	}

	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = inheritHandles[0]
	si.StdOutput = inheritHandles[1]
	si.StdErr = inheritHandles[2]
	si.ProcThreadAttributeList = al.List()

	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_SUSPENDED |
		windows.CREATE_NEW_PROCESS_GROUP |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.EXTENDED_STARTUPINFO_PRESENT)
	err = windows.CreateProcess(
		appName,
		cmdLine,
		nil,
		nil,
		true,
		flags,
		&envBlock[0],
		nil,
		&si.StartupInfo,
		&pi,
	)
	runtime.KeepAlive(inheritHandles)
	runtime.KeepAlive(envBlock)
	al.Delete()
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = nulFile.Close()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}

	// Process is created suspended: assign to Job Object before resuming its main thread.
	if err := grokAssignJobHook(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, nil, nil, nil, nil, err
	}

	curProc := windows.CurrentProcess()
	var termHandle windows.Handle
	if err := windows.DuplicateHandle(curProc, pi.Process, curProc, &termHandle, windows.PROCESS_TERMINATE, false, 0); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, nil, nil, nil, nil, err
	}

	if _, err := grokResumeThreadHook(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(termHandle)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, nil, nil, nil, nil, err
	}
	_ = windows.CloseHandle(pi.Thread)

	closeJob = false
	closeParentPipes = false
	waitHandle := pi.Process
	waitFn := func() {
		defer windows.CloseHandle(waitHandle)
		_, _ = windows.WaitForSingleObject(waitHandle, windows.INFINITE)
	}
	cmd := &exec.Cmd{
		Path:    exePath,
		Args:    args,
		Env:     env,
		Process: &os.Process{Pid: int(pi.ProcessId)},
	}
	return cmd, &grokProc{job: job, proc: termHandle}, stdinW, stdoutR, waitFn, nil
}

func createWinEnvBlock(env []string) ([]uint16, error) {
	sorted := append([]string(nil), env...)
	slices.SortFunc(sorted, func(a, b string) int {
		ka, _, _ := strings.Cut(a, "=")
		kb, _, _ := strings.Cut(b, "=")
		return strings.Compare(strings.ToUpper(ka), strings.ToUpper(kb))
	})
	var out []uint16
	for _, kv := range sorted {
		if strings.IndexByte(kv, 0) >= 0 {
			return nil, windows.ERROR_INVALID_PARAMETER
		}
		out = append(out, utf16.Encode([]rune(kv))...)
		out = append(out, 0)
	}
	if len(out) == 0 {
		out = append(out, 0)
	}
	out = append(out, 0)
	return out, nil
}

// grokAttach creates an anonymous Job Object with KILL_ON_JOB_CLOSE and assigns p to it.
// Returns nil if job creation or assignment fails (end falls back to process-tree termination).
func grokAttach(p *os.Process) *grokProc {
	if p == nil || p.Pid <= 0 || int64(p.Pid) > math.MaxUint32 {
		return nil
	}
	job, err := newKillOnCloseJob()
	if err != nil {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		_ = windows.CloseHandle(job)
		return nil
	}
	return &grokProc{job: job}
}

func (gp *grokProc) end(p *os.Process, hard bool) {
	if gp != nil {
		gp.mu.Lock()
		job := gp.job
		ph := gp.proc
		if job != 0 && windows.TerminateJobObject(job, 1) == nil {
			if ph != 0 {
				_ = windows.TerminateProcess(ph, 1)
			}
			gp.mu.Unlock()
			if ph == 0 && p != nil {
				_ = p.Kill()
			}
			return
		}
		if ph != 0 {
			if p != nil && p.Pid > 0 {
				terminateDescendants(p.Pid)
			}
			_ = windows.TerminateProcess(ph, 1)
			gp.mu.Unlock()
			return
		}
		gp.mu.Unlock()
	}
	grokEnd(p, hard)
}

func (gp *grokProc) release() {
	if gp == nil {
		return
	}
	gp.mu.Lock()
	job := gp.job
	ph := gp.proc
	gp.job = 0
	gp.proc = 0
	gp.mu.Unlock()
	if job != 0 {
		_ = windows.CloseHandle(job)
	}
	if ph != 0 {
		_ = windows.CloseHandle(ph)
	}
}

// grokEnd stops p and any same-user descendant processes on Windows (fallback when no Job Object
// is attached, or in direct calls matching grokproc_unix.go).
func grokEnd(p *os.Process, _ bool) {
	if p == nil || p.Pid <= 0 || int64(p.Pid) > math.MaxUint32 {
		return
	}
	terminateDescendants(p.Pid)
	_ = p.Kill()
}

func terminateDescendants(rootPID int) {
	if rootPID <= 4 || int64(rootPID) > math.MaxUint32 {
		return
	}
	meStr, err := pf.UserSID()
	if err != nil || meStr == "" {
		return
	}
	meSID, err := windows.StringToSid(meStr)
	if err != nil || meSID == nil {
		return
	}
	rootStartStr, err := pf.ProcStart(rootPID)
	if err != nil {
		return
	}
	rootStart, err := strconv.ParseUint(rootStartStr, 10, 64)
	if err != nil || rootStart == 0 {
		return
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := windows.Process32First(snap, &e); err != nil {
		return
	}
	ppidOf := make(map[uint32]uint32, 256)
	for {
		ppidOf[e.ProcessID] = e.ParentProcessID
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	rootU32 := uint32(rootPID)
	selfU32 := uint32(os.Getpid())
	for pid := range ppidOf {
		if pid <= 4 || pid == rootU32 || pid == selfU32 {
			continue
		}
		// Fast in-memory parent walk; record intermediate ancestors between pid and rootPID.
		var ancestors []uint32
		cur := pid
		found := false
		for i := 0; i < 64; i++ {
			if cur <= 4 {
				break
			}
			parent, ok := ppidOf[cur]
			if !ok || parent == cur {
				break
			}
			if parent == rootU32 {
				found = true
				break
			}
			ancestors = append(ancestors, parent)
			cur = parent
		}
		if !found {
			continue
		}
		terminateVerifiedDescendant(pid, ancestors, rootStart, meSID)
	}
}

// terminateVerifiedDescendant opens candidate pid ONCE with PROCESS_TERMINATE |
// PROCESS_QUERY_LIMITED_INFORMATION, verifies on that SAME handle that it is still active,
// belongs to meSID (EqualSid), and has a creation FILETIME monotonically >= rootStart along
// its ancestor chain, and terminates that exact handle (eliminating reopen TOCTOU).
func terminateVerifiedDescendant(pid uint32, ancestors []uint32, rootStart uint64, meSID *windows.SID) {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)

	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil || code != winStillActive {
		return
	}

	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return
	}
	u, err := tok.GetTokenUser()
	_ = tok.Close()
	if err != nil || u == nil || u.User.Sid == nil || !u.User.Sid.Equals(meSID) {
		return
	}

	var ct, et, kt, ut windows.Filetime
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return
	}
	candStart := (uint64(ct.HighDateTime) << 32) | uint64(ct.LowDateTime)
	if candStart == 0 || candStart < rootStart {
		return
	}
	prevStart := candStart
	for _, apid := range ancestors {
		s, err := pf.ProcStart(int(apid))
		if err != nil {
			return
		}
		ast, err := strconv.ParseUint(s, 10, 64)
		if err != nil || ast == 0 || ast > prevStart {
			return
		}
		prevStart = ast
	}
	if rootStart > prevStart {
		return
	}
	_ = windows.TerminateProcess(h, 1)
}

// grokLiveWhy verifies on a single open process handle (TOCTOU-free against PID reuse) that pid is:
//  1. alive (not exited),
//  2. matching expected creation FILETIME start when start != nil && *start > 0,
//  3. owned by the current user SID (pf.UserSID), and
//  4. running an executable whose basename is grok.exe (case-insensitive via QueryFullProcessImageName).
//
// Returns "" when valid, "leader_missing" when the PID does not exist or has exited, and "leader_owner"
// on any ownership, image-name, start-time, or access verification failure.
func grokLiveWhy(pid int, start *int64) string {
	if pid <= 0 || int64(pid) > math.MaxUint32 {
		return "leader_owner"
	}
	if _, err := pfUid(); err != nil {
		return "leader_owner"
	}
	me, err := pf.UserSID()
	if err != nil || me == "" {
		return "leader_owner"
	}
	if start != nil && *start < 0 {
		return "leader_owner"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return "leader_missing"
		}
		return "leader_owner"
	}
	defer windows.CloseHandle(h)
	if w, err := windows.WaitForSingleObject(h, 0); err != nil || w != uint32(windows.WAIT_TIMEOUT) {
		return "leader_missing"
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil || code != winStillActive {
		return "leader_missing"
	}
	var ct, et, kt, ut windows.Filetime
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return "leader_owner"
	}
	ft := (uint64(ct.HighDateTime) << 32) | uint64(ct.LowDateTime)
	if start != nil && *start > 0 && uint64(*start) != ft {
		return "leader_owner"
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "leader_owner"
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil || u.User.Sid.String() != me {
		return "leader_owner"
	}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil || n == 0 {
		return "leader_owner"
	}
	exe := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(filepath.Base(exe), "grok.exe") {
		return "leader_owner"
	}
	return ""
}

// grokLive reports whether pid is a live grok.exe process owned by the current user SID
// (and matching start creation FILETIME when start != nil && *start > 0).
func grokLive(pid int, start *int64) bool {
	return grokLiveWhy(pid, start) == ""
}
