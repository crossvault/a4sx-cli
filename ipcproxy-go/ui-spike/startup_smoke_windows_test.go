//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"golang.org/x/sys/windows"
)

const (
	smokeStartupTimeout  = 20 * time.Second
	smokeSecondInstWait  = 15 * time.Second
	smokeCleanupWait     = 5 * time.Second
	smokePollInterval    = 100 * time.Millisecond
	smokeWindowCheckWait = 2 * time.Second
)

var (
	smokeUser32                 = windows.NewLazySystemDLL("user32.dll")
	procSmokeEnumWindows        = smokeUser32.NewProc("EnumWindows")
	procSmokeGetWindowThreadPID = smokeUser32.NewProc("GetWindowThreadProcessId")
	procSmokeIsWindowVisible    = smokeUser32.NewProc("IsWindowVisible")
	procSmokeGetWindowTextW     = smokeUser32.NewProc("GetWindowTextW")
	procSmokeGetClassNameW      = smokeUser32.NewProc("GetClassNameW")
	procSmokeGetProcWinStation  = smokeUser32.NewProc("GetProcessWindowStation")
	procSmokeGetUserObjectInfoW = smokeUser32.NewProc("GetUserObjectInformationW")
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type smokeEnv struct {
	root        string
	stateDir    string
	userProfile string
	tempDir     string
	timingFile  string
	markerPath  string
	noCLIBin    string
	env         []string
}

func buildIsolatedSmokeEnv(baseEnv []string, root string) []string {
	stateDir := filepath.Join(root, "state")
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	localAppData := filepath.Join(root, "localappdata")
	appData := filepath.Join(root, "appdata")
	userProfile := filepath.Join(root, "userprofile")
	tempDir := filepath.Join(root, "temp")
	claudeDir := filepath.Join(root, "claude")
	emptyBinDir := filepath.Join(root, "bin")

	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	minimalPath := strings.Join([]string{
		emptyBinDir,
		filepath.Join(sysRoot, "System32"),
		sysRoot,
	}, ";")

	const closedLoopback = "http://127.0.0.1:1"
	overrides := map[string]string{
		"XDG_STATE_HOME":    stateDir,
		"XDG_CONFIG_HOME":   configDir,
		"XDG_DATA_HOME":     dataDir,
		"LOCALAPPDATA":      localAppData,
		"APPDATA":           appData,
		"USERPROFILE":       userProfile,
		"HOME":              userProfile,
		"TEMP":              tempDir,
		"TMP":               tempDir,
		"CLAUDE_CONFIG_DIR": claudeDir,
		"PATH":              minimalPath,
		// Point any server/update endpoints and outbound proxies at a closed loopback port.
		"A4SX_BASE":          closedLoopback,
		"A4SX_BASE_URL":      closedLoopback,
		"A4SX_SERVER_URL":    closedLoopback,
		"AGENT_MDX_BASE":     closedLoopback,
		"AGENT_MDX_BASE_URL": closedLoopback,
		"HTTP_PROXY":         closedLoopback,
		"HTTPS_PROXY":        closedLoopback,
		"ALL_PROXY":          closedLoopback,
		"NO_PROXY":           "wails.localhost,127.0.0.1,localhost",
	}

	var env []string
	for _, kv := range baseEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if strings.HasPrefix(upper, "A4SX_") ||
			strings.HasPrefix(upper, "AMDX_") ||
			strings.HasPrefix(upper, "AGENT_MDX_") {
			continue
		}
		if _, replaced := overrides[upper]; replaced {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrides {
		env = append(env, k+"="+v)
	}
	return env
}

func newIsolatedSmokeEnv(t *testing.T) smokeEnv {
	t.Helper()
	root, err := os.MkdirTemp("", "a4sx-mesh-smoke-*")
	if err != nil {
		t.Fatalf("create isolated smoke dir: %v", err)
	}
	for _, sub := range []string{"state", "config", "data", "localappdata", "appdata", "userprofile", "temp", "claude", "bin"} {
		d := filepath.Join(root, sub)
		if err := os.MkdirAll(d, 0o700); err != nil {
			_ = os.RemoveAll(root)
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	t.Cleanup(func() {
		removeDirWithRetry(root, 4*time.Second)
	})

	tempDir := filepath.Join(root, "temp")
	stateDir := filepath.Join(root, "state")
	userProfile := filepath.Join(root, "userprofile")
	instanceID := singleInstanceIDForStateHome(stateDir, userProfile, "windows")
	return smokeEnv{
		root:        root,
		stateDir:    stateDir,
		userProfile: userProfile,
		tempDir:     tempDir,
		timingFile:  filepath.Join(stateDir, "a4sx", "logs", "a4sx-mesh-timing.txt"),
		markerPath:  shuttingDownMarkerPath(filepath.Join(stateDir, "a4sx"), instanceID),
		noCLIBin:    filepath.Join(root, "bin", "missing-a4sx.exe"),
		env:         buildIsolatedSmokeEnv(os.Environ(), root),
	}
}

func removeDirWithRetry(dir string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for {
		err := os.RemoveAll(dir)
		if err == nil || os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type smokeProcess struct {
	cmd      *exec.Cmd
	pid      int
	job      windows.Handle
	out      *lockedBuffer
	done     chan error
	stopOnce sync.Once
}

func startSmokeProcess(t *testing.T, exe string, senv smokeEnv, args ...string) *smokeProcess {
	t.Helper()

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("CreateJobObject: %v", err)
	}
	var limitInfo windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limitInfo.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limitInfo)),
		uint32(unsafe.Sizeof(limitInfo)),
	); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("SetInformationJobObject: %v", err)
	}

	fullArgs := append([]string{"--a4sx-bin", senv.noCLIBin}, args...)
	out := &lockedBuffer{}
	cmd := exec.Command(exe, fullArgs...)
	cmd.Dir = senv.root
	cmd.Env = senv.env
	cmd.Stdout = out
	cmd.Stderr = out

	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("start %s %v: %v", exe, fullArgs, err)
	}

	pid := cmd.Process.Pid
	hProc, oerr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if oerr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = windows.CloseHandle(job)
		t.Fatalf("OpenProcess(pid=%d) for Job Object assignment failed: %v", pid, oerr)
	}
	assignErr := windows.AssignProcessToJobObject(job, hProc)
	_ = windows.CloseHandle(hProc)
	if assignErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = windows.CloseHandle(job)
		t.Fatalf("AssignProcessToJobObject(pid=%d) failed: %v", pid, assignErr)
	}

	p := &smokeProcess{
		cmd:  cmd,
		pid:  pid,
		job:  job,
		out:  out,
		done: make(chan error, 1),
	}
	go func() {
		p.done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		p.Stop()
	})
	return p
}

func (p *smokeProcess) Stop() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		if p.job != 0 {
			_ = windows.TerminateJobObject(p.job, 1)
			_ = windows.CloseHandle(p.job)
			p.job = 0
		}
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		select {
		case <-p.done:
		case <-time.After(smokeCleanupWait):
		}
	})
}

func (p *smokeProcess) combinedOutput(timingFile string) (stderrOut, timingOut, combined string) {
	stderrOut = p.out.String()
	if b, err := os.ReadFile(timingFile); err == nil {
		raw := string(b)
		// Only attribute the shared timing file to p when its header matches p.pid so a
		// replacement instance never matches stale startup marks left behind by a previous PID.
		pidTag := fmt.Sprintf(" pid %d\n", p.pid)
		if strings.Contains(raw, pidTag) {
			timingOut = raw
		}
	}
	combined = stderrOut + "\n" + timingOut
	return stderrOut, timingOut, combined
}

// findProcessesByExePath returns all live PIDs whose full image path matches exePath (case-insensitive).
// Because smoke tests build into a unique t.TempDir(), this strictly inspects ONLY the test binary and
// never touches or interferes with any host a4sx-mesh.exe instance.
func findProcessesByExePath(exePath string) []int {
	wantPath := strings.ToLower(filepath.Clean(exePath))
	if abs, err := filepath.Abs(wantPath); err == nil {
		wantPath = strings.ToLower(filepath.Clean(abs))
	}
	wantBase := strings.ToLower(filepath.Base(wantPath))

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}
	var pids []int
	for {
		name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if name == wantBase {
			pid := int(pe.ProcessID)
			if h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID); oerr == nil {
				var code uint32
				stillAlive := windows.GetExitCodeProcess(h, &code) == nil && code == winStillActive
				buf := make([]uint16, 1024)
				sz := uint32(len(buf))
				if stillAlive && windows.QueryFullProcessImageName(h, 0, &buf[0], &sz) == nil && sz > 0 {
					got := strings.ToLower(filepath.Clean(windows.UTF16ToString(buf[:sz])))
					if got == wantPath {
						pids = append(pids, pid)
					}
				}
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return pids
}

func waitForProcessListMatch(exePath string, wantPID int, timeout time.Duration) []int {
	deadline := time.Now().Add(timeout)
	for {
		pids := findProcessesByExePath(exePath)
		if wantPID == 0 && len(pids) == 0 {
			return pids
		}
		if wantPID > 0 && len(pids) == 1 && pids[0] == wantPID {
			return pids
		}
		if time.Now().After(deadline) {
			return pids
		}
		time.Sleep(smokePollInterval)
	}
}

func parsePreviousPIDWaitedMS(output string, prevPID int) (int64, bool) {
	needle := fmt.Sprintf("previous pid %d exited after ", prevPID)
	idx := strings.Index(output, needle)
	if idx < 0 {
		return 0, false
	}
	rest := output[idx+len(needle):]
	msStr, _, ok := strings.Cut(rest, " ms")
	if !ok {
		return 0, false
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(msStr), 10, 64)
	if err != nil {
		return 0, false
	}
	return ms, true
}

type hwndInfo struct {
	hwnd    uintptr
	visible bool
	title   string
	class   string
}

func findWindowsForPID(pid int) (all []hwndInfo, visible []hwndInfo) {
	if pid <= 0 {
		return nil, nil
	}
	cb := syscall.NewCallback(func(hwnd uintptr, lparam uintptr) uintptr {
		var owner uint32
		_, _, _ = procSmokeGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&owner)))
		if int(owner) != pid {
			return 1
		}
		vis, _, _ := procSmokeIsWindowVisible.Call(hwnd)
		var titleBuf [256]uint16
		n, _, _ := procSmokeGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
		var classBuf [256]uint16
		cn, _, _ := procSmokeGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&classBuf[0])), uintptr(len(classBuf)))
		info := hwndInfo{
			hwnd:    hwnd,
			visible: vis != 0,
			title:   windows.UTF16ToString(titleBuf[:n]),
			class:   windows.UTF16ToString(classBuf[:cn]),
		}
		all = append(all, info)
		if info.visible {
			visible = append(visible, info)
		}
		return 1
	})
	_, _, _ = procSmokeEnumWindows.Call(cb, 0)
	return all, visible
}

func hasInteractiveWindowStation() bool {
	hStation, _, _ := procSmokeGetProcWinStation.Call()
	if hStation == 0 {
		return false
	}
	const (
		uoiFlags   = 1
		wsfVisible = 0x0001
	)
	type userObjectFlags struct {
		inherit  int32
		reserved int32
		flags    uint32
	}
	var uof userObjectFlags
	var needed uint32
	r, _, _ := procSmokeGetUserObjectInfoW.Call(
		hStation,
		uoiFlags,
		uintptr(unsafe.Pointer(&uof)),
		unsafe.Sizeof(uof),
		uintptr(unsafe.Pointer(&needed)),
	)
	return r != 0 && (uof.flags&wsfVisible) != 0
}

func formatHWNDDiagnostics(pid int) string {
	all, vis := findWindowsForPID(pid)
	if len(all) == 0 {
		return fmt.Sprintf("pid=%d hwnds=0 visible=0 interactive_station=%v", pid, hasInteractiveWindowStation())
	}
	var parts []string
	for _, w := range all {
		parts = append(parts, fmt.Sprintf("0x%x(visible=%v,class=%q,title=%q)", w.hwnd, w.visible, w.class, w.title))
	}
	return fmt.Sprintf("pid=%d hwnds=%d visible=%d interactive_station=%v [%s]",
		pid, len(all), len(vis), hasInteractiveWindowStation(), strings.Join(parts, ", "))
}

func waitForSmokeMarks(t *testing.T, proc *smokeProcess, timingFile string, timeout time.Duration, required ...string) time.Duration {
	t.Helper()
	start := time.Now()
	deadline := start.Add(timeout)
	for {
		stderrOut, timingOut, combined := proc.combinedOutput(timingFile)
		allPresent := true
		for _, mark := range required {
			if !strings.Contains(combined, mark) {
				allPresent = false
				break
			}
		}
		if allPresent {
			return time.Since(start)
		}

		select {
		case exitErr := <-proc.done:
			// Re-read logs after exit in case the final write landed just before exit.
			stderrOut, timingOut, combined = proc.combinedOutput(timingFile)
			allPresent = true
			for _, mark := range required {
				if !strings.Contains(combined, mark) {
					allPresent = false
					break
				}
			}
			if allPresent {
				return time.Since(start)
			}
			t.Fatalf("a4sx-mesh.exe (pid=%d) exited prematurely after %s waiting for %v (exitErr=%v)\n--- stderr/stdout ---\n%s\n--- timing file ---\n%s",
				proc.pid, time.Since(start).Round(time.Millisecond), required, exitErr, stderrOut, timingOut)
		default:
		}

		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for marks %v (%s)\n--- stderr/stdout ---\n%s\n--- timing file ---\n%s",
				timeout, required, formatHWNDDiagnostics(proc.pid), stderrOut, timingOut)
		}
		time.Sleep(smokePollInterval)
	}
}

func waitForVisibleHWND(pid int, maxWait time.Duration) []hwndInfo {
	deadline := time.Now().Add(maxWait)
	for {
		_, vis := findWindowsForPID(pid)
		if len(vis) > 0 {
			return vis
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(smokePollInterval)
	}
}

func buildProductionMeshBinary(t *testing.T) string {
	t.Helper()
	outDir := t.TempDir()
	exePath := filepath.Join(outDir, "a4sx-mesh.exe")
	cmd := exec.Command(
		"go", "build",
		"-tags", "production",
		"-trimpath",
		"-buildvcs=false",
		"-ldflags=-H=windowsgui",
		"-o", exePath,
		".",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build production a4sx-mesh.exe failed: %v\n%s", err, string(out))
	}
	return exePath
}

func TestIsolatedSmokeEnvScrubbing(t *testing.T) {
	root := t.TempDir()
	base := []string{
		"A4SX_CLI_BIN=C:\\real\\a4sx.exe",
		"a4sx_token=secret",
		"AMDX_SERVER=https://prod.example",
		"AGENT_MDX_TOKEN=secret2",
		"PATH=C:\\Users\\alice\\.local\\bin;C:\\Windows\\System32",
		"SYSTEMROOT=C:\\Windows",
	}
	got := buildIsolatedSmokeEnv(base, root)
	kv := map[string]string{}
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		kv[strings.ToUpper(k)] = v
	}
	for _, scrubbed := range []string{"A4SX_CLI_BIN", "A4SX_TOKEN", "AMDX_SERVER", "AGENT_MDX_TOKEN"} {
		if _, exists := kv[scrubbed]; exists {
			t.Fatalf("expected %s to be scrubbed from isolated smoke env", scrubbed)
		}
	}
	for _, blocked := range []string{"A4SX_BASE", "A4SX_BASE_URL", "A4SX_SERVER_URL", "AGENT_MDX_BASE", "AGENT_MDX_BASE_URL", "HTTP_PROXY", "HTTPS_PROXY"} {
		if kv[blocked] != "http://127.0.0.1:1" {
			t.Fatalf("%s = %q, want http://127.0.0.1:1", blocked, kv[blocked])
		}
	}
	if strings.Contains(strings.ToLower(kv["PATH"]), `users\alice`) {
		t.Fatalf("PATH leaked user bin dir: %q", kv["PATH"])
	}
	if !strings.HasPrefix(kv["PATH"], filepath.Join(root, "bin")+";") {
		t.Fatalf("PATH should start with isolated empty bin dir, got %q", kv["PATH"])
	}
}

func TestWindowsStartupSmoke(t *testing.T) {
	if strings.TrimSpace(os.Getenv("A4SX_UI_SMOKE")) != "1" {
		t.Skip("skipping real Windows GUI startup smoke test (set A4SX_UI_SMOKE=1 to run)")
	}
	if !hasInteractiveWindowStation() {
		t.Fatalf("A4SX_UI_SMOKE=1 requires an interactive Windows desktop session (interactive_station=false)")
	}

	exePath := buildProductionMeshBinary(t)
	t.Cleanup(func() {
		leftover := waitForProcessListMatch(exePath, 0, 3*time.Second)
		for _, pid := range leftover {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
		if len(leftover) > 0 {
			t.Errorf("leaked test a4sx-mesh.exe process(es) survived TestWindowsStartupSmoke: %v", leftover)
		}
	})

	t.Run("VisibleStart", func(t *testing.T) {
		senv := newIsolatedSmokeEnv(t)
		proc := startSmokeProcess(t, exePath, senv)
		defer proc.Stop()

		elapsed := waitForSmokeMarks(t, proc, senv.timingFile, smokeStartupTimeout,
			"application started",
			"autostart self-heal skipped (custom state home)",
			"window created",
			"window shown",
		)
		vis := waitForVisibleHWND(proc.pid, smokeWindowCheckWait)
		t.Logf("visible start ready in %s (%s)", elapsed.Round(time.Millisecond), formatHWNDDiagnostics(proc.pid))
		if len(vis) == 0 {
			t.Fatalf("no visible HWND found for pid=%d (%s)", proc.pid, formatHWNDDiagnostics(proc.pid))
		}
	})

	t.Run("HiddenStartThenOpen", func(t *testing.T) {
		senv := newIsolatedSmokeEnv(t)
		proc := startSmokeProcess(t, exePath, senv, "--hidden")
		defer proc.Stop()

		elapsedStart := waitForSmokeMarks(t, proc, senv.timingFile, smokeStartupTimeout, "application started")
		_, _, combinedBefore := proc.combinedOutput(senv.timingFile)
		if strings.Contains(combinedBefore, "window created") || strings.Contains(combinedBefore, "window shown") {
			t.Fatalf("--hidden launch created/showed a window prematurely:\n%s", combinedBefore)
		}
		t.Logf("hidden tray start ready in %s (pid=%d)", elapsedStart.Round(time.Millisecond), proc.pid)

		// Trigger opening the main window via a second-instance launch sharing the isolated state home.
		ctx, cancel := context.WithTimeout(context.Background(), smokeSecondInstWait)
		defer cancel()
		second := exec.CommandContext(ctx, exePath, "--a4sx-bin", senv.noCLIBin)
		second.Dir = senv.root
		second.Env = senv.env
		second.WaitDelay = 2 * time.Second
		secondOut, err := second.CombinedOutput()
		if err != nil {
			t.Fatalf("second-instance open trigger failed: %v\n%s", err, string(secondOut))
		}

		elapsedOpen := waitForSmokeMarks(t, proc, senv.timingFile, smokeStartupTimeout,
			"window created",
			"window shown",
		)
		vis := waitForVisibleHWND(proc.pid, smokeWindowCheckWait)
		t.Logf("hidden -> open ready in %s (%s)", elapsedOpen.Round(time.Millisecond), formatHWNDDiagnostics(proc.pid))
		if len(vis) == 0 {
			t.Fatalf("no visible HWND found after open for pid=%d (%s)", proc.pid, formatHWNDDiagnostics(proc.pid))
		}
	})

	t.Run("RestartReplacesRunningApp", func(t *testing.T) {
		senv := newIsolatedSmokeEnv(t)
		proc1 := startSmokeProcess(t, exePath, senv)
		defer proc1.Stop()

		waitForSmokeMarks(t, proc1, senv.timingFile, smokeStartupTimeout,
			"application started",
			"window created",
			"window shown",
		)
		if vis1 := waitForVisibleHWND(proc1.pid, smokeWindowCheckWait); len(vis1) == 0 {
			t.Fatalf("initial instance pid=%d has no visible HWND (%s)", proc1.pid, formatHWNDDiagnostics(proc1.pid))
		}

		// Record shutting-down marker for proc1 (matching Relauncher.OnBeforeSpawn) and spawn
		// replacement with --relaunch-wait-pid <PID1> --show while proc1 exits.
		if err := writeShuttingDownMarker(senv.markerPath, proc1.pid, time.Now()); err != nil {
			t.Fatalf("writeShuttingDownMarker: %v", err)
		}
		proc2 := startSmokeProcess(t, exePath, senv, relaunchWaitFlag, strconv.Itoa(proc1.pid), "--show")
		defer proc2.Stop()

		time.Sleep(300 * time.Millisecond)
		proc1.Stop()

		prevExitedMark := fmt.Sprintf("previous pid %d exited", proc1.pid)
		elapsed := waitForSmokeMarks(t, proc2, senv.timingFile, smokeStartupTimeout,
			prevExitedMark,
			"application started",
			"autostart self-heal skipped (custom state home)",
			"window created",
			"window shown",
		)
		vis2 := waitForVisibleHWND(proc2.pid, smokeWindowCheckWait)
		t.Logf("restart replacement ready in %s (old=%d new=%d %s)", elapsed.Round(time.Millisecond), proc1.pid, proc2.pid, formatHWNDDiagnostics(proc2.pid))
		if len(vis2) == 0 {
			t.Fatalf("replacement pid=%d has no visible HWND (%s)", proc2.pid, formatHWNDDiagnostics(proc2.pid))
		}
		if status.ProcessAlive(proc1.pid) {
			t.Fatalf("previous instance pid=%d is still alive after restart handoff", proc1.pid)
		}
		prevLog, err := os.ReadFile(previousLogPath(senv.timingFile))
		if err != nil || !strings.Contains(string(prevLog), fmt.Sprintf(" pid %d\n", proc1.pid)) {
			t.Fatalf("the log of the replaced app (pid=%d) isn't kept: err=%v\n%s", proc1.pid, err, prevLog)
		}
		alive := waitForProcessListMatch(exePath, proc2.pid, 3*time.Second)
		if len(alive) != 1 || alive[0] != proc2.pid {
			t.Fatalf("expected exactly 1 isolated a4sx-mesh.exe process (pid=%d), found %v", proc2.pid, alive)
		}
	})

	t.Run("RestartWaitsFor10sSlowExit", func(t *testing.T) {
		senv := newIsolatedSmokeEnv(t)
		proc1 := startSmokeProcess(t, exePath, senv)
		defer proc1.Stop()

		waitForSmokeMarks(t, proc1, senv.timingFile, smokeStartupTimeout,
			"application started",
			"window created",
			"window shown",
		)
		if vis1 := waitForVisibleHWND(proc1.pid, smokeWindowCheckWait); len(vis1) == 0 {
			t.Fatalf("initial instance pid=%d has no visible HWND (%s)", proc1.pid, formatHWNDDiagnostics(proc1.pid))
		}

		if err := writeShuttingDownMarker(senv.markerPath, proc1.pid, time.Now()); err != nil {
			t.Fatalf("writeShuttingDownMarker: %v", err)
		}

		restartStart := time.Now()
		proc2 := startSmokeProcess(t, exePath, senv, relaunchWaitFlag, strconv.Itoa(proc1.pid), "--show")
		defer proc2.Stop()

		// Hold proc1 alive for 10 seconds (well past the legacy 3s cap) and prove proc2 keeps waiting cleanly.
		const slowExitHold = 10 * time.Second
		for time.Since(restartStart) < slowExitHold {
			select {
			case exitErr := <-proc2.done:
				stderrOut, timingOut, _ := proc2.combinedOutput(senv.timingFile)
				t.Fatalf("replacement pid=%d exited prematurely after %s while waiting on 10s slow-exit pid=%d (err=%v)\n--- stderr/stdout ---\n%s\n--- timing file ---\n%s",
					proc2.pid, time.Since(restartStart).Round(time.Millisecond), proc1.pid, exitErr, stderrOut, timingOut)
			default:
			}
			time.Sleep(200 * time.Millisecond)
		}
		proc1.Stop()

		prevExitedMark := fmt.Sprintf("previous pid %d exited", proc1.pid)
		waitForSmokeMarks(t, proc2, senv.timingFile, smokeStartupTimeout,
			prevExitedMark,
			"application started",
			"window created",
			"window shown",
		)
		totalElapsed := time.Since(restartStart)
		if totalElapsed < 9*time.Second {
			t.Fatalf("replacement pid=%d did not wait > 9s for slow-exiting pid=%d (total=%s)", proc2.pid, proc1.pid, totalElapsed.Round(time.Millisecond))
		}
		_, _, combined := proc2.combinedOutput(senv.timingFile)
		if waitedMS, ok := parsePreviousPIDWaitedMS(combined, proc1.pid); !ok || waitedMS < 9000 {
			t.Fatalf("expected logged wait >= 9000 ms for pid=%d, got ok=%v waitedMS=%d\n%s", proc1.pid, ok, waitedMS, combined)
		}
		vis2 := waitForVisibleHWND(proc2.pid, smokeWindowCheckWait)
		t.Logf("10s slow-exit restart ready in %s (old=%d new=%d %s)", totalElapsed.Round(time.Millisecond), proc1.pid, proc2.pid, formatHWNDDiagnostics(proc2.pid))
		if len(vis2) == 0 {
			t.Fatalf("replacement pid=%d has no visible HWND after 10s slow exit (%s)", proc2.pid, formatHWNDDiagnostics(proc2.pid))
		}
		if status.ProcessAlive(proc1.pid) {
			t.Fatalf("previous instance pid=%d is still alive after 10s slow-exit restart", proc1.pid)
		}
		alive := waitForProcessListMatch(exePath, proc2.pid, 3*time.Second)
		if len(alive) != 1 || alive[0] != proc2.pid {
			t.Fatalf("expected exactly 1 isolated a4sx-mesh.exe process (pid=%d), found %v", proc2.pid, alive)
		}
	})
}
