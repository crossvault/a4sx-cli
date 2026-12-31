//go:build windows

package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// killStrays is the Windows L1 safety net: at test end (including after t.Fatal or a failed teardown)
// reapStrays(dir) terminates any same-SID processes whose executable image path lies under dir.
// Register after t.TempDir() so it runs before the temp directory is removed.
func killStrays(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() { reapStrays(dir) })
}

// normalizeWinDirPrefixes returns lowercase cleaned directory prefixes (with trailing backslash)
// covering both the given path and its symlink/long-path resolved form (handling 8.3 short paths).
func normalizeWinDirPrefixes(dir string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		p = filepath.Clean(p)
		if !strings.HasSuffix(p, `\`) {
			p += `\`
		}
		low := strings.ToLower(p)
		if !seen[low] {
			seen[low] = true
			out = append(out, low)
		}
	}
	add(dir)
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		add(resolved)
	}
	if u16, err := windows.UTF16PtrFromString(dir); err == nil {
		buf := make([]uint16, 32768)
		if n, err := windows.GetLongPathName(u16, &buf[0], uint32(len(buf))); err == nil && n > 0 && int(n) < len(buf) {
			add(windows.UTF16ToString(buf[:n]))
		}
	}
	return out
}

func exeUnderWinDir(exe string, prefixes []string) bool {
	if exe == "" {
		return false
	}
	low := strings.ToLower(filepath.Clean(exe))
	for _, p := range prefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// reapStrays terminates same-user processes whose EXECUTABLE IMAGE lies under dir (checked via
// QueryFullProcessImageName, never argv), waiting briefly for exit so image handles release before
// temp-dir removal.
func reapStrays(dir string) {
	me, err := pf.UserSID()
	if err != nil || me == "" {
		return
	}
	prefixes := normalizeWinDirPrefixes(dir)
	if len(prefixes) == 0 {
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
	selfPID := os.Getpid()
	var handles []windows.Handle
	for {
		pid := int(e.ProcessID)
		if pid > 4 && pid != selfPID {
			if sid, err := pf.ProcSID(pid); err == nil && sid == me {
				if exe, err := pf.ExePath(pid); err == nil && exeUnderWinDir(exe, prefixes) {
					if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid)); err == nil {
						_ = windows.TerminateProcess(h, 1)
						handles = append(handles, h)
					}
				}
			}
		}
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	for _, h := range handles {
		_, _ = windows.WaitForSingleObject(h, 5000)
		_ = windows.CloseHandle(h)
	}
}

func winPidGone(pid int) bool {
	if pid <= 0 {
		return true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	if w, err := windows.WaitForSingleObject(h, 0); err != nil || w != uint32(windows.WAIT_TIMEOUT) {
		return true
	}
	var code uint32
	return windows.GetExitCodeProcess(h, &code) != nil || code != winStillActive
}

func waitWinPidGone(pid int, d time.Duration) bool {
	if winPidGone(pid) {
		return true
	}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
		if winPidGone(pid) {
			return true
		}
	}
	return winPidGone(pid)
}

func TestReapStraysSparesDecoys(t *testing.T) {
	dir := t.TempDir()
	killStrays(t, dir)
	fakeExe := copyFakeGrokExe(t, dir)

	// Target: an executable running from under dir.
	fake := exec.Command(fakeExe)
	fake.Env = append(os.Environ(), grokWinHelperEnv+"=sleep-no-stdin")
	if err := fake.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = fake.Process.Kill()
		_ = fake.Wait()
	})

	// Decoy: an executable outside dir whose argument merely mentions dir.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	decoy := exec.Command(selfExe, filepath.Join(dir, "grok.exe"))
	decoy.Env = append(os.Environ(), grokWinHelperEnv+"=sleep-no-stdin")
	if err := decoy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = decoy.Process.Kill()
		_ = decoy.Wait()
	})

	if winPidGone(fake.Process.Pid) || winPidGone(decoy.Process.Pid) {
		t.Fatal("helper processes did not stay running before reapStrays")
	}

	reapStrays(dir)

	if !waitWinPidGone(fake.Process.Pid, 5*time.Second) {
		t.Errorf("reapStrays did not kill executable under dir (pid %d)", fake.Process.Pid)
	}
	if winPidGone(decoy.Process.Pid) {
		t.Errorf("reapStrays killed decoy process whose argv merely mentions dir (pid %d)", decoy.Process.Pid)
	}
}
