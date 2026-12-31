//go:build !windows

package harness

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// killStrays is the #3037 L1 safety net, independent of the code under test: at the test's end (also after a
// t.Fatal or a failed teardown) reapStrays(dir) runs. Register it after the t.TempDir it names, so it runs before
// the dir is removed. Without /proc it does nothing; the tests that start a long-lived child skip there.
func killStrays(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() { reapStrays(dir) })
}

// strayShells are the interpreters a fake grok script runs under (its shebang): argv[1] is then the script.
var strayShells = map[string]bool{"/bin/sh": true, "/bin/bash": true, "/usr/bin/sh": true, "/usr/bin/bash": true}

// reapStrays SIGKILLs our own (same real uid) processes whose EXECUTABLE lies under dir: argv[0], or argv[1] when
// argv[0] is a shell running a script from dir. A command line that merely mentions dir (a `ps | grep dir`, a
// shell with dir as an argument) is never touched (#3037 N8). A group is killed only when the matched process is
// the leader of its own session (pgid == sid == pid: the bridge, started with Setsid), never any other group.
func reapStrays(dir string) {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == os.Getpid() || !strayOwned(pid) {
			continue
		}
		cl, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || !strayExeUnder(strings.Split(strings.TrimRight(string(cl), "\x00"), "\x00"), dir) {
			continue
		}
		pg, err := syscall.Getpgid(pid)
		sid, _, e2 := syscall.RawSyscall(syscall.SYS_GETSID, uintptr(pid), 0, 0)
		if err == nil && e2 == 0 && pg == pid && int(sid) == pid && pg != syscall.Getpgrp() {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// strayExeUnder: argv[0], or a shell's script argv[1], is a path below dir.
func strayExeUnder(argv []string, dir string) bool {
	under := func(p string) bool { return strings.HasPrefix(p, filepath.Clean(dir)+"/") }
	if len(argv) > 0 && under(argv[0]) {
		return true
	}
	return len(argv) > 1 && strayShells[argv[0]] && under(argv[1])
}

// strayOwned: the process's real uid is ours.
func strayOwned(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false
	}
	for _, ln := range bytes.Split(b, []byte("\n")) {
		if f := strings.Fields(string(ln)); len(f) >= 2 && f[0] == "Uid:" {
			return f[1] == strconv.Itoa(os.Getuid())
		}
	}
	return false
}

// copySleep puts a copy of /bin/sleep into dir, so the sleep's own executable is under dir and reapStrays finds
// it even after it left the bridge's group or was orphaned.
func copySleep(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Skipf("no /bin/sleep: %v", err)
	}
	p := dir + "/gsleep"
	if err := os.WriteFile(p, b, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// #3037 N8: reapStrays kills the real fake (an executable under dir, in a session of its own) and spares decoys:
// a shell whose arguments merely mention dir, and the leader of another group that holds a matching member.
func TestReapStraysSparesDecoys(t *testing.T) {
	if _, err := os.Stat("/proc/self/cmdline"); err != nil {
		t.Skip("no /proc")
	}
	dir := t.TempDir()
	gs := copySleep(t, dir)
	start := func(c *exec.Cmd, attr *syscall.SysProcAttr) *exec.Cmd {
		t.Helper()
		c.SysProcAttr = attr
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		pid := c.Process.Pid
		// by exact pid and our own groups only: every group here was made by this test
		t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL); _ = c.Process.Kill(); _ = c.Wait() })
		return c
	}
	fake := start(exec.Command(gs, "30"), &syscall.SysProcAttr{Setsid: true})
	// decoy 1: a shell with the dir only in its arguments (argv[1] is -c), as a `grep <dir>` would be
	mention := start(exec.Command("/bin/sh", "-c", "/bin/sleep 30; true", filepath.Join(dir, "grok")),
		&syscall.SysProcAttr{Setpgid: true})
	// decoy 2: a group led by a shell that is not under dir, holding a matching member (the copied sleep)
	inner := filepath.Join(dir, "inner")
	leader := start(exec.Command("/bin/sh", "-c", gs+" 30 & echo $! > "+inner+".tmp; mv "+inner+".tmp "+inner+
		"; /bin/sleep 30; true"), &syscall.SysProcAttr{Setsid: true})
	var ipid int
	for end := time.Now().Add(10 * time.Second); ipid == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if s, err := os.ReadFile(inner); err == nil {
			ipid, _ = strconv.Atoi(strings.TrimSpace(string(s)))
		}
	}
	if ipid == 0 {
		t.Fatal("the group's member never started")
	}
	t.Cleanup(func() {
		if !gone(ipid) {
			_ = syscall.Kill(ipid, syscall.SIGKILL)
		}
	})
	testiso.WaitCmdline(t, fake.Process.Pid, gs)
	testiso.WaitCmdline(t, ipid, gs) // its shell writes the pid before the fork became the sleep
	reapStrays(dir)
	if !waitGone(fake.Process.Pid, 5*time.Second) || !waitGone(ipid, 5*time.Second) {
		t.Errorf("not killed: the fake %d gone %v, the matching member %d gone %v", fake.Process.Pid,
			gone(fake.Process.Pid), ipid, gone(ipid))
	}
	if gone(mention.Process.Pid) {
		t.Error("killed a shell whose arguments merely mention the dir")
	}
	if gone(leader.Process.Pid) {
		t.Error("killed the leader of another group for a member that matched")
	}
}
