//go:build !windows

package harness

// #3037 N3: the Grok bridge's teardown at _GrokBridge.close's parity: a session (process group) of its own; stdin
// closed, then a wait; SIGTERM and SIGKILL to the whole group, a wait after each; the slot given back even when the
// child can't be reaped.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func shortReap(t *testing.T, d time.Duration) {
	old := grokReapWait
	grokReapWait = d
	t.Cleanup(func() { grokReapWait = old })
}

// gone: no such process, or a zombie no one reaped yet (it runs nothing any more).
func gone(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return syscall.Kill(pid, 0) != nil
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	return len(f) > 0 && f[0] == "Z"
}

// waitGone polls gone(pid) until the process has exited or become a zombie, or the bounded deadline expires.
// Close waits for the direct child; the kernel tears down other SIGKILLed group members asynchronously.
func waitGone(pid int, d time.Duration) bool {
	if gone(pid) {
		return true
	}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if gone(pid) {
			return true
		}
	}
	return gone(pid)
}

func TestGrokBridgeTeardownKillsItsGroup(t *testing.T) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("no /proc")
	}
	shortReap(t, 300*time.Millisecond)
	dir := t.TempDir()
	killStrays(t, dir) // the safety net: a failed or cancelled run leaves no fake grok and no sleep behind
	out := filepath.Join(dir, "grandchild")
	exe := filepath.Join(dir, "grok")
	// SIGTERM ignored (inherited by its own child too), stdin's end ignored: only SIGKILL to the group ends both.
	// Both end on their own after about 30 s, so even a SIGKILLed test binary leaves nothing for long.
	script := "#!/bin/sh\ntrap '' TERM\n" + copySleep(t, dir) + " 30 &\necho $! > " + out + ".tmp\nmv " + out +
		".tmp " + out + "\ni=0\nwhile [ $i -lt 600 ]; do /bin/sleep 0.05; i=$((i+1)); done\n"
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if n := len(grokSlots); n != 0 {
		t.Fatalf("slots taken before the start: %d (a bridge leaked from an earlier test)", n)
	}
	b, err := startGrokBridge(exe, dir, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pid := b.cmd.Process.Pid
	var gpid int
	t.Cleanup(func() { // not via the code under test: SIGKILL to the bridge's group, the bridge and its child
		if !gone(pid) { // the bridge's own session only (pgid == pid); the mutated bridge alone, by its pid
			if pg, err := syscall.Getpgid(pid); err == nil && pg == pid {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		if gpid > 0 && !gone(gpid) {
			_ = syscall.Kill(gpid, syscall.SIGKILL)
		}
	})
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if s, err := os.ReadFile(out); err == nil {
			gpid, _ = strconv.Atoi(strings.TrimSpace(string(s)))
			break
		}
	}
	if gpid == 0 {
		b.close(true)
		t.Fatal("the fake grok never started its child")
	}
	pg, err := syscall.Getpgid(pid)
	if err != nil || pg != pid || pg == syscall.Getpgrp() {
		t.Errorf("the bridge is not in a process group of its own: pgid %d (pid %d, ours %d) %v", pg, pid,
			syscall.Getpgrp(), err)
	}
	if sid, _, e := syscall.RawSyscall(syscall.SYS_GETSID, uintptr(pid), 0, 0); e != 0 || int(sid) != pid {
		t.Errorf("the bridge is not in a session of its own (start_new_session): sid %d, pid %d", sid, pid)
	}
	if len(grokSlots) != 1 {
		t.Fatalf("slots taken: %d", len(grokSlots))
	}
	t0 := time.Now()
	b.Close()
	took := time.Since(t0)
	if took < 2*grokReapWait { // the polite wait, then SIGTERM's (ignored), then SIGKILL
		t.Errorf("Close took %v: it must wait after stdin's close and after SIGTERM before SIGKILL", took)
	}
	bridgeGone := gone(pid)
	childGone := waitGone(gpid, 5*time.Second)
	if !bridgeGone || !childGone {
		t.Errorf("left running: bridge %d gone %v, its child %d gone %v", pid, bridgeGone, gpid, childGone)
	}
	if len(grokSlots) != 0 {
		t.Errorf("the slot is still taken after Close: %d", len(grokSlots))
	}
	b.Close() // again: nothing more, the slot isn't given back twice
	if len(grokSlots) != 0 {
		t.Errorf("slots after a second Close: %d", len(grokSlots))
	}
}

func TestGrokBridgePoliteCloseNeedsNoSignal(t *testing.T) {
	shortReap(t, 5*time.Second)
	dir := t.TempDir()
	killStrays(t, dir)
	exe := filepath.Join(dir, "grok")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexec /bin/cat >/dev/null\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := startGrokBridge(exe, dir, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	b.Close()
	if took := time.Since(t0); took > 3*time.Second {
		t.Errorf("a child that ends at stdin's close took %v", took)
	}
	if len(grokSlots) != 0 {
		t.Errorf("slot still taken: %d", len(grokSlots))
	}
}

// A child that can't be reaped (D state; here: a reaper that never reports) keeps no slot: Close gives it back
// after its waits, as Python's `finally: self._free()`.
func TestGrokBridgeUnreapableChildFreesTheSlot(t *testing.T) {
	shortReap(t, 100*time.Millisecond)
	dir := t.TempDir()
	killStrays(t, dir)
	cmd := exec.Command(copySleep(t, dir), "30")
	cmd.SysProcAttr = grokSysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	grokSlots <- struct{}{}
	b := &GrokBridge{cmd: cmd, hasSlot: true, done: make(chan struct{}), qsig: make(chan struct{}, 1)}
	b.Close()
	if len(grokSlots) != 0 {
		t.Fatalf("an unreaped child kept its slot: %d", len(grokSlots))
	}
}
