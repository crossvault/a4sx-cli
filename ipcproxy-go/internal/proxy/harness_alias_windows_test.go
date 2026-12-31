//go:build windows

package proxy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// TestWinCmdAliasChildHelper is re-exec'd inside a real .cmd wrapper during tests.
// It is a no-op unless A4SX_ALIAS_TEST_CHILD=1.
func TestWinCmdAliasChildHelper(t *testing.T) {
	if os.Getenv("A4SX_ALIAS_TEST_CHILD") != "1" {
		return
	}
	pidFile := os.Getenv("A4SX_ALIAS_TEST_PIDFILE")
	stopFile := os.Getenv("A4SX_ALIAS_TEST_STOPFILE")
	tmp := pidFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())), 0o600); err == nil {
		_ = os.Rename(tmp, pidFile)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if stopFile != "" {
			if _, err := os.Stat(stopFile); err == nil {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func startCmdWrappedChild(t *testing.T, dir, label string) (*exec.Cmd, int, string, func()) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, label+".pid")
	stopFile := filepath.Join(dir, label+".stop")
	wrapper := filepath.Join(dir, label+".cmd")
	script := "@echo off\r\n\"%A4SX_ALIAS_TEST_EXE%\" -test.run=^TestWinCmdAliasChildHelper$\r\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	cmdExe := filepath.Join(sysDir, "cmd.exe")
	cmd := exec.Command(cmdExe, "/c", wrapper)
	cmd.Env = append(os.Environ(),
		"A4SX_ALIAS_TEST_CHILD=1",
		"A4SX_ALIAS_TEST_EXE="+exe,
		"A4SX_ALIAS_TEST_PIDFILE="+pidFile,
		"A4SX_ALIAS_TEST_STOPFILE="+stopFile,
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var childPid int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(pidFile)
		if err == nil {
			n, perr := strconv.Atoi(strings.TrimSpace(string(b)))
			if perr == nil && n > 0 {
				childPid = n
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childPid == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for .cmd wrapper %s child PID", label)
	}
	childStart, err := pf.ProcStart(childPid)
	if err != nil {
		_ = os.WriteFile(stopFile, []byte("1"), 0o600)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("ProcStart(child=%d): %v", childPid, err)
	}
	stop := func() {
		_ = os.WriteFile(stopFile, []byte("1"), 0o600)
		// Wait briefly for graceful exit, then force-kill if still alive.
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			if cp, err := os.FindProcess(childPid); err == nil {
				_ = cp.Kill()
			}
			_ = cmd.Process.Kill()
			<-done
		}
	}
	var stopped bool
	cleanup := func() {
		if !stopped {
			stopped = true
			stop()
		}
	}
	t.Cleanup(cleanup)
	return cmd, childPid, childStart, cleanup
}

func newAliasTestProxy(dir, sess string, harnessPid int) *Proxy {
	return &Proxy{
		ID:         "p-alias-test",
		Agent:      "win-cell",
		State:      dir,
		sessions:   sess,
		harnessPid: harnessPid,
		conf:       map[string]any{},
		recCache:   map[string]recCached{},
	}
}

func writeSessionRec(t *testing.T, sess string, pid int, rec map[string]any) string {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(sess, strconv.Itoa(pid)+".json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func bumpLastDigit(s string) string {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return s + "1"
	}
	return strconv.FormatUint(n+1, 10)
}

func TestHarnessDirectPidMatchesUnchanged(t *testing.T) {
	dir := t.TempDir()
	sess := filepath.Join(dir, "sessions")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	me := os.Getpid()
	st, err := pf.ProcStart(me)
	if err != nil {
		t.Fatal(err)
	}
	p := newAliasTestProxy(dir, sess, me)

	// Classic procStart string.
	writeSessionRec(t, sess, me, map[string]any{
		"pid": me, "procStart": st, "cwd": dir, "name": "win-cell",
	})
	h := p.Harness()
	if h == nil {
		t.Fatal("direct pid with procStart returned nil")
	}
	if pid, ok := recPid(h); !ok || pid != me {
		t.Fatalf("got pid=%d ok=%v, want %d", pid, ok, me)
	}

	// Windows procStartFt as decimal string (FILETIME).
	writeSessionRec(t, sess, me, map[string]any{
		"pid": me, "procStartFt": st, "cwd": dir, "name": "win-cell",
	})
	if h := p.Harness(); h == nil {
		t.Fatal("direct pid with procStartFt string returned nil")
	}

	// Windows procStartFt as JSON integer (FILETIME).
	ftInt, err := strconv.ParseInt(st, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	writeSessionRec(t, sess, me, map[string]any{
		"pid": me, "procStartFt": ftInt, "cwd": dir, "name": "win-cell",
	})
	if h := p.Harness(); h == nil {
		t.Fatal("direct pid with numeric procStartFt returned nil")
	}

	// Wrong procStartFt in same encoding must be rejected.
	writeSessionRec(t, sess, me, map[string]any{
		"pid": me, "procStartFt": bumpLastDigit(st), "cwd": dir, "name": "win-cell",
	})
	if h := p.Harness(); h != nil {
		t.Fatalf("wrong procStartFt accepted: %v", h)
	}
}

func TestHarnessWinCmdWrapperResolvesAndCachesChild(t *testing.T) {
	dir := t.TempDir()
	sess := filepath.Join(dir, "sessions")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	shim, childPid, childStart, stopChild := startCmdWrappedChild(t, dir, "claude-shim")
	shimPid := shim.Process.Pid

	if !pf.IsSelfOrDescendant(childPid, shimPid) {
		t.Fatalf("expected child %d to descend from shim %d", childPid, shimPid)
	}

	// Use .NET ticks encoding in procStartFt to verify exact parity with Python's
	// review-of-#2207 rule: initial match uses StartMatches, cached winStart is exact FILETIME.
	dotNetTicks := "639000000000000000"
	if !ccpipe.StartMatches(dotNetTicks, childStart) {
		t.Fatalf("StartMatches(%q, %q) unexpectedly false", dotNetTicks, childStart)
	}
	writeSessionRec(t, sess, childPid, map[string]any{
		"pid": childPid, "procStartFt": dotNetTicks, "cwd": dir, "name": "win-cell",
		"messagingSocketPath": `\\.\pipe\LOCAL\cc-msg-test`,
	})

	p := newAliasTestProxy(dir, sess, shimPid)
	h := p.Harness()
	if h == nil {
		t.Fatalf("expected Harness() to resolve .cmd wrapper %d -> child %d", shimPid, childPid)
	}
	if pid, ok := recPid(h); !ok || pid != childPid {
		t.Fatalf("got pid=%d ok=%v, want child %d", pid, ok, childPid)
	}

	p.mu.Lock()
	alias := p.winAlias
	p.mu.Unlock()
	if alias == nil || alias.pid != childPid || alias.recStart != dotNetTicks || alias.winStart != childStart {
		t.Fatalf("unexpected cached winAlias: %+v (want pid=%d recStart=%q winStart=%q)",
			alias, childPid, dotNetTicks, childStart)
	}

	// Second call hits the cached alias.
	if h2 := p.Harness(); h2 == nil {
		t.Fatal("cached alias lookup returned nil")
	}

	// Stale/tampered winStart (simulating PID reuse with different creation FILETIME) must fail closed
	// when a matching child record no longer exists.
	recPath := filepath.Join(sess, strconv.Itoa(childPid)+".json")
	writeSessionRec(t, sess, childPid, map[string]any{
		"pid": childPid, "procStartFt": bumpLastDigit(childStart), "cwd": dir, "name": "win-cell",
	})
	if h := p.Harness(); h != nil {
		t.Fatalf("record with wrong procStartFt was accepted: %v", h)
	}
	p.mu.Lock()
	cleared := p.winAlias == nil
	p.mu.Unlock()
	if !cleared {
		t.Fatal("expected winAlias to be cleared after record start mismatch")
	}

	// Restore valid FILETIME record and verify alias re-resolves cleanly.
	writeSessionRec(t, sess, childPid, map[string]any{
		"pid": childPid, "procStartFt": childStart, "cwd": dir, "name": "win-cell",
	})
	if h := p.Harness(); h == nil {
		t.Fatalf("expected alias to re-resolve after restoring valid record %s", recPath)
	}

	// Verify exiting child clears alias and returns nil.
	stopChild()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := pf.ProcStart(childPid); err != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if h := p.Harness(); h != nil {
		t.Fatalf("exited child still returned by Harness(): %v", h)
	}
	p.mu.Lock()
	afterExit := p.winAlias
	p.mu.Unlock()
	if afterExit != nil {
		t.Fatalf("expected winAlias nil after child exit, got %+v", afterExit)
	}
}

func TestHarnessWinCmdAliasRejectsUnrelatedAndBadStart(t *testing.T) {
	dir := t.TempDir()
	sess := filepath.Join(dir, "sessions")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	shim, _, _, _ := startCmdWrappedChild(t, dir, "shim-a")
	_, unrelatedPid, unrelatedStart, _ := startCmdWrappedChild(t, dir, "shim-b")

	// Unrelated process (child of shim-b, NOT shim-a) must never match shim-a.
	writeSessionRec(t, sess, unrelatedPid, map[string]any{
		"pid": unrelatedPid, "procStartFt": unrelatedStart, "cwd": dir, "name": "win-cell",
	})
	p := newAliasTestProxy(dir, sess, shim.Process.Pid)
	if h := p.Harness(); h != nil {
		t.Fatalf("unrelated child %d accepted under shim %d: %v", unrelatedPid, shim.Process.Pid, h)
	}

	// Manually planted stale winAlias with wrong winStart (simulating PID reuse) must fail winAliasLive.
	stale := &winHarnessAlias{pid: unrelatedPid, recStart: unrelatedStart, winStart: bumpLastDigit(unrelatedStart)}
	if winAliasLive(stale) {
		t.Fatal("winAliasLive accepted wrong winStart")
	}
	if winAliasLive(&winHarnessAlias{pid: unrelatedPid, recStart: unrelatedStart, winStart: ""}) {
		t.Fatal("winAliasLive accepted empty winStart")
	}
	if winAliasLive(nil) {
		t.Fatal("winAliasLive accepted nil alias")
	}

	// Record missing both procStartFt and procStart must be rejected.
	writeSessionRec(t, sess, unrelatedPid, map[string]any{
		"pid": unrelatedPid, "cwd": dir, "name": "win-cell",
	})
	if h := p.Harness(); h != nil {
		t.Fatalf("record without start time accepted: %v", h)
	}
}

func TestHarnessWinCmdAliasRejectsAmbiguousChildren(t *testing.T) {
	dir := t.TempDir()
	sess := filepath.Join(dir, "sessions")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	shim, childPid, childStart, _ := startCmdWrappedChild(t, dir, "shim-ambig")
	shimPid := shim.Process.Pid
	shimStart, err := pf.ProcStart(shimPid)
	if err != nil {
		t.Fatal(err)
	}

	// Plant two live records descending from shimPid (simulating two ambiguous records under the shim).
	writeSessionRec(t, sess, childPid, map[string]any{
		"pid": childPid, "procStartFt": childStart, "cwd": dir, "name": "win-cell",
	})
	// Second record pointing to another live file name matching ^\d+\.json$ with shimPid's own start
	// (self is a descendant of top in IsSelfOrDescendant). Note we use a distinct filename so Harness()
	// doesn't take the direct <shimPid>.json shortcut.
	writeSessionRec(t, sess, shimPid+900000, map[string]any{
		"pid": shimPid, "procStartFt": shimStart, "cwd": dir, "name": "win-cell",
	})

	p := newAliasTestProxy(dir, sess, shimPid)
	if h := p.Harness(); h != nil {
		t.Fatalf("ambiguous children below shim should fail closed, got %v", h)
	}
	p.mu.Lock()
	alias := p.winAlias
	p.mu.Unlock()
	if alias != nil {
		t.Fatalf("expected winAlias nil on ambiguous children, got %+v", alias)
	}
}
