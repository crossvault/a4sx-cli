package attachcmd

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// helperSlowStop plays an attached cell's proxy with a message waiting: told to stop (POST /v1/shutdown), it is still
// there for FAKE_STOP_AFTER, then its state file goes and it ends.
func helperSlowStop() int {
	after, err := time.ParseDuration(os.Getenv("FAKE_STOP_AFTER"))
	if err != nil {
		return 9
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 9
	}
	file := filepath.Join(argOf("--attach-dir"), "cells", argOf("--mesh-cell")+".json")
	st := pyjson.Obj{{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "proc_start", V: cli.Proc(os.Getpid()).Start},
		{K: "port", V: ln.Addr().(*net.TCPAddr).Port}, {K: "token", V: strings.Repeat("a", 64)}, {K: "cell", V: "bob"},
		{K: "instance_id", V: argOf("--mesh-cell")}, {K: "impl", V: "py"}}
	_ = os.MkdirAll(filepath.Dir(file), 0o700)
	if os.WriteFile(file, []byte(pyjson.Dumps(st)), 0o600) != nil {
		return 9
	}
	end := make(chan struct{})
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/v1/shutdown" {
				time.AfterFunc(after, func() { close(end) })
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
	}()
	select {
	case <-end:
	case <-time.After(60 * time.Second):
	}
	_ = os.Remove(file)
	return 0
}

func (f *startFix) slowProxy(t *testing.T, after string) int {
	t.Helper()
	d, _ := ccattach.Dir()
	exe, _ := os.Executable()
	c := exec.Command(exe, "--mesh-cell", testIID, "--attach-dir", d)
	c.Env = append(os.Environ(), helperEnv+"=slow-stop", "FAKE_STOP_AFTER="+after)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	f.kids, f.reaped = append(f.kids, c), append(f.reaped, done)
	go func() { _ = c.Wait(); close(done) }()
	for i := 0; ccattach.ProxyState(testIID) == nil; i++ {
		if i > 250 {
			t.Fatal("the running proxy has no state")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return c.Process.Pid
}

// The replaced proxy drains a waiting message for 5 s before it ends: it gets that time, never a hard end, and then the
// new one runs.
func TestReplaceWaitsForAProxyThatDrainsItsMessage(t *testing.T) {
	f := newStartFix(t, "{}")
	victim := f.slowProxy(t, "5500ms")
	orig, hard := signalOne, 0
	signalOne = func(pid int, start string) string { hard++; return orig(pid, start) }
	t.Cleanup(func() { signalOne = orig })
	pid, ok, busy := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell)
	if !ok || busy || pid == victim {
		t.Fatalf("pid %d (the old one: %d) ok %v busy %v why %q", pid, victim, ok, busy, last.Why)
	}
	if hard != 0 {
		t.Fatal("the old one was cut off while it drained")
	}
	if !waitGone(victim) {
		t.Fatal("the old one still runs")
	}
	if st := ccattach.ProxyState(testIID); st == nil || cli.GetStr(st, "impl") != "go" {
		t.Fatalf("the cell is offline: %v", st)
	}
}

// Told to stop and still there at the end of the wait: it may end any moment, so it isn't the cell's running proxy.
func TestReplaceNeverReportsAProxyThatIsStillStoppingAsRunning(t *testing.T) {
	f := newStartFix(t, "{}")
	victim := f.slowProxy(t, "30s")
	orig, w, g := signalOne, stopForeignWait, stopGrace
	signalOne = func(int, string) string { return "Access is denied." }
	stopForeignWait, stopGrace = 400*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { signalOne, stopForeignWait, stopGrace = orig, w, g })
	pid, ok, busy := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell)
	if ok || busy || pid != 0 {
		t.Fatalf("pid %d (the old one: %d) ok %v busy %v", pid, victim, ok, busy)
	}
	if !strings.Contains(last.Why, "is still running after") || last.Log == "" {
		t.Fatalf("why %q, log %q", last.Why, last.Log)
	}
	if got := afterReplace(ccattach.ProxyState(testIID), f.cell); got != startLabel(false) {
		t.Fatalf("after the replace of a stale one: %q", got)
	}
}
