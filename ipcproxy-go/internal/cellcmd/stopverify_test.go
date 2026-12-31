package cellcmd

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestHelperSleeper is the child the stop tests start (and only these are ever signalled): it sleeps.
func TestHelperSleeper(t *testing.T) {
	if os.Getenv("CELLCMD_SLEEPER") != "1" {
		t.Skip("helper process")
	}
	time.Sleep(60 * time.Second)
}

// sleeper starts a child of this test; ended returns whether it has exited.
func sleeper(t *testing.T) (pid int, start string, ended func() bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleeper$")
	cmd.Env = append(os.Environ(), "CELLCMD_SLEEPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
	})
	pid = cmd.Process.Pid
	for i := 0; i < 100 && start == ""; i++ {
		if p := cli.Proc(pid); p != nil {
			start = p.Start
		} else {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if start == "" {
		t.Fatal("the child's start can't be read")
	}
	return pid, start, func() bool {
		select {
		case <-done:
			return true
		case <-time.After(500 * time.Millisecond):
			return false
		}
	}
}

// wrongStart is a start the child did not start at (same form, one off).
func wrongStart(start string) string {
	if n, err := strconv.ParseUint(start, 10, 64); err == nil {
		return strconv.FormatUint(n+1, 10)
	}
	return start + "x"
}

// S2 (#3350): the pid is signalled only while it is still the process that started at the recorded start.
func TestSignalVerifiedRefusesAnotherStart(t *testing.T) {
	pid, start, ended := sleeper(t)
	if got := cli.SignalVerified(pid, wrongStart(start)); got != cli.PFTextSignalChanged {
		t.Fatalf("SignalVerified with a wrong start: %q, want %q", got, cli.PFTextSignalChanged)
	}
	if ended() {
		t.Fatal("the child was signalled although its start didn't match")
	}
}

func stopFailedText(name string, pid int) string {
	return cli.Prog + ": " + cli.Format(cli.MeshTextStopFailed, "name", name, "pid", strconv.Itoa(pid),
		"err", cli.PFTextSignalChanged)
}

// stopSignal uses the start verified when the launch was found, never one read again at signal time.
func TestStopSignalWithAStaleStartSignalsNothing(t *testing.T) {
	pid, start, ended := sleeper(t)
	c := cli.Cell{}
	c.Name = "reviewer"
	var out bytes.Buffer
	rc, err := stopSignal(cli.Streams{Out: &out, Err: &out}, c,
		cli.RunningCell{LauncherPid: pid, LauncherStart: wrongStart(start)}, false)
	var x *cli.ExitError
	if !errors.As(err, &x) || x.Text != stopFailedText("reviewer", pid) || rc != 0 || out.Len() != 0 {
		t.Fatalf("rc %d, err %v, out %q", rc, err, out.String())
	}
	if ended() {
		t.Fatal("a launch whose start changed was signalled")
	}
}

// The attached stop: the same, and its stopped mark is taken back.
func TestStopAttachedWithAStaleStartSignalsNothing(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	pid, start, ended := sleeper(t)
	c := cli.Cell{}
	c.Name, c.InstanceID = "reviewer", "ins_"+strings.Repeat("7", 32)
	var out bytes.Buffer
	_, err := stopAttached(cli.Streams{Out: &out, Err: &out}, c,
		cli.RunningCell{InstanceID: c.InstanceID, ProxyPid: pid, ProxyStart: wrongStart(start), Attached: true})
	var x *cli.ExitError
	if !errors.As(err, &x) || x.Text != stopFailedText("reviewer", pid) || out.Len() != 0 {
		t.Fatalf("err %v, out %q", err, out.String())
	}
	if ended() {
		t.Fatal("an attached proxy whose start changed was signalled")
	}
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(ccattach.ProxyDirOf(d, c.InstanceID), "stopped")); !os.IsNotExist(err) {
		t.Fatal("the stopped mark stayed after a refused stop")
	}
}

// The control: with its own start the child is signalled and ends (so "still alive" above means "not signalled").
func TestSignalVerifiedSignalsTheVerifiedProcess(t *testing.T) {
	pid, start, ended := sleeper(t)
	if got := cli.SignalVerified(pid, start); got != "" {
		t.Fatalf("SignalVerified with its own start: %q", got)
	}
	if !ended() {
		t.Fatal("the verified child was not ended")
	}
}

// The a4sx of a launch that is gone: exactly the verified process is ended, never one with another start.
func TestStopOrphan(t *testing.T) {
	pid, start, ended := sleeper(t)
	c := cli.Cell{}
	c.Name = "reviewer"
	var out bytes.Buffer
	s := cli.Streams{Out: &out, Err: &out}
	var x *cli.ExitError
	if _, err := stopOrphan(s, c, cli.RunningCell{Orphan: true, ProxyPid: pid, ProxyStart: wrongStart(start)}); !errors.As(err, &x) ||
		x.Text != stopFailedText("reviewer", pid) || ended() {
		t.Fatalf("with another start: err %v, out %q", err, out.String())
	}
	rc, err := stopOrphan(s, c, cli.RunningCell{Orphan: true, ProxyPid: pid, ProxyStart: start})
	if rc != 0 || err != nil || out.String() != cli.Format(cli.MeshTextStopDone, "name", "reviewer")+"\n" || !ended() {
		t.Fatalf("rc %d, err %v, out %q", rc, err, out.String())
	}
}
