package launch

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const openCodeLaunchEnv = "A4SX_TEST_OPENCODE_LAUNCH_BIN"
const openCodeLaunchGuardEnv = "TEST_OPENCODE_KILLED_HELPER"

func openCodeReady(t *testing.T, r io.Reader) (ocPID, proxyPID int) {
	t.Helper()
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil || !strings.Contains(line, "opencode cell ready:") {
		t.Fatalf("not ready: %v %q", err, line)
	}
	for _, tok := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(tok, "opencode_pid="); ok {
			ocPID, _ = strconv.Atoi(v)
		}
		if v, ok := strings.CutPrefix(tok, "proxy_pid="); ok {
			proxyPID, _ = strconv.Atoi(v)
		}
	}
	return ocPID, proxyPID
}

// A launch of an OpenCode cell that is killed hard: its OpenCode server and its a4sx end with it. They lived on, and every
// later start of the cell ended at once ("a4sx-ipc-proxy exited: exit status 17").
func TestOpenCodeEndsWithAKilledLaunch(t *testing.T) {
	if bin := os.Getenv(openCodeLaunchEnv); bin != "" { // the launch, in the test's own folders (TestMain made others)
		home := os.Getenv(openCodeLaunchEnv + "_HOME")
		for k, v := range map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"),
			"XDG_STATE_HOME": filepath.Join(home, ".local", "state"), "A4SX_HOME": filepath.Join(home, ".a4sx")} {
			os.Setenv(k, v)
		}
		os.Exit(RunWithDeps([]string{"--cell", "ockill", "--harness", "opencode"}, cli.Streams{Out: os.Stdout, Err: os.Stderr},
			Deps{ProxyBin: bin, Env: []string{"OPENCODE_BIN=" + bin}}))
	}
	if os.Getenv(openCodeLaunchGuardEnv) != "" {
		msg := fmt.Sprintf("refusing to re-exec %s: %s was cleared (testiso did not recognise this helper process)", t.Name(), openCodeLaunchEnv)
		fmt.Fprintln(os.Stdout, msg)
		t.Fatal(msg)
	}
	home, _ := setupOpenCodeTestHome(t, "ockill", "ins_ockill1", "msh_kill1", "staging.a4sx.example")
	c := exec.Command(os.Args[0], "-test.run=^TestOpenCodeEndsWithAKilledLaunch$")
	c.Env = append(os.Environ(), openCodeLaunchGuardEnv+"=1", openCodeLaunchEnv+"="+buildFakeOpenCodeBin(t), openCodeLaunchEnv+"_HOME="+home)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	ocPID, proxyPID := openCodeReady(t, out)
	_ = c.Process.Kill()
	_ = c.Wait()
	if ocPID <= 0 || proxyPID <= 0 || !waitPIDGone(ocPID, 5*time.Second) || !waitPIDGone(proxyPID, 5*time.Second) {
		for _, pid := range []int{ocPID, proxyPID} {
			if p, err := os.FindProcess(pid); err == nil && pid > 0 {
				_ = p.Kill()
			}
		}
		t.Fatalf("they live on without their launch: %d, %d", ocPID, proxyPID)
	}
}

// The a4sx of the killed launch still sends its last messages and holds the cell's run lock: the next start waits for it.
func TestOpenCodeStartWaitsForTheA4sxOfAKilledLaunch(t *testing.T) {
	setupOpenCodeTestHome(t, "ocwait", "ins_ocwait1", "msh_wait1", "staging.a4sx.example")
	bin := buildFakeOpenCodeBin(t)
	cells := filepath.Join(cli.StateA4sx(), "agents", "ocwait", "attach", "cells")
	if err := os.MkdirAll(cells, 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := pf.OpenNoFollow(filepath.Join(cells, "ins_ocwait1.run.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pf.LockNB(old.Fd()); err != nil {
		t.Fatal(err)
	}
	const held = 4 * time.Second
	t0, stop, done := time.Now(), make(chan struct{}), make(chan int, 1)
	go func() { time.Sleep(held); old.Close() }()
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		done <- RunWithDeps([]string{"--cell", "ocwait", "--harness", "opencode"}, cli.Streams{Out: pw, Err: io.Discard},
			Deps{ProxyBin: bin, StopCh: stop, GraceTimeout: 2 * time.Second, Env: []string{"OPENCODE_BIN=" + bin}})
	}()
	openCodeReady(t, pr)
	if d := time.Since(t0); d < held {
		t.Errorf("the new a4sx was started after %v, while the old one still held the cell", d)
	}
	close(stop)
	<-done
}

// If a helper process of TestOpenCodeEndsWithAKilledLaunch ever has its A4SX_TEST_OPENCODE_LAUNCH_BIN
// cleared (for instance because testiso did not recognise it as a helper), it must fail immediately
// with a clear sentence and never re-exec itself.
func TestOpenCodeEndsWithAKilledLaunchNeverReexecsWhenHelperEnvCleared(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOpenCodeEndsWithAKilledLaunch$")
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, openCodeLaunchEnv+"=") || strings.HasPrefix(kv, openCodeLaunchEnv+"_HOME=") {
			continue
		}
		c.Env = append(c.Env, kv)
	}
	c.Env = append(c.Env, openCodeLaunchGuardEnv+"=1")
	out, err := c.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("helper timed out (possible re-exec loop): %v\n%s", ctx.Err(), out)
	}
	if err == nil || !strings.Contains(string(out), "refusing to re-exec") {
		t.Fatalf("expected immediate refusal when helper env is cleared, got err=%v\n%s", err, out)
	}
}
