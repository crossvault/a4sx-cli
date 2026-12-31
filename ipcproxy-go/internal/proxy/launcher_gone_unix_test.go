//go:build unix

package proxy

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const launcherGoneEnv = "A4SX_TEST_LAUNCHER_GONE" // the child's part
const launcherGoneConf = "A4SX_TEST_LAUNCHER_GONE_CONF"

func TestLauncherGone(t *testing.T) {
	for _, c := range []struct {
		launcher, parent int
		gone             bool
	}{{700, 700, false}, {700, 1, true}, {700, 900, true}, {1, 1, true}} { // the last: dead before the first look
		if got := launcherGone(c.launcher, c.parent); got != c.gone {
			t.Errorf("launcher %d, parent %d: %v", c.launcher, c.parent, got)
		}
	}
}

// TestLauncherGoneHelper is the children of the tests below: a launcher that starts an a4sx and waits, and that a4sx.
func TestLauncherGoneHelper(t *testing.T) {
	part := os.Getenv(launcherGoneEnv)
	switch part {
	case "":
		t.Skip("child process only")
	case "launcher":
		c := exec.Command(os.Args[0], "-test.run=^TestLauncherGoneHelper$")
		c.Env = append(os.Environ(), launcherGoneEnv+"="+os.Getenv(launcherGoneEnv+"_NEXT"))
		c.Stdout = os.Stdout // open until both have ended
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.WriteString("pid " + strconv.Itoa(c.Process.Pid) + "\n")
		time.Sleep(time.Minute)
	case "run": // the whole a4sx
		endsWithLauncher = true
		MainRun([]string{"--config", os.Getenv(launcherGoneConf)})
	case "messages": // one message unconfirmed, one still waiting
		p := queueCell(t)
		m, err := mesh.NewMode(p, mesh.Config{MeshID: "msh_" + strings.Repeat("a", 32), Registry: "http://127.0.0.1:9",
			KeyRoot: t.TempDir(), Agent: "bob"})
		if err != nil {
			t.Fatal(err)
		}
		p.mesh, p.shutdownDrainMax = m, 300*time.Millisecond
		p.State = os.Getenv(launcherGoneConf)
		p.dstate.Set("m-unconfirmed", &dstate{to: "alice", peer: "p-x", state: "sent", caps: true, t: mono(), ttl: 600, wait: 600})
		p.queues["alice"] = []*queueItem{{mid: "m-waiting", expMs: nowMs() + 600_000, nextTry: mono() + 600}}
		p.launcher = os.Getppid()
		p.Event("start")
		p.watchHarness()
	}
	os.Exit(0)
}

// launched starts a launcher with its a4sx (part) and waits until that one runs; ended says whether both are gone.
func launched(t *testing.T, part, dir, conf, log string) (launcher *exec.Cmd, ended func(time.Duration) bool) {
	t.Helper()
	launcher = gateChild(t, "", dir, conf)
	launcher.Args = []string{launcher.Path, "-test.run=^TestLauncherGoneHelper$"}
	launcher.Env = append(launcher.Env, launcherGoneEnv+"=launcher", launcherGoneEnv+"_NEXT="+part, launcherGoneConf+"="+conf)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	launcher.Stdout, launcher.Stderr = w, os.Stderr
	if err := launcher.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	br := bufio.NewReader(r)
	line, _ := br.ReadString('\n')
	pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid ")))
	if err != nil {
		t.Fatalf("the launcher said %q", line)
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, br); _ = r.Close(); close(done) }()
	ended = func(d time.Duration) bool {
		select {
		case <-done:
			return true
		case <-time.After(d):
			return false
		}
	}
	t.Cleanup(func() {
		_ = launcher.Process.Kill()
		_ = launcher.Wait()
		if !ended(0) { // the pipe is open: it is still that process
			_ = syscall.Kill(pid, syscall.SIGKILL)
			ended(5 * time.Second)
		}
	})
	eventually(t, "a4sx started", func() bool { return slices.Contains(eventsIn(log), "start") })
	return launcher, ended
}

func logRows(log string) (out []map[string]any) {
	b, _ := os.ReadFile(log)
	for _, l := range strings.Split(string(b), "\n") {
		if v, err := pyjson.Loads([]byte(l)); err == nil {
			if m, ok := v.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func eventsIn(log string) (out []string) {
	for _, m := range logRows(log) {
		ev, _ := m["ev"].(string)
		out = append(out, ev)
	}
	return out
}

// A launcher killed hard: its a4sx ends by itself and in order. While the launcher lives it stays, and one that no launch
// started (no --harness-pid: an attached cell) stays without the process that started it too.
func TestA4sxEndsInOrderWithItsLauncher(t *testing.T) {
	for _, own := range []bool{true, false} {
		t.Run(map[bool]string{true: "launched", false: "attached"}[own], func(t *testing.T) {
			t.Parallel()
			dir, conf, sock := runGateSetup(t)
			if own {
				b, err := os.ReadFile(conf)
				if err != nil {
					t.Fatal(err)
				}
				s := strings.Replace(string(b), "{", `{"harness_pid": `+strconv.Itoa(os.Getpid())+", ", 1)
				if err := os.WriteFile(conf, []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			log := filepath.Join(dir, "state", "proxy.log")
			launcher, ended := launched(t, "run", dir, conf, log)
			if ended(1500 * time.Millisecond) {
				t.Fatalf("it ended beside its living launcher: %v", eventsIn(log))
			}
			_ = launcher.Process.Kill()
			_ = launcher.Wait()
			if !own {
				if ended(1500 * time.Millisecond) {
					t.Fatalf("it ended although no launch started it: %v", eventsIn(log))
				}
				return
			}
			if !ended(10 * time.Second) {
				t.Fatalf("it lives on without its launcher: %v", eventsIn(log))
			}
			if ev := eventsIn(log); !slices.Contains(ev, "launcher_gone") || ev[len(ev)-1] != "stop" {
				t.Errorf("not in order: %v", ev)
			}
			if _, err := os.Lstat(sock); !os.IsNotExist(err) {
				t.Errorf("its socket is still there: %v", err)
			}
		})
	}
}

// The unconfirmed and the waiting message end as they do at a stop.
func TestMessagesWhenTheLauncherIsGone(t *testing.T) {
	dir := shortSockDir(t)
	log := filepath.Join(dir, "proxy.log")
	launcher, ended := launched(t, "messages", dir, dir, log)
	_ = launcher.Process.Kill()
	_ = launcher.Wait()
	if !ended(10 * time.Second) {
		t.Fatalf("it lives on without its launcher: %v", eventsIn(log))
	}
	b, _ := os.ReadFile(log)
	got := map[any]any{}
	for _, m := range logRows(log) {
		if m["reason"] == "proxy_stopping" {
			got[m["msg_id"]] = m["status"]
		}
	}
	if len(got) != 2 || got["m-unconfirmed"] != "lost" || got["m-waiting"] != "dropped" {
		t.Fatalf("ended as %v\n%s", got, b)
	}
}
