//go:build !windows

package launch

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// TestStopAfterStoredHelper is a4sx in a process of its own: it stores a cell from a code, then hangs where STOP_AT says.
func TestStopAfterStoredHelper(t *testing.T) {
	at := os.Getenv("STOP_AT")
	if at == "" {
		t.Skip("only as a helper process")
	}
	resetCellsStore(t)
	base := "127.0.0.1:9"
	if at == "token" { // the router token takes its time
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			_, _ = os.Stderr.WriteString("NOW\n")
			time.Sleep(20 * time.Second)
		}))
		defer srv.Close()
		base = strings.TrimPrefix(srv.URL, "http://")
	}
	args := []string{"--cell", "-", "--mesh", "msh_stop1", "--mesh-reduced-isolation"}
	if at == "running" {
		args = append(args, "--local-login")
	}
	bin := os.Getenv("STOP_BIN")
	os.Exit(RunWithDeps(args, cli.Streams{Out: os.Stdout, Err: os.Stderr}, Deps{ClaudeBin: bin, ProxyBin: bin, SkipProxy: true, Cwd: t.TempDir(),
		GraceTimeout: time.Second, Env: os.Environ(),
		CellByCode: func(cli.Streams, string) (storeCell, error) {
			return func(_ string, stored func(*cli.Cell)) (*cli.Cell, error) {
				cell := writeStoredCellFixture(t, "msh_stop1", "stopcell", "ins_stop0001", base, "a4sx_MADE_UP_KEY_0123456789")
				stored(&cell)
				if at == "storing" { // the code's own part has let the signals go, the start isn't on yet
					_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
					time.Sleep(200 * time.Millisecond)
				}
				return &cell, nil
			}, nil
		}}))
}

// However a4sx is stopped before Claude Code runs, the person reads that the cell is kept and how to start it.
func TestAStopBeforeClaudeCodeRunsIsExplained(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	bin := buildFakeHelper(t)
	for _, c := range []struct {
		at   string
		sig  syscall.Signal
		line bool
	}{{"token", syscall.SIGINT, true}, {"token", syscall.SIGTERM, true}, {"token", syscall.SIGHUP, true}, {"storing", syscall.SIGTERM, true}, {"running", syscall.SIGTERM, false}} {
		t.Run(c.at+" "+c.sig.String(), func(t *testing.T) {
			resetCellsStore(t)
			report := filepath.Join(t.TempDir(), "r.json")
			cmd, said := exec.Command(os.Args[0], "-test.run=^TestStopAfterStoredHelper$"), &lockedBuffer{}
			cmd.Env = append(os.Environ(), "STOP_AT="+c.at, "STOP_BIN="+bin, "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report, "FAKE_SLEEP_MS=20000")
			cmd.Stdout, cmd.Stderr, cmd.WaitDelay = said, said, 5*time.Second
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill() }()
			reached := func() bool {
				_, err := os.Stat(report)
				return c.at == "storing" || c.at == "token" && strings.Contains(said.String(), "NOW") || c.at == "running" && err == nil
			}
			for end := time.Now().Add(20 * time.Second); !reached(); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("never got there:\n%s", said)
				}
			}
			began := time.Now()
			if c.at != "storing" {
				_ = cmd.Process.Signal(c.sig)
			}
			_ = cmd.Wait()
			if took := time.Since(began); took > 10*time.Second {
				t.Errorf("it took %v to stop", took)
			}
			if n := strings.Count(said.String(), "was not started"); (n == 1) != c.line || n > 1 {
				t.Errorf("said %d times that it wasn't started:\n%s", n, said)
			}
			if code := cmd.ProcessState.ExitCode(); c.line && code != 128+int(c.sig) {
				t.Errorf("exit code %d", code)
			}
			if _, err := os.Stat(report); c.line && err == nil {
				t.Error("Claude Code was started")
			}
		})
	}
}

// A stop in the moment of the start itself: Claude Code may not have got it, so a4sx ends it.
func TestAStopWhileClaudeCodeIsBeingStarted(t *testing.T) {
	ended := 0
	g := &startStop{end: func(int) { ended++ }}
	g.catch()
	g.letGo()
	ran := false
	rc, err := Supervise(SuperviseConfig{HarnessArgv: []string{"/bin/sleep", "30"}, HarnessEnv: os.Environ(), Streams: cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
		BeforeHarness: func() {
			g.starting()
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			// Wait deterministically for g's signal goroutine to consume SIGTERM into g.by
			// before Supervise calls g.started() (which calls signal.Stop); otherwise a
			// delayed signal delivery under load terminates the test binary (exit 143).
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				g.mu.Lock()
				got := g.by != nil
				g.mu.Unlock()
				if got {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		},
		StopAsked: g.started, OnHarnessStart: func(int) { ran = true }})
	var x *cli.ExitError
	if !errors.As(err, &x) || x.Status != 128+int(syscall.SIGTERM) || ran || ended != 0 {
		t.Errorf("rc %d, %v, ran %v, ended %d times", rc, err, ran, ended)
	}
}

func TestStartStopWithoutANewCell(t *testing.T) {
	var g *startStop
	g.letGo()
	g.starting()
	if _, asked := g.started(); asked {
		t.Error("asked")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
