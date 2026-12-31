package proxy

import (
	"bytes"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// runGateEnv makes TestRunGateHelper (in a child process of the test binary) run MainRun with a failing pf.Uid.
const runGateEnv = "A4SX_GO_TEST_RUN_GATE"

// TestRunGateHelper is the child process of TestGuardIsolationRefusesWithoutAUid; on its own it does nothing.
func TestRunGateHelper(t *testing.T) {
	mode := os.Getenv(runGateEnv)
	if mode == "" {
		t.Skip("child process of TestGuardIsolationRefusesWithoutAUid only")
	}
	if mode == "uiderr" { // who "we" are can't be found (pf.Uid fails)
		pfUid = uidButErr
	}
	MainRun([]string{"--config", os.Getenv(runGateEnv + "_CONF")})
	os.Exit(0)
}

// runGateSetup builds everything `run --config` needs to get as far as binding its link socket: an identity, the
// overlay and runtime markers, and a config whose every path is inside one fresh dir (also HOME).
func runGateSetup(t *testing.T) (dir, conf, sock string) {
	t.Helper()
	// a short dir of its own: t.TempDir() carries the test's name, and the socket paths below it must stay under
	// the 108-byte AF_UNIX limit on every OS (on Windows %TEMP% alone is long)
	var err error
	if dir, err = os.MkdirTemp("", "rg"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfg, rt, state := filepath.Join(dir, "cfg"), filepath.Join(dir, "rt"), filepath.Join(dir, "state")
	for _, d := range []string{cfg, rt, state} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	identPath := filepath.Join(dir, "identity.json")
	ident := EnsureIdentity(identPath, "gate", "isl")
	aid, _ := ident["aid"].(string)
	pid := ProxyIDOf(aid)
	if aid == "" {
		t.Fatalf("no identity: %v", ident)
	}
	if err := os.WriteFile(filepath.Join(cfg, OverlayMarker), []byte(aid+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rt, HrunMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sock = filepath.Join(dir, "l.sock")
	conf = filepath.Join(dir, "c.json")
	doc := pyjson.Obj{{K: "agent", V: "gate"}, {K: "island", V: "isl"}, {K: "proxy_id", V: pid},
		{K: "identity_file", V: identPath}, {K: "state_dir", V: state}, {K: "config_dir", V: cfg},
		{K: "runtime_dir", V: rt}, {K: "link_listen", V: sock}}
	if err := os.WriteFile(conf, []byte(pyjson.Dumps(doc)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, conf, sock
}

func gateChild(t *testing.T, mode, dir, conf string, extra ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunGateHelper$", "-test.count=1")
	cmd.Env = append(append(os.Environ(), extra...), runGateEnv+"="+mode, runGateEnv+"_CONF="+conf, "HOME="+dir,
		"XDG_STATE_HOME="+filepath.Join(dir, "xs"), "XDG_CONFIG_HOME="+filepath.Join(dir, "xc"),
		"XDG_RUNTIME_DIR=", "CLAUDE_CONFIG_DIR=")
	// #3037 L1 safety net: a child still running at the test's end (a t.Fatal before its kill, an unbounded
	// CombinedOutput) is killed; ErrProcessDone and a never-started child are fine.
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	return cmd
}

// tree lists every path below dir with its type: what the run made, if anything.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out = append(out, p+" "+d.Type().String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// refusedRunWith runs a gate child and checks: exit 3, exactly the expected refusal text, and the dir as it was.
func refusedRunWith(t *testing.T, dir string, cmd *exec.Cmd, text string) {
	t.Helper()
	before := tree(t, dir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := runBounded(t, cmd)
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != ExitGuard {
		t.Fatalf("want exit %d, got %v (stderr %q)", ExitGuard, err, stderr.String())
	}
	if got, want := stderr.String(), "ipc-proxy: "+text+"\n"; got != want {
		t.Fatalf("stderr:\n got %q\nwant %q", got, want)
	}
	if after := tree(t, dir); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("the refused command changed the filesystem:\nbefore %v\nafter  %v", before, after)
	}
}

// F5: with the gate open but no uid (pf.Uid failing), the isolation guard refuses instead of skipping the
// default-runtime-dir check.
func TestGuardIsolationRefusesWithoutAUid(t *testing.T) {
	dir, conf, _ := runGateSetup(t)
	refusedRunWith(t, dir, gateChild(t, "uiderr", dir, conf), WinIsolationRefusedText)
}

// F3: an accepted link connection is refused when pf.Uid fails, even though the peer's uid is ours.
func TestHandshakeRefusesWithoutAUid(t *testing.T) {
	old := pfUid
	pfUid = uidButErr
	defer func() { pfUid = old }()
	dir := t.TempDir()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	srv, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{ID: "p-test", State: dir}
	done := make(chan struct{})
	go func() { p.handshake(srv, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake went on without a uid")
	}
	log, _ := os.ReadFile(filepath.Join(dir, "proxy.log"))
	if !strings.Contains(string(log), `"ev": "link_refused"`) || !strings.Contains(string(log), `"foreign_uid"`) {
		t.Fatalf("no link_refused event: %s", log)
	}
}

// runBounded runs a child that must refuse at once: one that is still running after 20 s did not refuse (it
// started), so it is killed and the test fails instead of hanging.
func runBounded(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("the child did not refuse: still running after 20 s")
		return nil
	}
}

// uidButErr is a failing pf.Uid that still gives the right uid, so only the error check can refuse.
func uidButErr() (int, error) { return os.Getuid(), pf.ErrAccessUnverified }
