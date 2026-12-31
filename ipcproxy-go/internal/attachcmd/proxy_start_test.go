package attachcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// #3349 S5: the proxy start, end to end against a fake Go ipc-proxy (this test binary in helper mode): the probe
// before a replace (T1b, S2), the replace, start.lock, exit 17, the key passed to the child and the scrubbed
// environment, and the key's own refusals.

const testIID = "ins_7777777777777777777777777777777"

type startFix struct {
	base, out, key string
	cell           cli.Cell
	kids           []*exec.Cmd
	reaped         []chan struct{}
}

func newStartFix(t *testing.T, cfg string) *startFix {
	t.Helper()
	tmpParent := ""
	if runtime.GOOS == "darwin" {
		tmpParent = "/tmp"
	}
	base, err := os.MkdirTemp(tmpParent, "a4") // short: the guard's socket path must fit 107 bytes (103 on macOS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	f := &startFix{base: base, out: filepath.Join(base, "out")}
	_ = os.MkdirAll(f.out, 0o700)
	for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, base)
	}
	cfgPath := filepath.Join(base, "config.json")
	_ = os.WriteFile(cfgPath, []byte(cfg), 0o600)
	t.Setenv("A4SX_CONFIG", cfgPath)
	exe, _ := os.Executable()
	t.Setenv("A4SX_IPC_PROXY_BIN", exe)
	t.Setenv(helperEnv, "proxy") // the children: the fake proxy (TestMain reads it at their start only)
	t.Setenv("FAKE_OUT", f.out)
	t.Setenv("FAKE_CAPS_OMIT", "")
	t.Setenv("FAKE_RUN", "")
	proxyCaps = map[string]cli.Obj{}
	// the cell's key, private (0600, or the private DACL at create time)
	kd := filepath.Join(cli.CellsRoot(), "msh_1")
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	f.key = filepath.Join(kd, "bob.key")
	if err := cli.WritePrivate(f.key, []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	f.cell = cli.Cell{StoredCell: cli.StoredCell{MeshID: "msh_1", Name: "bob", InstanceID: testIID, Key: f.key,
		MeshName: "gotest-isl", HasMeshName: true}, Base: "127.0.0.1:1", HasBase: true}
	t.Cleanup(f.killAll)
	return f
}

// foreignProxy starts a running proxy of the cell that isn't this build's (impl py): a sleeper whose argv names
// the cell, with its state file.
func (f *startFix) foreignProxy(t *testing.T) int {
	t.Helper()
	exe, _ := os.Executable()
	c := exec.Command(exe, "--mesh-cell", testIID)
	c.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	f.kids = append(f.kids, c)
	// reap it as soon as it ends: a real foreign proxy isn't this process's child, so a stopped one never lingers as
	// a zombie that /proc (and so cli.Proc) still lists as running
	done := make(chan struct{})
	f.reaped = append(f.reaped, done)
	go func() { _ = c.Wait(); close(done) }()
	testiso.WaitCmdline(t, c.Process.Pid, "")
	var start string
	for i := 0; i < 100 && start == ""; i++ {
		if p := cli.Proc(c.Process.Pid); p != nil {
			start = p.Start
		}
		time.Sleep(20 * time.Millisecond)
	}
	d, _ := ccattach.Dir()
	st := pyjson.Obj{{K: "v", V: 1}, {K: "pid", V: c.Process.Pid}, {K: "proc_start", V: start}, {K: "port", V: 1},
		{K: "token", V: strings.Repeat("a", 64)}, {K: "cell", V: "bob"}, {K: "instance_id", V: testIID},
		{K: "impl", V: "py"}}
	_ = os.MkdirAll(filepath.Join(d, "cells"), 0o700)
	if err := os.WriteFile(filepath.Join(d, "cells", testIID+".json"), []byte(pyjson.Dumps(st)), 0o600); err != nil {
		t.Fatal(err)
	}
	if ccattach.ProxyState(testIID) == nil {
		t.Fatal("the foreign proxy's state isn't live")
	}
	return c.Process.Pid
}

func (f *startFix) killAll() {
	for i, c := range f.kids {
		_ = c.Process.Kill()
		<-f.reaped[i]
	}
	f.endProxy()
}

// endProxy ends the stand-in proxy the cell's state file names, and waits for it: while one still runs, Windows can't
// delete the test program, and `go test` ends with exit 1 although every test passed.
func (f *startFix) endProxy() {
	if st := ccattach.ProxyState(testIID); st != nil {
		pv, _ := st.Get("pid")
		if pid, ok := intOf(pv); ok && pid != os.Getpid() {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
				_, _ = p.Wait() // not our child on Unix: an error at once
			}
		}
	}
}

func alive(pid int) bool { return cli.Proc(pid) != nil }

func waitGone(pid int) bool {
	for i := 0; i < 150; i++ {
		if !alive(pid) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// T1b: the new Go proxy can't serve the cell (no claude_attach): the running one keeps running, nothing changes.
func TestStartKeepsAForeignProxyWhenTheProbeFails(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("FAKE_CAPS_OMIT", attachCap)
	victim := f.foreignProxy(t)
	var errb strings.Builder
	pid, ok, _ := startProxy(cli.Streams{Out: &errb, Err: &errb}, f.cell)
	if !ok || pid != victim || !alive(victim) {
		t.Fatalf("pid %d ok %v, victim alive %v; %s", pid, ok, alive(victim), errb.String())
	}
	if !strings.Contains(errb.String(), "This cell keeps running on its current ipc-proxy for now") {
		t.Fatalf("no T1b line: %q", errb.String())
	}
}

// #3349 S2: a Go-only refusal (ipc.listen) is said before the stop: the running proxy keeps running.
func TestStartKeepsAForeignProxyWhenAGoOnlyRefusalApplies(t *testing.T) {
	f := newStartFix(t, `{"ipc": {"listen": "127.0.0.1:7000"}}`)
	victim := f.foreignProxy(t)
	var errb strings.Builder
	pid, ok, _ := startProxy(cli.Streams{Out: &errb, Err: &errb}, f.cell)
	if !ok || pid != victim || !alive(victim) || !strings.Contains(errb.String(), "direct listener") {
		t.Fatalf("pid %d ok %v, victim alive %v; %s", pid, ok, alive(victim), errb.String())
	}
}

// The replace: the foreign proxy is stopped, this build's starts, gets the key through its fd or handle, and no
// credential in its environment (scrubbed via agyattach.ScrubProxyEnv).
func TestStartReplacesAForeignProxyAndPassesOnlyTheKey(t *testing.T) {
	f := newStartFix(t, "{}")
	clearProxyEnvVariants(t)
	banned := []string{
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_BASE_URL",
		"CLAUDE_CODE_OAUTH_TOKEN", "A4SX_SESSION", "AGENT_MDX_API_KEY", "POLARIS_UPSTREAM_KEY", "EMIT_TOKEN_FILE",
		"GITHUB_TOKEN", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN",
		"ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN", "HTTPS_PROXY",
	}
	for _, k := range banned {
		if k == "HTTPS_PROXY" {
			t.Setenv(k, "http://canaryuser:canarypass@proxy.example:8080")
		} else {
			t.Setenv(k, "canary-"+k)
		}
	}
	t.Setenv("HTTP_PROXY", "http://proxy.corp:8080")
	t.Setenv("CLAUDE_CONFIG_DIR", "/tmp/canary-claude-cfg")
	victim := f.foreignProxy(t)
	var errb strings.Builder
	pid, ok, busy := startProxy(cli.Streams{Out: &errb, Err: &errb}, f.cell)
	if !ok || busy || pid == victim {
		t.Fatalf("pid %d ok %v busy %v why %q; %s", pid, ok, busy, last.Why, errb.String())
	}
	if !waitGone(victim) {
		t.Fatal("the foreign proxy still runs")
	}
	if st := ccattach.ProxyState(testIID); st == nil || cli.GetStr(st, "impl") != "go" {
		t.Fatalf("no live state of the new proxy: %v", st)
	}
	key, _ := os.ReadFile(filepath.Join(f.out, "key.txt"))
	if string(key) != "ge_read_"+strings.Repeat("k", 40) {
		t.Fatalf("the child read %q from its inherited key", key)
	}
	env, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
	envNames := strings.Split(string(env), "\n")
	for _, k := range banned {
		for _, n := range envNames {
			if strings.EqualFold(n, k) {
				t.Errorf("%s reached the proxy's environment", k)
			}
		}
	}
	for _, keep := range []string{"CLAUDE_CONFIG_DIR", "HTTP_PROXY"} {
		found := false
		for _, n := range envNames {
			if strings.EqualFold(n, keep) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s did not survive into the proxy's environment", keep)
		}
	}
}

// One start at a time: start.lock held elsewhere is "busy", and nothing is started.
func TestStartIsBusyWhileAnotherStartHoldsTheLock(t *testing.T) {
	f := newStartFix(t, "{}")
	d, _ := ccattach.Dir()
	pd := ccattach.ProxyDirOf(d, testIID)
	if err := cli.EnsurePrivateDir(pd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	l, err := cli.TryLock(filepath.Join(pd, startLockName))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Unlock()
	_, ok, busy := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell)
	if ok || !busy {
		t.Fatalf("ok %v busy %v why %q", ok, busy, last.Why)
	}
	if _, err := os.Stat(filepath.Join(f.out, "key.txt")); err == nil {
		t.Fatal("a proxy was started while the lock was held")
	}
}

// Exit 17 (another proxy of the cell holds its run lock) is no failure: the start waits for that one's state file.
func TestStartWaitsThroughExit17ForTheOtherProxy(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("FAKE_RUN", "exit17")
	d, _ := ccattach.Dir()
	marker := filepath.Join(f.out, "attach_dir.txt")
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(marker); err == nil {
				writeLiveState(d, testIID, "go") // the other proxy's state: this test process stands in for it
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		<-done
	})
	_, ok, _ := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell)
	if !ok || last.Why != "" {
		t.Fatalf("ok %v why %q", ok, last.Why)
	}
}

// The key's own refusals: none stored, and (POSIX) a key that others may read.
func TestStartRefusesAMissingOrOpenKey(t *testing.T) {
	f := newStartFix(t, "{}")
	_ = os.Remove(f.key)
	if _, ok, _ := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell); ok || last.Why != cli.NoMeshKeyText {
		t.Fatalf("missing key: ok %v why %q", ok, last.Why)
	}
	if runtime.GOOS == "windows" {
		return
	}
	_ = os.WriteFile(f.key, []byte("k\n"), 0o644)
	_ = os.Chmod(f.key, 0o644)
	if _, ok, _ := startProxy(cli.Streams{Out: os.Stderr, Err: os.Stderr}, f.cell); ok ||
		!strings.Contains(last.Why, "must be a regular file of yours with mode 600") {
		t.Fatalf("open key: ok %v why %q", ok, last.Why)
	}
	if _, err := os.Stat(filepath.Join(f.out, "key.txt")); err == nil {
		t.Fatal("a proxy was started with a refused key")
	}
	_ = pf.Replace // (pf is used by the Windows-only parts of this package's tests)
}

// The runtime mesh self-test (probe before replace): a Go proxy whose
// mesh-capabilities leaves out "mesh" (mesh mode can't run on this OS) never replaces a running proxy, which keeps
// running (T1b, the approved keep text); with none running, nothing is started and the reason is said.
func TestStartKeepsAForeignProxyWhenThisBuildCantRunMeshMode(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("FAKE_CAPS_OMIT", "mesh")
	victim := f.foreignProxy(t)
	var errb strings.Builder
	pid, ok, _ := startProxy(cli.Streams{Out: &errb, Err: &errb}, f.cell)
	if !ok || pid != victim || !alive(victim) {
		t.Fatalf("pid %d ok %v, victim alive %v; %s", pid, ok, alive(victim), errb.String())
	}
	if !strings.Contains(errb.String(), "This cell keeps running on its current ipc-proxy for now") {
		t.Fatalf("no T1b line: %q", errb.String())
	}
}

func TestStartRefusesWhenThisBuildCantRunMeshMode(t *testing.T) {
	f := newStartFix(t, "{}")
	t.Setenv("FAKE_CAPS_OMIT", "mesh")
	var errb strings.Builder
	if _, ok, _ := startProxy(cli.Streams{Out: &errb, Err: &errb}, f.cell); ok {
		t.Fatal("a proxy without mesh mode was started")
	}
	want := strings.TrimPrefix(cli.Format(cli.MeshTextNoProxyMesh, "prog", cli.Prog), cli.Prog+": ")
	if !strings.Contains(last.Why, want[:40]) {
		t.Fatalf("why %q, want %q", last.Why, want)
	}
	if _, err := os.Stat(filepath.Join(f.out, "key.txt")); err == nil {
		t.Fatal("the proxy ran")
	}
}
