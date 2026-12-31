package cellsview

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// roleEnv makes the test binary a stand-in: "proxy" and "host" only live until their input ends; "launcher" starts a
// proxy with its own arguments after "--" first and says its process id.
const roleEnv = "A4SX_CELLSVIEW_TEST_ROLE"

func TestMain(m *testing.M) {
	switch os.Getenv(roleEnv) {
	case "":
		os.Exit(testiso.Main(m))
	case "launcher":
		os.Setenv(roleEnv, "proxy")
		exe, _ := os.Executable()
		c := exec.Command(exe)
		c.Args = append([]string{"a4sx-ipc-proxy"}, strings.Fields(os.Getenv("PROXY_ARGS"))...)
		c.Stdin = os.Stdin
		if c.Start() != nil {
			os.Exit(1)
		}
		fmt.Println(c.Process.Pid)
		_ = c.Wait()
	default:
		fmt.Println(os.Getpid())
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir(), ccattach.Root(), launch.UserClaudeDir())
}

// secret stands in everything a4sx records that mustn't come out: folders, conversations, tokens.
const secret = "SECRETTEXT"

func iid(n int) string { return fmt.Sprintf("ins_%032d", n) }

func write(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if s, ok := v.(string); ok {
		b, err = []byte(s), nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := pf.SecureDir(filepath.Dir(path), testiso.Root()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(path, b); err != nil {
		t.Fatal(err)
	}
}

type obj = map[string]any

// setup empties the state and gives an island with an empty registry.
func setup(t *testing.T) (registry string) {
	t.Helper()
	registry, _ = pf.DefaultRegistry("isle")
	for _, d := range []string{cli.StateA4sx(), cli.CfgDir(), registry, launch.UserClaudeDir()} {
		if !testiso.Under(d) {
			t.Fatalf("not a test folder: %s", d)
		}
		if err := os.RemoveAll(d); err != nil {
			t.Fatal(err)
		}
	}
	write(t, cli.ConfigPath(), obj{"ipc": obj{"island": "isle"}})
	if err := pf.SecureDir(registry, testiso.Root()); err != nil {
		t.Fatal(err)
	}
	return registry
}

func store(t *testing.T, n int, name string, more obj) string {
	t.Helper()
	const mid = "msh_one"
	base := filepath.Join(cli.CellsRoot(), mid, name)
	meta := obj{"scopes": []string{"mesh:join"}, "meshes": []string{mid}, "name": name, "instance_id": iid(n), "cells": []string{iid(n)}}
	for k, v := range more {
		meta[k] = v
	}
	write(t, base+".key", secret)
	write(t, base+".json", meta)
	return iid(n)
}

// run starts a stand-in and returns its process id and the one it said (a launcher: its proxy's).
func run(t *testing.T, role, proxyArgs string, argv ...string) (pid, said int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(exe)
	c.Args = argv
	c.Env = append(os.Environ(), roleEnv+"="+role, "PROXY_ARGS="+proxyArgs)
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = c.Process.Kill(); _ = c.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if said, err = strconv.Atoi(strings.TrimSpace(line)); err != nil {
		t.Fatal(err)
	}
	return c.Process.Pid, said
}

func startOf(t *testing.T, pid int) string {
	t.Helper()
	f := cli.Proc(pid)
	if f == nil {
		t.Fatalf("process %d can't be seen", pid)
	}
	return f.Start
}

func register(t *testing.T, registry string, pid int, name string) {
	t.Helper()
	write(t, filepath.Join(registry, fmt.Sprintf("p%d.json", pid)), obj{"v": 1, "pid": pid, "proc_start": startOf(t, pid), "name": name})
}

func attachState(t *testing.T, id string, pid, port int, start, version string) {
	t.Helper()
	write(t, filepath.Join(ccattach.Root(), "cells", id+".json"), obj{"v": 1, "pid": pid, "proc_start": start, "port": port,
		"token": strings.Repeat("ab", 32), "instance_id": id, "started_at": "2026-12-20T10:00:00Z", "version": version})
}

func one(t *testing.T, id string) Cell {
	t.Helper()
	for _, c := range Cells().Cells {
		if c.InstanceID == id {
			return c
		}
	}
	t.Fatalf("cell %s isn't in the list", id)
	return Cell{}
}

func want(t *testing.T, got Cell, kind, state, reason, since string) {
	t.Helper()
	if got.Kind != kind || got.State != state || got.Reason != reason || got.Since != since || got.SettingsChanged != Unknown {
		t.Fatalf("got %+v, want kind %q, state %q, reason %q, since %q", got, kind, state, reason, since)
	}
}

func proxyArgs(id string) string { return "run --mesh-cell " + id }

func TestAttachedCellRuns(t *testing.T) {
	reg := setup(t)
	id := store(t, 1, "att", nil)
	pid, _ := run(t, "proxy", "", "a4sx-ipc-proxy", "run", "--mesh-cell", id, "--harness-kind", "claude-attach")
	register(t, reg, pid, "att")
	attachState(t, id, pid, 1, startOf(t, pid), "1.0.3")
	c := one(t, id)
	want(t, c, KindAttached, StateRunning, "", "2026-12-20T10:00:00Z")
	if c.Version != "1.0.3" || c.Name != "att" || c.MeshID != "msh_one" {
		t.Fatalf("got %+v", c)
	}
	attachState(t, id, pid, 1, startOf(t, pid), "1.0 "+secret)
	if c = one(t, id); c.Version != "" {
		t.Fatalf("a version that isn't one came out: %q", c.Version)
	}
	attachState(t, id, pid, 1, "another start", "1.0.3") // the state file of an earlier proxy, its number used again
	if c = one(t, id); c.State != StateRunning || c.Version != "" || c.Since != "" {
		t.Fatalf("took an earlier proxy's file for this one's: %+v", c)
	}
}

func TestWindowCellRuns(t *testing.T) {
	reg := setup(t)
	id, other := store(t, 1, "win", nil), store(t, 2, "win2", nil)
	pid, proxy := run(t, "launcher", proxyArgs(id), "a4sx", "launch", "--cell", "win")
	register(t, reg, proxy, "win")
	_, rec := launch.LaunchLockPaths("win", "isle")
	write(t, rec, obj{"v": 1, "pid": pid, "started": 1766000000, "cwd": "/" + secret})
	c := one(t, id)
	want(t, c, KindWindow, StateRunning, "", "2025-12-17T19:33:20Z")
	if c.Version != "" {
		t.Fatalf("nothing records a window cell's version, got %q", c.Version)
	}
	want(t, one(t, other), Unknown, StateStopped, "", "")
	write(t, rec, obj{"v": 1, "pid": pid + 1, "started": 1766000000}) // another start's record
	want(t, one(t, id), KindWindow, StateRunning, "", "")
}

// A start whose proxy isn't there (it starts, or lost it) is neither running nor stopped.
func TestLaunchWithoutProxyIsUnknown(t *testing.T) {
	reg := setup(t)
	id := store(t, 1, "win", nil)
	pid, _ := run(t, "proxy", "", "a4sx", "launch", "--cell", "win")
	_, rec := launch.LaunchLockPaths("win", "isle")
	write(t, rec, obj{"v": 1, "pid": pid, "started": 1766000000})
	want(t, one(t, id), Unknown, Unknown, "", "")

	// a cell of the same name in another mesh runs: the start is that one's, so this one doesn't run
	id2 := iid(2)
	lp, proxy := run(t, "launcher", proxyArgs(id2), "a4sx", "launch", "--cell", "win")
	register(t, reg, proxy, "win")
	write(t, rec, obj{"v": 1, "pid": lp, "started": 1766000000})
	want(t, one(t, id), Unknown, StateStopped, "", "")

	write(t, rec, obj{"v": 1, "pid": 1 << 30, "started": 1766000000}) // killed: the record stayed
	want(t, one(t, id), Unknown, StateStopped, "", "")
}

func TestStoppedByThePerson(t *testing.T) {
	setup(t)
	id := store(t, 1, "att", nil)
	write(t, filepath.Join(ccattach.Root(), "bindings.json"), obj{"seq": 1, "sessions": obj{"sess-0001": obj{"instance_id": id, "seq": 1}}})
	want(t, one(t, id), KindAttached, StateStopped, "", "")
	mark := filepath.Join(ccattach.ProxyDirOf(ccattach.Root(), id), "stopped")
	write(t, mark, "{}")
	at := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	if err := os.Chtimes(mark, at, at); err != nil {
		t.Fatal(err)
	}
	want(t, one(t, id), KindAttached, StateStoppedByPerson, "", "2026-12-21T08:00:00Z")

	// started in a window since: the mark says nothing about how that one ended, and the kind isn't provable
	last := filepath.Join(launch.AgentStateDir("att"), launch.CellLastSessionFile)
	write(t, last, obj{"v": 1, "cells": obj{id: obj{"sid": "sess-0002", "cwd": "/" + secret, "at": at.Unix() + 60}}})
	want(t, one(t, id), Unknown, StateStopped, "", "")
	write(t, last, obj{"v": 1, "cells": obj{id: obj{"sid": "sess-0002", "cwd": "/" + secret, "at": at.Unix() - 60}}})
	want(t, one(t, id), Unknown, StateStoppedByPerson, "", "2026-12-21T08:00:00Z")
}

func TestBackgroundCells(t *testing.T) {
	reg := setup(t)
	id := store(t, 1, "dep", nil)
	d := filepath.Join(cli.StateA4sx(), "deploy", "dep")
	write(t, filepath.Join(d, "cell.json"), obj{"instance_id": iid(9)}) // another cell's record
	want(t, one(t, id), Unknown, StateStopped, "", "")
	write(t, filepath.Join(d, "cell.json"), obj{"instance_id": id})
	want(t, one(t, id), KindBackground, StateStopped, "", "")
	write(t, filepath.Join(d, "status.json"), obj{"state": "signin_expired", "since": "2026-12-22T01:02:03Z", "text": secret})
	want(t, one(t, id), KindBackground, StateNeedsPerson, ReasonClaudeSigninExpired, "2026-12-22T01:02:03Z")
	write(t, filepath.Join(d, "stopped"), "{}")
	if c := one(t, id); c.Kind != KindBackground || c.State != StateStoppedByPerson || c.Reason != "" || c.Since == "" {
		t.Fatalf("got %+v", c)
	}

	hosted := store(t, 2, "vsc", nil)
	host, _ := run(t, "proxy", "", "a4sx", "agent-host", "run")
	status := filepath.Join(cli.StateA4sx(), "agent-host", "status.json")
	write(t, status, obj{"pid": host, "pid_start": startOf(t, host), "open_iids": []string{hosted}})
	want(t, one(t, hosted), KindBackground, Unknown, "", "") // the host has it open, but its proxy isn't there
	pid, _ := run(t, "proxy", "", "a4sx-ipc-proxy", "run", "--mesh-cell", hosted)
	register(t, reg, pid, "vsc")
	want(t, one(t, hosted), KindBackground, StateRunning, "", "")
	write(t, status, obj{"pid": host, "pid_start": "another start", "open_iids": []string{hosted}})
	want(t, one(t, hosted), Unknown, StateRunning, "", "")
}

// With its Claude sign-in expired or missing the proxy of a deployed cell can run on: the cell needs its person either
// way. Run by something else, or on a launch profile, that sign-in doesn't matter.
func TestDeployedCellNeedsItsSignin(t *testing.T) {
	const at = "2026-12-22T01:02:03Z"
	for _, runs := range []bool{false, true} {
		reg := setup(t)
		id := store(t, 1, "dep", nil)
		d := filepath.Join(cli.StateA4sx(), "deploy", "dep")
		plain := StateStopped
		if runs {
			plain = StateRunning
			pid, _ := run(t, "proxy", "", "a4sx-ipc-proxy", "run", "--mesh-cell", id)
			register(t, reg, pid, "dep")
		}
		is := func(access, status, state, reason, since string) {
			t.Helper()
			write(t, filepath.Join(d, "cell.json"), obj{"instance_id": id, "model_access": access})
			write(t, filepath.Join(d, "status.json"), obj{"state": status, "since": at, "text": secret})
			want(t, one(t, id), KindBackground, state, reason, since)
		}
		is("host-signin", "running", plain, "", "")
		is("host-signin", "signin_expired", StateNeedsPerson, ReasonClaudeSigninExpired, at)
		is("host-signin", "needs_signin", StateNeedsPerson, ReasonClaudeSigninMissing, at)
		is("profile", "signin_expired", plain, "", "")

		limit, since := "", ""
		if runs { // it goes on by itself after the reset; without its proxy the record can be older than that
			limit, since = ReasonUsageLimit, at
		}
		for access, w := range map[string][2]string{"host-signin": {limit, since}, "profile": {}} {
			write(t, filepath.Join(d, "cell.json"), obj{"instance_id": id, "model_access": access})
			write(t, filepath.Join(d, "status.json"), obj{"state": "stopped", "detail": "limited", "since": at, "text": secret})
			want(t, one(t, id), KindBackground, plain, w[0], w[1])
		}
	}

	reg := setup(t)
	win, att, hosted := store(t, 1, "win", nil), store(t, 2, "att", nil), store(t, 3, "vsc", nil)
	for n, id := range map[string]string{"win": win, "att": att, "vsc": hosted} {
		d := filepath.Join(cli.StateA4sx(), "deploy", n)
		write(t, filepath.Join(d, "cell.json"), obj{"instance_id": id})
		write(t, filepath.Join(d, "status.json"), obj{"state": "signin_expired", "since": at})
	}
	_, proxy := run(t, "launcher", proxyArgs(win), "a4sx", "launch", "--cell", "win")
	register(t, reg, proxy, "win")
	want(t, one(t, win), KindWindow, StateRunning, "", "")
	pid, _ := run(t, "proxy", "", "a4sx-ipc-proxy", "run", "--mesh-cell", att, "--harness-kind", "claude-attach")
	register(t, reg, pid, "att")
	want(t, one(t, att), KindAttached, StateRunning, "", "")
	host, _ := run(t, "proxy", "", "a4sx", "agent-host", "run")
	write(t, filepath.Join(cli.StateA4sx(), "agent-host", "status.json"),
		obj{"pid": host, "pid_start": startOf(t, host), "open_iids": []string{hosted}})
	pid, _ = run(t, "proxy", "", "a4sx-ipc-proxy", "run", "--mesh-cell", hosted)
	register(t, reg, pid, "vsc")
	want(t, one(t, hosted), KindBackground, StateRunning, "", "")
}

// A cell in a window whose Claude Code waits for its person needs that person; working for long doesn't.
func TestWindowCellWaitsForItsPerson(t *testing.T) {
	reg := setup(t)
	id := store(t, 1, "win", nil)
	claude, _ := run(t, "proxy", "", "claude")
	_, proxy := run(t, "launcher", proxyArgs(id)+" --harness-pid "+strconv.Itoa(claude), "a4sx", "launch", "--cell", "win")
	register(t, reg, proxy, "win")
	want(t, one(t, id), KindWindow, StateRunning, "", "") // no record
	for _, x := range [][4]string{
		{"waiting", startOf(t, claude), StateNeedsPerson, ReasonWaitsForAnswer},
		{"busy", startOf(t, claude), StateRunning, ""},
		{"waiting", "1", StateRunning, ""}, // an earlier process with this number
	} {
		write(t, filepath.Join(cli.StateA4sx(), "harness", "win", "claude", "sessions", strconv.Itoa(claude)+".json"),
			obj{"pid": claude, "procStart": x[1], "status": x[0], "waitingFor": secret, "statusUpdatedAt": 1})
		want(t, one(t, id), KindWindow, x[2], x[3], "")
	}
}

func TestMovedAway(t *testing.T) {
	setup(t)
	id := store(t, 1, "gone", obj{"moved_away": obj{"at": "2026-12-01T00:00:00Z", "os": "linux"}})
	want(t, one(t, id), Unknown, StateStopped, ReasonMovedElsewhere, "")
}

// Without a look at the running proxies no cell is called stopped.
func TestNoRegistryNoStopped(t *testing.T) {
	reg := setup(t)
	id := store(t, 1, "a", nil)
	want(t, one(t, id), Unknown, StateStopped, "", "")
	for i := range 257 { // more than RunningCells reads: the cell's proxy can be behind them
		if err := os.WriteFile(filepath.Join(reg, fmt.Sprintf("%03d.json", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want(t, one(t, id), Unknown, Unknown, "", "")
	if err := os.RemoveAll(reg); err != nil {
		t.Fatal(err)
	}
	want(t, one(t, id), Unknown, Unknown, "", "")
	if !cli.Win() { // others can write there: RunningCells doesn't read it
		if err := os.Mkdir(reg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(reg, 0o755); err != nil {
			t.Fatal(err)
		}
		want(t, one(t, id), Unknown, Unknown, "", "")
	}
}

func TestUnreadableListIsSaid(t *testing.T) {
	setup(t)
	id := store(t, 1, "a", nil)
	if Cells().Incomplete {
		t.Fatal("no list file is no broken one")
	}
	write(t, cli.CellsListPath(), "{broken")
	if l := Cells(); !l.Incomplete || len(l.Cells) != 1 || l.Cells[0].InstanceID != id {
		t.Fatalf("got %+v", l)
	}
}

func answer(at string, more string) string {
	return `{"type":"assistant","timestamp":"` + at + `","message":{"content":"` + secret + `"}` + more + "}\n"
}

func TestLastWork(t *testing.T) {
	setup(t)
	id := store(t, 1, "a", nil)
	is := func(want string) {
		t.Helper()
		if c := one(t, id); c.LastWork != want {
			t.Fatalf("last work %q, want %q", c.LastWork, want)
		}
	}
	is("")
	write(t, filepath.Join(launch.AgentStateDir("a"), launch.CellLastSessionFile), obj{"v": 1, "cells": obj{id: obj{"sid": "sess-0001", "cwd": "/w", "at": 5}}})
	is("")
	own := filepath.Join(cli.StateA4sx(), "harness", "a", "claude", "projects", "-w", "sess-0001.jsonl")
	write(t, own, `{"type":"user","timestamp":"2026-12-20T12:00:00Z"}`+"\n")
	is("") // a question isn't the cell's work, and the file's time isn't one either
	head := answer("2026-12-20T10:00:00.700Z", "") + answer("2026-12-20T11:00:00Z", `,"isApiErrorMessage":true`) + `{"type":"user","timestamp":"2026-12-20T12:00:00Z"}` + "\n"
	write(t, own, head)
	is("2026-12-20T10:00:00Z")
	write(t, own, head+`{"type":"user","x":"`+strings.Repeat("x", tailMax)+`"}`+"\n")
	is("") // further back than what is looked at
	write(t, own, head)

	chat := filepath.Join(launch.UserClaudeDir(), "projects", "-w", "sess-0002.jsonl")
	write(t, chat, answer("2026-12-21T10:00:00Z", ""))
	bind := func(harness, at string) {
		write(t, filepath.Join(ccattach.Root(), "bindings.json"), obj{"seq": 1, "sessions": obj{"sess-0002": obj{"instance_id": id, "seq": 1, "cwd": "/w", "harness": harness, "bound_at": at}}})
	}
	bind("", "2026-12-21T09:00:00Z")
	is("2026-12-21T10:00:00Z")
	bind("", "2026-12-21T11:00:00Z") // the chat worked before it was this cell
	is("2026-12-20T10:00:00Z")
	bind("agy-attach", "2026-12-21T09:00:00Z") // not a conversation of Claude Code
	is("2026-12-20T10:00:00Z")
	write(t, own, answer("2099-01-01T00:00:00Z", ""))
	is("")
}

func unchanged(t *testing.T, before map[string]string) {
	t.Helper()
	now := tree(t)
	for p, v := range now {
		if before[p] != v {
			t.Errorf("a look changed %s: %q, now %q", p, before[p], v)
		}
	}
	if len(now) != len(before) {
		t.Errorf("a look left %d entries of %d", len(now), len(before))
	}
}

func tree(t *testing.T) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(testiso.Root(), func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p) // not the entry's Info: Windows brings a folder's time in its parent's list up to date late
		if err != nil {
			return err
		}
		m[p] = fmt.Sprint(fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// It writes nothing, waits for no lock, asks no proxy, and says no path, text or token.
func TestOnlyReads(t *testing.T) {
	reg := setup(t)
	id := store(t, 1, "att", nil)
	store(t, 2, "win", nil)
	none := tree(t)
	Cells() // without the attach folder: it isn't made
	unchanged(t, none)

	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	pid, _ := run(t, "proxy", "", "a4sx-ipc-proxy", "run", "--mesh-cell", id, "--harness-kind", "claude-attach")
	register(t, reg, pid, secret)
	attachState(t, id, pid, port, startOf(t, pid), "1.0.3")
	write(t, filepath.Join(launch.AgentStateDir("win"), launch.CellLastSessionFile), obj{"v": 1, "cells": obj{iid(2): obj{"sid": "sess-0001", "cwd": "/" + secret, "at": 5}}})
	write(t, filepath.Join(cli.StateA4sx(), "harness", "win", "claude", "projects", "-"+secret, "sess-0001.jsonl"), answer("2026-12-20T10:00:00Z", ""))
	lockPath, _ := launch.LaunchLockPaths("win", "isle")
	for _, p := range []string{lockPath, cli.CellsListPath() + ".lock", filepath.Join(ccattach.Root(), "attach.lock")} {
		write(t, p, "")
		l, err := cli.TryLock(p)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Unlock()
	}

	before := tree(t)
	from := time.Now()
	l := Cells()
	if d := time.Since(from); d > 5*time.Second {
		t.Fatalf("took %s with the locks held", d)
	}
	unchanged(t, before)
	if n := asked.Load(); n != 0 {
		t.Fatalf("it asked the proxy %d times", n)
	}
	b, _ := json.Marshal(l)
	if len(l.Cells) != 2 || !strings.Contains(string(b), `"last_work":"2026-12-20T10:00:00Z"`) {
		t.Fatalf("got %s", b)
	}
	for _, s := range []string{secret, "sess-", "abab", testiso.Root(), "/", `\`} {
		if strings.Contains(string(b), s) {
			t.Fatalf("%q came out: %s", s, b)
		}
	}
}

func TestPullOnlyHarnessesCellsView(t *testing.T) {
	reg := setup(t)
	harnesses := []string{
		cli.CursorHarness,
		cli.CodexHarness,
		cli.OpenCodeHarness,
		cli.ChatGPTHarness,
		cli.GrokHarness,
	}
	sessions := obj{}
	runningIDs := make(map[string]string, len(harnesses))
	stoppedIDs := make(map[string]string, len(harnesses))
	for i, h := range harnesses {
		runID := store(t, i*2+1, "run-"+h, nil)
		stopID := store(t, i*2+2, "stop-"+h, nil)
		runningIDs[h] = runID
		stoppedIDs[h] = stopID
		sessions[h+"-"+runID] = obj{"instance_id": runID, "cell": "run-" + h, "harness": h, "proxy_kind": "mcp-attach", "seq": i*2 + 1}
		sessions[h+"-"+stopID] = obj{"instance_id": stopID, "cell": "stop-" + h, "harness": h, "proxy_kind": "mcp-attach", "seq": i*2 + 2}
		pid, _ := run(t, "proxy-"+h, "", "a4sx-ipc-proxy", "run", "--mesh-cell", runID, "--harness-kind", cli.MCPAttachHarness, "--harness", h)
		register(t, reg, pid, "run-"+h)
	}
	write(t, filepath.Join(ccattach.Root(), "bindings.json"), obj{"v": 1, "seq": 10, "sessions": sessions})

	got := Cells()
	byID := make(map[string]Cell, len(got.Cells))
	for _, c := range got.Cells {
		byID[c.InstanceID] = c
	}
	for _, h := range harnesses {
		rc := byID[runningIDs[h]]
		if rc.Kind != KindAttached || rc.State != StateRunning {
			t.Fatalf("running %s cell mismatch: %+v", h, rc)
		}
		sc := byID[stoppedIDs[h]]
		if sc.Kind != KindAttached || sc.State != StateStopped {
			t.Fatalf("stopped %s cell mismatch: %+v", h, sc)
		}
	}
}
