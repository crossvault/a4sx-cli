package ccplugin

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// tests/test_cli_contract_launched_cell.py runs the same against both programs; here the launch is this test's parent
// process and the cell's Claude Code this process.
func launchedCellForTest(t *testing.T, launchPID int) (overlay, run string) {
	t.Helper()
	home := t.TempDir()
	run, err := os.MkdirTemp("", "lc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(run) })
	overlay = filepath.Join(home, "a4sx", "harness", "erin", "claude")
	state := filepath.Join(home, "a4sx", "agents", "erin", "state")
	for _, d := range []string{filepath.Join(overlay, "sessions"), state, filepath.Join(run, "cc-socks")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, s := range map[string]string{
		filepath.Join(overlay, launchOverlayMarker): "aid\n",
		filepath.Join(run, launchHrunMarker):        "aid\n",
		filepath.Join(overlay, launchDiagFile):      `{"cell":"erin","mesh_id":"msh_1","mesh_name":"team"}`,
		filepath.Join(state, "launch-default.json"): fmt.Sprintf(`{"v":1,"pid":%d}`, launchPID),
	} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{"XDG_STATE_HOME": home, "CLAUDE_CONFIG_DIR": overlay, "XDG_RUNTIME_DIR": run,
		"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"} {
		t.Setenv(k, v)
	}
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	orig := findHostFunc
	findHostFunc = func() (HostIdentity, bool) { return HostIdentity{PID: os.Getpid(), Start: start}, true }
	t.Cleanup(func() { findHostFunc = orig; closeOwnSocket() })
	return overlay, run
}

func TestLaunchedCellToolsAnswerAsTheCell(t *testing.T) {
	overlay, run := launchedCellForTest(t, os.Getppid())
	if got, isErr := callCCTool("status", nil); isErr || got != fmtText(TextMStatusBound, "cell", "erin", "mesh", "team", "n", "0") {
		t.Fatalf("status = %q, %v", got, isErr)
	}
	if runtime.GOOS == "windows" {
		return // the peer below is a unix socket
	}
	sock := filepath.Join(run, "cc-socks", "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	rec := fmt.Sprintf(`{"pid":%d,"name":"bob","messagingSocketPath":%q,"cwd":"/a4sx-ipc-mirror/bob"}`, os.Getpid(), sock)
	if err := os.WriteFile(filepath.Join(overlay, "sessions", "1.json"), []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if txt, isErr := callCCTool("list_peers", nil); isErr || txt != "bob" {
		t.Fatalf("list_peers = %q, %v", txt, isErr)
	}
	if txt, isErr := callCCTool("send_message", map[string]any{"to": "bob", "text": "hi"}); isErr || txt != fmtText(TextGrokSent, "to", "bob") {
		t.Fatalf("send_message = %q, %v", txt, isErr)
	}
	if frame := <-got; !strings.Contains(frame, `from-name=\"erin\"`) {
		t.Fatalf("frame = %s", frame)
	}
}

func TestACellsEnvironmentAloneIsNotTheCellAndNeverAdvisesAttach(t *testing.T) {
	launchedCellForTest(t, 1<<30) // a launch that isn't above this process
	for tool, args := range map[string]map[string]any{"status": nil, "list_peers": nil,
		"send_message": {"to": "bob", "text": "hi"}, "read_message": {"msg_id": "m1"}} {
		got, _ := callCCTool(tool, args)
		if want := map[string]string{"send_message": TextMUnsure, "read_message": TextMReadUnsure, "status": TextMStatusUnsure, "list_peers": TextMStatusUnsure}[tool]; got != fmtText(want, "prog", "a4sx", "ver", PluginVersion, "path", resolveExePath("")) || strings.Contains(got, "cell attach") {
			t.Errorf("%s = %q", tool, got)
		}
	}
}

func TestALaunchThatIsProcess1IsFoundAboveItsClaudeCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no process 1 there")
	}
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	state := filepath.Join(home, "a4sx", "agents", "erin", "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	when := func(n int64) string { // a process's start as this system names it
		if runtime.GOOS == "darwin" {
			return time.Unix(n, 0).UTC().Format("Mon Jan _2 15:04:05 2006")
		}
		return fmt.Sprint(n)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "cli_contract", "launch_above.json")) // Python's too
	var cases []struct {
		Case  string
		Procs []struct {
			Pid, Ppid int
			Start     int64
			Mine      bool
		}
		Launch int
		Above  bool
	}
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) == 0 {
		t.Fatalf("cases: %v", err)
	}
	t.Cleanup(func() { procFactsFunc = readProcFacts })
	for _, c := range cases {
		procFactsFunc = func(pid int) (procFacts, bool) {
			for _, p := range c.Procs {
				if p.Pid == pid {
					return procFacts{argv: []string{"x"}, ppid: p.Ppid, start: when(p.Start), mine: p.Mine}, true
				}
			}
			return procFacts{}, false
		}
		rec := fmt.Sprintf(`{"v":1,"pid":%d}`, c.Launch)
		if err := os.WriteFile(filepath.Join(state, "launch-default.json"), []byte(rec), 0o600); err != nil {
			t.Fatal(err)
		}
		host := HostIdentity{PID: 20, Start: when(300)}
		if got := launchAbove(host, "erin"); got != c.Above {
			t.Errorf("%s: %v", c.Case, got)
		}
		lock, err := os.OpenFile(filepath.Join(state, "launch-default.lock"), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if launchAbove(host, "") {
			t.Errorf("%s: a crashed launch's record counts", c.Case)
		}
		if err := pf.LockNB(lock.Fd()); err != nil {
			t.Fatal(err)
		}
		if got := launchAbove(host, ""); got != c.Above {
			t.Errorf("%s, any launch: %v", c.Case, got)
		}
		_ = lock.Close()
	}
}

// tests/test_cli_contract_launched_identity.py runs the same against both programs.
func TestInDoubtASessionKeepsTheCellItWasAttachedTo(t *testing.T) {
	for _, c := range []struct {
		name        string
		launched    bool   // known to be a launched cell
		otherProc   bool   // the note before is another process's
		noteSID     string // the conversation of the note before
		noteIsNewer bool   // than the binding: it didn't count for that note
		keeps       bool
	}{
		{name: "attached on purpose", noteSID: "sess-1", keeps: true},
		{name: "another process", otherProc: true, noteSID: "sess-1"},
		{name: "another conversation", noteSID: "sess-2"},
		{name: "kept out before", noteSID: "sess-1", noteIsNewer: true},
		{name: "a launched cell", launched: true, noteSID: "sess-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			launch := 1 << 22 // the environment alone: in doubt
			if c.launched {
				launch = os.Getppid()
			}
			launchedCellForTest(t, launch)
			orig := StartProxyFunc
			StartProxyFunc = nil
			t.Cleanup(func() { StartProxyFunc = orig })
			d, err := EnsureAttachDir()
			if err != nil {
				t.Fatal(err)
			}
			me, _ := findHostFunc()
			host, seq := me, int64(3)
			if c.otherProc {
				host.PID = os.Getppid()
				if host.Start, err = pf.ProcStart(host.PID); err != nil {
					t.Fatal(err)
				}
			}
			if c.noteIsNewer {
				seq = 7
			}
			mia := func(iid string) map[string]any {
				return map[string]any{"cell": "mia", "mesh_id": "msh_1", "mesh_name": "team", "instance_id": iid, "cwd": "/w", "seq": int64(5)}
			}
			if err := saveBindingsDoc(d, bindingsDoc{seq: 5, sessions: map[string]map[string]any{
				"sess-1": mia("ins_" + strings.Repeat("7", 32)), "sess-2": mia("ins_" + strings.Repeat("8", 32))}}); err != nil {
				t.Fatal(err)
			}
			rec := map[string]any{"host_pid": host.PID, "proc_start": host.Start, "session_id": c.noteSID, "source": "startup",
				"fork": true, "seq": seq, "cwd": "/w", "at": nowISO(), "cc_config": UserClaudeDir()}
			if err := saveSessionsDoc(d, sessionsDoc{seq: seq, regs: []sessionReg{{record: rec}}}); err != nil {
				t.Fatal(err)
			}
			source := "compact"
			if c.noteSID != "sess-1" {
				source = "resume" // a compaction with a new session id takes its binding along
			}
			bound := fmtText(TextHContext, "cell", "mia", "mesh", "team")
			for range 2 {
				var out strings.Builder
				runHookStart(map[string]any{"session_id": "sess-1", "cwd": "/w", "source": source}, &out)
				sid, _, ok := resolveFromDocs(loadSessionsDoc(d), loadBindingsDoc(d), me)
				if ok != c.keeps || ok && sid != "sess-1" || strings.Contains(out.String(), bound) != c.keeps {
					t.Fatalf("bound %v (%q), want %v; said %q", ok, sid, c.keeps, out.String())
				}
			}
		})
	}
}

func TestALaunchedSessionThatCouldNotBeToldForAMomentTakesNoCellAlong(t *testing.T) {
	for name, inDoubt := range map[string][][2]string{
		"once":       {{"sess-1", "compact"}},
		"and /clear": {{"sess-1", "compact"}, {"sess-2", "clear"}},
	} {
		t.Run(name, func(t *testing.T) {
			overlay, _ := launchedCellForTest(t, os.Getppid())
			record := filepath.Join(overlay, "..", "..", "..", "agents", "erin", "state", "launch-default.json")
			launch := func(pid int) {
				if err := os.WriteFile(record, []byte(fmt.Sprintf(`{"v":1,"pid":%d}`, pid)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			orig := StartProxyFunc
			StartProxyFunc = nil
			t.Cleanup(func() { StartProxyFunc = orig })
			d, err := EnsureAttachDir()
			if err != nil {
				t.Fatal(err)
			}
			me, _ := findHostFunc()
			if err := saveBindingsDoc(d, bindingsDoc{seq: 5, sessions: map[string]map[string]any{"sess-1": {"cell": "mia", "mesh_id": "msh_1",
				"mesh_name": "team", "instance_id": "ins_" + strings.Repeat("7", 32), "cwd": "/w", "seq": int64(5)}}}); err != nil {
				t.Fatal(err)
			}
			rec := map[string]any{"host_pid": me.PID, "proc_start": me.Start, "session_id": "sess-1", "source": "startup", // an older a4sx's
				"fork": false, "seq": int64(3), "cwd": "/w", "at": nowISO(), "cc_config": UserClaudeDir()}
			if err := saveSessionsDoc(d, sessionsDoc{seq: 3, regs: []sessionReg{{record: rec}}}); err != nil {
				t.Fatal(err)
			}
			hook := func(sid, source string) string {
				var out strings.Builder
				runHookStart(map[string]any{"session_id": sid, "cwd": "/w", "source": source}, &out)
				return out.String()
			}
			launch(1 << 22) // not above this process: in doubt
			for _, h := range inDoubt {
				hook(h[0], h[1])
			}
			launch(os.Getppid())
			before, _ := os.ReadFile(filepath.Join(d, "bindings.json"))
			out := hook("sess-3", "clear")
			after, _ := os.ReadFile(filepath.Join(d, "bindings.json"))
			if string(after) != string(before) || strings.Contains(out, fmtText(TextHContext, "cell", "mia", "mesh", "team")) {
				t.Fatalf("it took mia along: %s\nbefore %s\nafter %s", out, before, after)
			}
		})
	}
}
