package cellcmd

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// The Windows stop (#3229 VM C4): the mark names exactly the launch (its pid and start), sits in the state dir
// its proxy's --state names, is created new (a second stop leaves the first mark), and is dropped when nothing
// was ended. Parity tests can't reach this path (it ends a harness through TerminateProcess on Windows only).
func TestStopMarkForExactlyTheLaunch(t *testing.T) {
	d := t.TempDir()
	c := cli.Cell{}
	c.Name = "reviewer"
	r := cli.RunningCell{Name: "reviewer", LauncherPid: 4242, LauncherStart: "133777000000000000", StateDir: d}
	p := stopMarkWrite(c, r)
	want := filepath.Join(d, "cell-stop-4242-133777000000000000.mark")
	if p != want {
		t.Fatalf("mark %q, want %q", p, want)
	}
	b, err := os.ReadFile(p)
	if err != nil || !strings.HasPrefix(string(b), `{"v": 1, "by": `) || !strings.Contains(string(b), `, "at": `) {
		t.Fatalf("mark content %q %v", b, err)
	}
	if again := stopMarkWrite(c, r); again != "" {
		t.Fatalf("a second stop wrote over the mark: %q", again)
	}
	if b2, _ := os.ReadFile(p); string(b2) != string(b) {
		t.Fatal("the first mark changed")
	}
	stopMarkDrop(p)
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("the mark was not dropped")
	}
	stopMarkDrop("") // nothing to drop: no panic
}

func TestStopMarkNeverForAnUnnamedLaunch(t *testing.T) {
	d := t.TempDir()
	for _, r := range []cli.RunningCell{
		{LauncherPid: 0, LauncherStart: "1", StateDir: d},
		{LauncherPid: 7, LauncherStart: "", StateDir: d},
		{LauncherPid: 7, LauncherStart: "Mon Dec  1 10:00:00 2026", StateDir: d}, // a macOS lstart: no file name
		{LauncherPid: 7, LauncherStart: "../1", StateDir: d},
		{LauncherPid: 7, LauncherStart: strings.Repeat("1", 41), StateDir: d},
	} {
		if p := stopMarkWrite(cli.Cell{}, r); p != "" {
			t.Errorf("%+v: wrote %q", r, p)
		}
	}
	if ents, _ := os.ReadDir(d); len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
}

// Without --state the launch's own state dir (_ipc_state_dir of the proxy's name, else the cell's) holds the mark.
func TestStopMarkFallsBackToTheStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	sd := filepath.Join(home, "a4sx", "agents", "reviewer", "state")
	if err := os.MkdirAll(sd, 0o700); err != nil {
		t.Fatal(err)
	}
	c := cli.Cell{}
	c.Name = "reviewer"
	p := stopMarkWrite(c, cli.RunningCell{Name: "Bad Name", LauncherPid: 9, LauncherStart: "12"})
	if p != filepath.Join(sd, "cell-stop-9-12.mark") {
		t.Fatalf("mark %q", p)
	}
	if p := stopMarkWrite(cli.Cell{}, cli.RunningCell{Name: "", LauncherPid: 9, LauncherStart: "13"}); p != "" {
		t.Fatalf("no name, still a mark: %q", p)
	}
}

func TestMeshOffMatch(t *testing.T) {
	for line, want := range map[string]string{
		"ipc-proxy: mesh: openssl: no group; mesh mode is off":      "openssl: no group",
		"ipc-proxy: mesh: bad key. Mesh mode is off now":            "bad key.",
		"ipc-proxy: mesh: a; mesh mode is off; mesh mode is off":    "a",
		"ipc-proxy: mesh: x; mesh mode is offline":                  "",
		"ipc-proxy: mesh: no dot Mesh mode is off":                  "",
		"ipc-proxy: mesh: ; mesh mode is off":                       "",
		"ipc-proxy: mesh: ü. Mesh mode is off":                      "ü.",
		"something else; mesh mode is off":                          "",
		"ipc-proxy: mesh: two;; mesh mode is off. Mesh mode is off": "two;",
	} {
		got, ok := meshOffMatch(line)
		if ok != (want != "") || got != want {
			t.Errorf("%q: %q %v, want %q", line, got, ok, want)
		}
	}
}

func TestMarkBefore(t *testing.T) {
	for _, c := range []struct {
		mark string
		t    any
		want bool
	}{
		{"1970-01-01T00:01:40Z", int64(101), true}, {"1970-01-01T00:01:40Z", 100.5, true},
		{"1970-01-01T00:01:40Z", int64(100), false}, {"1970-01-01T00:01:40Z", nil, false},
		{"1970-01-01T00:01:40Z", "101", false}, {"?", int64(101), false}, {"", int64(101), false},
	} {
		if got := markBefore(c.mark, c.t); got != c.want {
			t.Errorf("%q %v: %v", c.mark, c.t, got)
		}
	}
}

func TestDiagOffFix(t *testing.T) {
	for reason, want := range map[any]string{
		"openssl_unusable: x":      `Run "openssl version" in a terminal.`,
		"cell_moved":               "this cell runs on another computer now (an unknown system, since recently)",
		"client_update_required":   "a4sx update",
		"key_dir: no key":          "Start this cell again. If it stays off the mesh, the reason is in /l.",
		"openssl_unusable_other:x": "Start this cell again.", nil: "Start this cell again.",
	} {
		if got := diagOffFix(reason, "/l"); !strings.Contains(got, want) {
			t.Errorf("%v: %q", reason, got)
		}
	}
}

func TestDiagOffFixForMovedAway(t *testing.T) {
	for _, tc := range []struct {
		name  string
		moved cli.Obj
		want  string
	}{
		{"nil_fallback", nil, "this cell runs on another computer now (an unknown system, since recently)"},
		{"wsl", cli.Obj{{K: "os", V: "wsl"}, {K: "at", V: "2026-12-25T09:00:00Z"}}, "this cell runs on another computer now (WSL, since 2026-12-25)"},
		{"windows", cli.Obj{{K: "os", V: "windows"}, {K: "at", V: "2026-12-24T12:00:00Z"}}, "this cell runs on another computer now (Windows, since 2026-12-24)"},
		{"linux", cli.Obj{{K: "os", V: "linux"}, {K: "at", V: "2026-12-23T01:02:03Z"}}, "this cell runs on another computer now (Linux, since 2026-12-23)"},
		{"macos", cli.Obj{{K: "os", V: "macos"}, {K: "at", V: "2026-12-22T01:02:03Z"}}, "this cell runs on another computer now (macOS, since 2026-12-22)"},
		{"darwin", cli.Obj{{K: "os", V: "darwin"}, {K: "at", V: "2026-12-21T01:02:03Z"}}, "this cell runs on another computer now (macOS, since 2026-12-21)"},
		{"unknown_os_bad_date", cli.Obj{{K: "os", V: "plan9"}, {K: "at", V: "not-a-date"}}, "this cell runs on another computer now (an unknown system, since recently)"},
		{"invalid_time_portion", cli.Obj{{K: "os", V: "wsl"}, {K: "at", V: "2026-12-25Tnot-a-timeZ"}}, "this cell runs on another computer now (WSL, since recently)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := diagOffFixFor("cell_moved", "/l", tc.moved); got != tc.want {
				t.Fatalf("diagOffFixFor() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiagMovedDateShown(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"valid utc", "2026-12-25T09:00:00Z", "2026-12-25"},
		{"valid utc fractional", "2026-12-25T09:00:00.123456Z", "2026-12-25"},
		{"garbage time portion", "2026-12-25Tnot-a-timeZ", "recently"},
		{"hour out of range", "2026-12-25T25:00:00Z", "recently"},
		{"minute out of range", "2026-12-25T09:60:00Z", "recently"},
		{"invalid calendar date", "2026-02-30T00:00:00Z", "recently"},
		{"missing Z", "2026-12-25T09:00:00", "recently"},
		{"non-utc offset", "2026-12-25T09:00:00+02:00", "recently"},
		{"trailing junk", "2026-12-25T09:00:00Z extra", "recently"},
		{"date only", "2026-12-25", "recently"},
		{"non-string", 12345, "recently"},
		{"nil", nil, "recently"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := diagMovedDateShown(tc.in); got != tc.want {
				t.Fatalf("diagMovedDateShown(%#v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestDiagnoseReportUsesMovedAwayOSAndDate(t *testing.T) {
	pub := cli.Obj{{K: "published", V: true}, {K: "mesh_stopped", V: "cell_moved"}}
	mv := cli.Obj{{K: "os", V: "wsl"}, {K: "at", V: "2026-12-25T09:00:00Z"}}
	doc := cli.Obj{{K: "meshes", V: []any{cli.Obj{{K: "publish", V: pub}, {K: "moved_away", V: mv}}}}}
	text := strings.Join(report(doc, nil, false), "\n")
	want := "this cell runs on another computer now (WSL, since 2026-12-25)"
	if !strings.Contains(text, want) {
		t.Fatalf("report() missing %q:\n%s", want, text)
	}
	if strings.Contains(text, "an unknown system") {
		t.Fatalf("report() unexpectedly contained fallback OS:\n%s", text)
	}
}

// The proxy's own file names a move or an old a4sx: diagnose never advises a restart there, which takes the cell back
// from the other computer or only fails again.
func TestDiagnoseNoRestartWhereItWouldNotHelp(t *testing.T) {
	for code, want := range map[string][2]string{
		"cell_moved":             {cli.CellTextOffMeshMoved, "this cell runs on another computer now"},
		"client_update_required": {cli.CellTextOffMeshUpdate, " update`"}} {
		pub := cli.Obj{{K: "published", V: true}, {K: "mesh_stopped", V: code}}
		text := strings.Join(report(cli.Obj{{K: "meshes", V: []any{cli.Obj{{K: "publish", V: pub}}}}}, nil, false), "\n")
		if !strings.Contains(text, want[0]) || !strings.Contains(text, want[1]) ||
			strings.Contains(text, "start it again") || strings.Contains(text, "restart it") {
			t.Errorf("%s:\n%s", code, text)
		}
	}
}

func TestDiagValue(t *testing.T) {
	for _, c := range []struct {
		kind string
		v    any
		ok   bool
	}{
		{"id", "peer-a", true}, {"id", "10.0.0.1", false}, {"id", "a:b", false}, {"id", "sk-x", false},
		{"id", "ins_" + strings.Repeat("a", 60), true}, {"id", strings.Repeat("a", 41), false},
		{"code", "token_expired", true}, {"code", "lan:1", false}, {"code", "a.b.c", false}, {"code", "1x", false},
		{"int", int64(5), true}, {"int", int64(-1), false}, {"int", true, false}, {"bool", false, true},
		{"bool", 1, false},
	} {
		if got := diagValue(c.kind, c.v); (got != nil) != c.ok {
			t.Errorf("%s %v: %v", c.kind, c.v, got)
		}
	}
}

func TestShellQuoteIsShlex(t *testing.T) {
	for in, want := range map[string]string{"p_1": "p_1", "herdr:claude": "herdr:claude", "a b": "'a b'",
		"it's": `'it'"'"'s'`, "": "''", "ü": "'ü'"} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSplitlinesIsPython(t *testing.T) {
	got := pySplitlines("a\r\nb\rc\x0bd\u2028e\n\nf\n")
	want := []string{"a", "b", "c", "d", "e", "", "f"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", got)
	}
}

// #3389 r2 S2: mesh cell stop treats owned agy-attach proxies as attached targets (stop mark + verified signal),
// while still refusing other-user agy-attach proxies (Why != "").
func TestStopAttachedTargetAcceptsAgyAttach(t *testing.T) {
	if !isAttachedTarget(cli.RunningCell{Attached: true}) {
		t.Fatal("claude-attach must remain an attached stop target")
	}
	if !isAttachedTarget(cli.RunningCell{HarnessKind: cli.AgyAttachHarness}) {
		t.Fatal("owned agy-attach must be an attached stop target")
	}
	if isAttachedTarget(cli.RunningCell{HarnessKind: cli.AgyAttachHarness, Why: "belongs to another user"}) {
		t.Fatal("other-user agy-attach must NOT be an attached stop target")
	}
	if isAttachedTarget(cli.RunningCell{HarnessKind: ""}) {
		t.Fatal("launched cell must NOT be an attached stop target")
	}
	// #3389 S1: stopAttachedText emits Antigravity text for agy-attach and Claude Code text for claude-attach.
	agyMsg := stopAttachedText("winpc-agy", cli.RunningCell{HarnessKind: cli.AgyAttachHarness})
	if !strings.Contains(agyMsg, "Antigravity session") || !strings.Contains(agyMsg, "--harness agy-attach") || strings.Contains(agyMsg, "Claude Code") {
		t.Fatalf("unexpected agy stop text: %q", agyMsg)
	}
	ccMsg := stopAttachedText("bob", cli.RunningCell{Attached: true, HarnessKind: cli.CellAttachHarness})
	if !strings.Contains(ccMsg, "Claude Code session") {
		t.Fatalf("unexpected claude-attach stop text: %q", ccMsg)
	}
}

// `a4sx cell diagnose` must report the exact verbatim line when a cell's binding
// in bindings.json has an empty harness, and omit it when harness is set.
func TestCellDiagnoseReportsNoHarnessBinding(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("A4SX_SESSION", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	const iid = "ins_DiagNoHarness001"
	bindNoHarness := `{"v":1,"sessions":{"conv-legacy-diag":{"seq":1,"instance_id":"` + iid + `","cell":"bob"}}}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindNoHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	rc, err := Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose failed: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errOut.String())
	}
	// what stands in the record of its last start is for the person's own app: people send this output around
	start := filepath.Join(cli.StateA4sx(), "agents", "bob", "state", cli.CellLastStartFile)
	if err := os.MkdirAll(filepath.Dir(start), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(start, []byte(`{"v":1,"cells":{"`+iid+`":{"kind":"window","cwd":"/made-up-folder-4711","cwd_id":"1:2","mode":"unknown","mode_why":"damaged","bad_file":"/made-up-person-4712/settings.json","flags":[]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--cell", "bob"}, {"--cell", "bob", "--json"}} {
		var out, errOut bytes.Buffer
		if rc, err := Diagnose(cli.Streams{Out: &out, Err: &errOut}, args); err != nil || rc != 0 || out.Len() == 0 {
			t.Fatalf("Diagnose %q: rc=%d err=%v err=%q", args, rc, err, errOut.String())
		}
		if all := out.String() + errOut.String(); strings.Contains(all, "made-up") || strings.Contains(all, "bad_file") {
			t.Errorf("diagnose %q shows how the cell was started last:\n%s", args, all)
		}
	}
	want := "cell bob: binding has no harness; bind it again once to restart it automatically"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("cell diagnose missing verbatim line %q; got:\n%s", want, out.String())
	}

	// Once harness is present, the warning must disappear.
	bindWithHarness := `{"v":1,"sessions":{"conv-legacy-diag":{"seq":2,"instance_id":"` + iid + `","cell":"bob","harness":"agy-attach"}}}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindWithHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	rc, err = Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose (with harness) failed: rc=%d err=%v", rc, err)
	}
	if strings.Contains(out.String(), want) {
		t.Fatalf("cell diagnose unexpectedly reported no-harness line when harness is set:\n%s", out.String())
	}

	// A Claude Code chat's binding never has a harness, only cc_entrypoint: a healthy chat isn't told to bind again.
	bindClaude := `{"v":1,"sessions":{"conv-claude-diag":{"seq":3,"instance_id":"` + iid + `","cell":"bob","cc_entrypoint":"cli","cc_kind":"interactive"}}}`
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindClaude), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	rc, err = Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose (Claude Code) failed: rc=%d err=%v", rc, err)
	}
	if strings.Contains(out.String(), want) {
		t.Fatalf("cell diagnose tells a Claude Code chat to bind again:\n%s", out.String())
	}
}

// `a4sx cell diagnose` must emit the exact verbatim line when an attached
// agy-attach cell was started outside Antigravity (push_env_missing: true) and omit it when push_ready is true.
func TestCellDiagnoseReportsAgyOutsideHost(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("A4SX_SESSION", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	const iid = "ins_DiagAgyEnvGate01"
	tok := strings.Repeat("a", 64)
	writeState := func(pushReady, pushEnvMissing bool) {
		t.Helper()
		raw := fmt.Sprintf(
			`{"v":1,"pid":%d,"proc_start":%q,"port":45123,"token":%q,"cell":"bob","instance_id":%q,"agy_attach":true,"push_ready":%t,"push_env_missing":%t}`,
			os.Getpid(), start, tok, iid, pushReady, pushEnvMissing,
		)
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origWin := agyOutsideHostWindows
	t.Cleanup(func() { agyOutsideHostWindows = origWin })
	agyOutsideHostWindows = true

	writeState(false, true)
	var out, errOut bytes.Buffer
	rc, err := Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose failed: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errOut.String())
	}
	want := cli.ApplyNativeCmd("Messages from other cells can't wake this chat at the moment, for example after a restart. Ask the agent in this chat to run `a4sx cell attach --as bob`; then they show up by themselves again.", cli.NativeCmd())
	const withheld = "Messages that came in since then are kept until you do."
	if !strings.Contains(out.String(), want) {
		t.Fatalf("cell diagnose missing verbatim line %q; got:\n%s", want, out.String())
	}
	if strings.Contains(out.String(), withheld) {
		t.Fatalf("cell diagnose must not include withheld 3rd sentence %q; got:\n%s", withheld, out.String())
	}

	writeState(true, false)
	out.Reset()
	errOut.Reset()
	rc, err = Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose (push_ready=true) failed: rc=%d err=%v", rc, err)
	}
	if strings.Contains(out.String(), want) {
		t.Fatalf("cell diagnose unexpectedly reported outside-host line when push_ready=true:\n%s", out.String())
	}

	// Non-Windows hosts stay silent even when push_env_missing is true.
	agyOutsideHostWindows = false
	writeState(false, true)
	out.Reset()
	errOut.Reset()
	rc, err = Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose (non-Windows) failed: rc=%d err=%v", rc, err)
	}
	if strings.Contains(out.String(), want) {
		t.Fatalf("cell diagnose unexpectedly reported outside-host line on non-Windows:\n%s", out.String())
	}
}

// §41.J.4 / texts-agy-rebind-1: `a4sx cell diagnose` reports "waiting for its conversation"
// and the stamped guidance line when an agy-attach proxy is running without a live bound
// conversation, and clears both once a conversation is bound.
func TestCellDiagnoseReportsAgyWaitingForConversation(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("A4SX_SESSION", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	cellsDir := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var convBound atomic.Bool
	tok := strings.Repeat("b", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"impl":"go","mesh":"up","agy_attach":true,"conversation_bound":%t,"bound":false}`, convBound.Load())
	}))
	t.Cleanup(srv.Close)

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	const iid = "ins_DiagAgyWaitConv1"
	raw := fmt.Sprintf(
		`{"v":1,"pid":%d,"proc_start":%q,"port":%d,"token":%q,"cell":"bob","instance_id":%q,"agy_attach":true,"push_ready":true,"push_env_missing":false}`,
		os.Getpid(), start, port, tok, iid,
	)
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	wantState := "state: waiting for its conversation"
	wantDetail := cli.ApplyNativeCmd("cell \u00abbob\u00bb is waiting for its conversation. Open the Antigravity conversation that should use this cell and ask the agent there to run: a4sx cell attach --as bob --harness agy-attach", cli.NativeCmd())

	var out, errOut bytes.Buffer
	rc, err := Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose (waiting) failed: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), wantState) {
		t.Fatalf("cell diagnose missing state line %q; got:\n%s", wantState, out.String())
	}
	if !strings.Contains(out.String(), wantDetail) {
		t.Fatalf("cell diagnose missing stamped detail line %q; got:\n%s", wantDetail, out.String())
	}

	// Once a conversation binds, both the waiting state label and detail line must clear.
	convBound.Store(true)
	out.Reset()
	errOut.Reset()
	rc, err = Diagnose(cli.Streams{Out: &out, Err: &errOut}, []string{"--cell", "bob"})
	if err != nil || rc != 0 {
		t.Fatalf("Diagnose (bound) failed: rc=%d err=%v", rc, err)
	}
	if strings.Contains(out.String(), wantState) || strings.Contains(out.String(), wantDetail) {
		t.Fatalf("cell diagnose unexpectedly reported waiting-for-conversation after bind:\n%s", out.String())
	}
}
