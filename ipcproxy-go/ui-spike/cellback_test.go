package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	backID  = "ins_back0001"
	backSID = "11111111-2222-3333-4444-555555555555"
)

// isolateAgain gives the test a state folder, a home and a Claude Code folder of its own.
func isolateAgain(t *testing.T) {
	t.Helper()
	for _, k := range []string{"XDG_STATE_HOME", "HOME", "USERPROFILE", "CLAUDE_CONFIG_DIR"} {
		t.Setenv(k, t.TempDir())
	}
}

func noProgram(string) (open, known bool) { return false, false }

// backOne is what the app says about the one cell.
func backOne(t *testing.T, programOpen func(string) (bool, bool)) CellBack {
	t.Helper()
	rows := cellsBack(programOpen)
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	rows[0].home = "" // its mesh: only for TestStartSelectedKeepsToTheRuleOfConnectAgain
	return rows[0]
}

func backBind(t *testing.T, sid, harness, cwd string) {
	t.Helper()
	if _, err := ccattach.Bind(sid, ccattach.Entry{Name: "worker", MeshID: againMesh, InstanceID: backID, Harness: harness}, cwd, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// backChatFile stores a conversation as Claude Code does.
func backChatFile(t *testing.T, sid, cwd string) {
	t.Helper()
	dir := filepath.Join(launch.UserClaudeDir(), "projects", regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(cwd, "-"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, sid+".jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// backOpen says that this very test runs the chat sid.
func backOpen(t *testing.T, sid string) {
	t.Helper()
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	backReg(t, sid, start)
}

func backReg(t *testing.T, sid, start string) {
	t.Helper()
	if err := ccattach.Register(&ccattach.Host{Pid: os.Getpid(), Start: start}, sid, "startup", "/"); err != nil {
		t.Fatal(err)
	}
}

func backStop(t *testing.T) {
	t.Helper()
	ccattach.StopMark(backID, true)
	if !ccattach.Stopped(backID) {
		t.Fatal("the cell isn't marked as stopped")
	}
}

func TestBackOfALaunchedCell(t *testing.T) {
	isolateAgain(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, folder)
	againSnapshot(t, "worker", againMesh, 77)
	want := CellBack{Cell: backID, Name: "worker", Kind: backTerminal, State: chatClosed, Folder: folder, Command: "a4sx launch --cell worker"}
	if got := backOne(t, noProgram); got != want {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = folder })
	if got := backOne(t, noProgram).Command; got != "a4sx launch --cell worker --local-login" {
		t.Errorf("started with the person's own sign-in: %q", got)
	}

	lock, err := launch.AcquireLaunchLock("worker", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := backOne(t, noProgram); got.State != chatOpen || got.Connect {
		t.Errorf("while it runs: %+v", got)
	}
	lock.Release()
}

// The command starts Claude Code, so it stands there only when that ran last. The Python a4sx starts other programs too,
// and leaves everything else that Go's launch wrote down as it is.
func TestBackOnlyNamesACommandAfterClaudeCode(t *testing.T) {
	python := `{"v":1,"agent":"worker","cli":"1.0.5","at":"2026-12-24T12:00:00Z","launch":{"cell":"worker"},"meshes":[]}`
	for what, file := range map[string]string{
		"no snapshot":               "",
		"Python started it last":    python,
		"both forms in one":         `{"cell":"worker","mesh_id":"` + againMesh + `","harness_pid":77,"updated":"x","at":"y"}`,
		"both forms, the other key": `{"cell":"worker","mesh_id":"` + againMesh + `","harness_pid":77,"updated":"x","launch":{}}`,
		"no program came to run":    `{"cell":"worker","mesh_id":"` + againMesh + `","updated":"x"}`,
		"the same name, other mesh": `{"cell":"worker","mesh_id":"msh_fedcba9876543210","harness_pid":77,"updated":"x"}`,
		"another cell":              `{"cell":"other","mesh_id":"` + againMesh + `","harness_pid":77,"updated":"x"}`,
		"without its time":          `{"cell":"worker","mesh_id":"` + againMesh + `","harness_pid":77}`,
		"cut off":                   `{"cell":"worker","mesh_id":"` + againMesh + `","harness_pid":77,"updated":"x"`,
	} {
		t.Run(what, func(t *testing.T) {
			isolateAgain(t)
			folder := againFolder(t)
			againStore(t, "worker", backID, folder) // the folder and the chat are known
			againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = folder })
			path := filepath.Join(againOverlay(t, "worker"), launch.DiagFile)
			err := os.Remove(path)
			if file != "" {
				err = cli.WritePrivate(path, []byte(file))
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := backOne(t, noProgram); got.Command != "" || got.Folder != "" || got.Kind != backTerminal || got.State != chatClosed {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestBackWithoutAFolder(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	if got := backOne(t, noProgram); got.Folder != "" || got.Command != "" {
		t.Errorf("never started here: %+v", got)
	}
	againSnapshot(t, "worker", againMesh, 77)
	gone := filepath.Join(againFolder(t), "gone")
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = gone })
	if got := backOne(t, noProgram); got.Folder != gone {
		t.Errorf("its folder is there: %+v", got)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	if got := backOne(t, noProgram); got.Folder != "" || got.Command != "a4sx launch --cell worker --local-login" {
		t.Errorf("its folder is gone: %+v", got)
	}
}

func TestBackOfAnAttachedChat(t *testing.T) {
	isolateAgain(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, "")
	backBind(t, backSID, cli.CellAttachHarness, folder)
	if got := backOne(t, noProgram); got.Kind != backChat || got.State != chatClosed || got.Command != "" || got.Folder != "" || got.Connect {
		t.Errorf("a4sx doesn't find the conversation, so it names no command: %+v", got)
	}
	backChatFile(t, backSID, folder)
	want := CellBack{Cell: backID, Name: "worker", Kind: backChat, State: chatClosed, Folder: folder, Command: "claude --resume " + backSID}
	if got := backOne(t, noProgram); got != want {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	backStop(t)
	if got := backOne(t, noProgram); got.Command != "a4sx cell attach --as worker" || got.Folder != "" || got.Connect || !got.Stopped {
		t.Errorf("stopped, and its chat is closed: %+v", got)
	}

	backReg(t, backSID, "1") // its number belongs to another program by now
	if got := backOne(t, noProgram); got.State != chatClosed || got.Connect {
		t.Errorf("its program has ended: %+v", got)
	}
	const others = "22222222-2222-3333-4444-555555555555"
	againBind(t, others, "other", "ins_back0002", cli.CellAttachHarness)
	backOpen(t, others)
	if got := backOne(t, noProgram); got.State != chatClosed || got.Connect {
		t.Errorf("another cell's chat is open: %+v", got)
	}
	backOpen(t, backSID)
	if got := backOne(t, noProgram); got.State != chatOpen || !got.Connect {
		t.Errorf("stopped, and its chat is open: %+v", got)
	}
	lock, err := launch.AcquireLaunchLock("worker", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := backOne(t, noProgram); got.State != chatOpen || got.Connect || got.Kind != backTerminal {
		t.Errorf("launched while the old chat is open: %+v", got)
	}
	lock.Release()
	backOpen(t, "99999999-2222-3333-4444-555555555555") // the same program goes on to another chat
	if got := backOne(t, noProgram); got.State != chatClosed || got.Connect {
		t.Errorf("its program is in another chat now: %+v", got)
	}
}

// An id that isn't Claude Code's own form never gets into a command.
func TestBackOnlyNamesClaudesOwnIDs(t *testing.T) {
	for _, sid := range []string{"--help", "a.b", strings.ToUpper("aaaaaaaa-2222-3333-4444-555555555555"), backSID + "0", "claude-desktop-ins_1"} {
		t.Run(sid, func(t *testing.T) {
			isolateAgain(t)
			folder := againFolder(t)
			againStore(t, "worker", backID, "")
			backBind(t, sid, cli.CellAttachHarness, folder)
			backChatFile(t, sid, folder)
			if got := backOne(t, noProgram); got.Command != "" || got.Kind != backChat {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestBackOfACellInAnotherProgram(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	backBind(t, "claude-desktop-"+backID, cli.ClaudeDesktopHarness, "/")
	asked := ""
	for _, c := range []struct {
		open, known bool
		state       string
		connect     bool
	}{{true, true, chatOpen, true}, {false, true, chatClosed, false}, {false, false, chatUnknown, false}} {
		got := backOne(t, func(kind string) (bool, bool) { asked = kind; return c.open, c.known })
		if got.Kind != backProgram || got.App != cli.ClaudeDesktopHarness || got.State != c.state || got.Connect != c.connect || got.Command != "" {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	if asked != cli.ClaudeDesktopHarness {
		t.Errorf("asked for %q", asked)
	}
}

// A name goes into a command that a person types in a shell.
func TestBackOnlyOfPlainNames(t *testing.T) {
	isolateAgain(t)
	againStore(t, "a;b", backID, "")
	if rows := cellsBack(noProgram); len(rows) != 0 {
		t.Errorf("%+v", rows)
	}
}

// Two cells with one name: a command names the mesh too, and "Connect again" passes it on.
func TestBackOfTwoCellsWithOneName(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	mesh, other := "msh_fedcba9876543210", "ins_back0002"
	dir := filepath.Join(cli.CellsRoot(), mesh)
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string]string{"worker.key": "made-up\n", "worker.json": `{"base":"https://example.invalid","scopes":["mesh:join"],"meshes":["` + mesh +
		`"],"cells":["` + other + `"],"name":"worker","instance_id":"` + other + `"}`} {
		if err := cli.WritePrivate(filepath.Join(dir, file), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	againSnapshot(t, "worker", mesh, 77)
	backBind(t, backSID, cli.CellAttachHarness, "/")
	backStop(t)
	got := map[string]CellBack{}
	for _, b := range cellsBack(noProgram) {
		got[b.Cell] = b
	}
	if a, b := got[backID], got[other]; a.Command != "a4sx cell attach --as worker --mesh "+againMesh || a.mesh != againMesh || b.Command != "a4sx launch --cell worker --mesh "+mesh {
		t.Errorf("%+v", got)
	}
}

// While its connection runs there is nothing to connect.
func TestBackWhileTheConnectionRuns(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	backBind(t, backSID, cli.CellAttachHarness, "/")
	backOpen(t, backSID)
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(ccattach.Root(), "cells")
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := ccattach.Write(filepath.Join(dir, backID+".json"), cli.Obj{{K: "v", V: 1}, {K: "instance_id", V: backID}, {K: "pid", V: os.Getpid()},
		{K: "proc_start", V: start}, {K: "port", V: 1}, {K: "token", V: strings.Repeat("0", 64)}}); err != nil {
		t.Fatal(err)
	}
	if got := backOne(t, noProgram); !got.Running || got.Connect || got.State != chatOpen {
		t.Errorf("%+v", got)
	}
}

// The app looks again before it connects anything, and connects this very cell.
func TestConnectAgainOnlyWhereItsTrue(t *testing.T) {
	var ran [][]string
	u := newUI(status.Amdx{}, nil, false)
	u.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	u.actions = &status.ActionRunner{CLI: status.Amdx{Bin: "fake"}, RunCmd: func(_ context.Context, args []string) (status.CommandOutput, error) {
		ran = append(ran, args)
		return status.CommandOutput{Stdout: []byte(`{"state":"attached"}`)}, nil
	}}
	rows := []CellBack{{Cell: "ins_1", Name: "a", Connect: false}, {Cell: "ins_2", Name: "b", Connect: true, mesh: againMesh}, {Cell: "ins_3", Name: "c", Connect: true}}
	u.cellsBack = func() []CellBack { return rows }
	for _, id := range []string{"ins_1", "ins_9", "", "b"} {
		if res := u.ConnectAgain(id); res.OK || res.Status != backNotNow || len(ran) != 0 {
			t.Errorf("%q: %+v, ran %v", id, res, ran)
		}
	}
	for _, id := range []string{"ins_2", "ins_3"} {
		if res := u.ConnectAgain(id); !res.OK {
			t.Errorf("%q: %+v", id, res)
		}
	}
	if want := [][]string{{"cell", "attach", "--as", "b", "--mesh", againMesh, "--json"}, {"cell", "attach", "--as", "c", "--json"}}; !reflect.DeepEqual(ran, want) {
		t.Errorf("ran %v", ran)
	}
}

// "Start selected" leaves out what ConnectAgain wouldn't start, and says why.
func TestStartSelectedKeepsToTheRuleOfConnectAgain(t *testing.T) {
	u := newUI(status.Amdx{}, nil, false)
	u.goosFn = func() string { return "windows" }
	u.cellsBack = func() []CellBack {
		return []CellBack{
			{Name: "closed", Kind: backChat, State: chatClosed, home: againMesh},
			{Name: "app", Kind: backProgram, State: chatClosed, home: againMesh},
			{Name: "cant-tell", Kind: backProgram, State: chatUnknown, home: againMesh},
			{Name: "open", Kind: backChat, State: chatOpen, Connect: true, home: againMesh},
			{Name: "term", Kind: backTerminal, State: chatClosed, home: againMesh},
			{Name: "runs", Kind: backTerminal, State: chatOpen, Running: true, home: againMesh},
			{Name: "alone", Kind: backChat, State: chatClosed},
		}
	}
	var in []status.CellTarget
	for _, n := range []string{"closed", "app", "cant-tell", "open", "term", "runs", "not-listed"} {
		in = append(in, status.CellTarget{Name: n, MeshID: againMesh})
	}
	in = append(in, status.CellTarget{Name: "alone", MeshID: "standalone"}, status.CellTarget{Name: "closed", MeshID: "msh_other"})
	want := []string{"Its chat isn't open. Open it first.", "Its chat isn't open. Open it first.", "", "", "It runs in a terminal. Open it there; the side panel shows how.", "", "", "Its chat isn't open. Open it first.", ""}
	for i, got := range u.startable(in) {
		if got.NotNow != want[i] {
			t.Errorf("%s: %q, want %q", got.Name, got.NotNow, want[i])
		}
	}
	var ran [][]string
	r := &status.ActionRunner{CLI: status.Amdx{Bin: "fake"}, RunCmd: func(_ context.Context, args []string) (status.CommandOutput, error) {
		ran = append(ran, args)
		return status.CommandOutput{Stdout: []byte(`{"state":"attached"}`)}, nil
	}}
	res := r.StartCells(context.Background(), u.startable(in[:4]))
	if res.Failed != 2 || res.Succeeded != 2 || len(ran) != 2 || res.OK {
		t.Errorf("%+v, ran %v", res, ran)
	}
}

// What the window says, with the page's own code and the approved words.
func TestCellBackWords(t *testing.T) {
	src := appJS(t)
	for _, want := range []string{
		`back && back.connect ? inspActionBtn("insp-btn", { insp: "attach", cell: name }, "Connect again", "›") : null,`,
		`cellBackEl(cellBackText(back, local)),`,
		`focusSupported && isLocal && cellWindowMayBe(back, local) ? inspActionBtn("insp-btn primary", { insp: "focus-cell"`,
		"...(isLocal && focusSupported && cellWindowMayBe(back, c)\n      ? [{ label: \"Bring window to front\"",
		`This will stop ${cellName} on this computer. To connect it again later, the app shows you how.`,
		`attach: { method: "ConnectAgain",`,
		`await call(meta.method, meta.byID ? (at && at.instanceID) || (cellIndex.get(cell) || {}).instance_id || "" : cell);`,
		"setChildren(el,\n      domEl(\"div\", { class: \"insp-head\" },\n        domEl(\"div\", { class: \"insp-title-wrap\" },\n          domEl(\"div\", { class: \"insp-kind\", text: isLocal ? \"Local cell\"", // it leaves out what is null
	} {
		if strings.Count(src, want) != 1 {
			t.Errorf("assets/app.js: %q", want)
		}
	}
	if strings.Contains(src, "Start / Attach") || strings.Contains(src, `method: "AttachCell"`) {
		t.Error("the old button is still there")
	}
	wordsPath := filepath.Join("testdata", "words-cell-back.json")
	words, err := os.ReadFile(wordsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("repo-root approval texts absent in this checkout (%s)", wordsPath)
		}
		t.Fatal(err)
	}
	_, apps, _ := strings.Cut(src, "\nconst AGAIN_APPS = ")
	apps, _, _ = strings.Cut(apps, "\n")
	_, rest, ok := strings.Cut(src, "\nfunction cellBackText(")
	part, _, ok2 := strings.Cut(rest, "\nfunction cellBackEl(")
	_, noProgram, ok3 := strings.Cut(src, "\nfunction noProgramText(")
	noProgram, _, _ = strings.Cut(noProgram, "\n")
	if !ok || !ok2 || !ok3 {
		t.Fatal("assets/app.js: cellBackText wasn't found")
	}
	runPageCode(t, `
const approved = (`+string(words)+`).texts;
const said = (id, v) => approved["approved:" + id].replace(/\{(\w+)\}/g, (_, k) => v[k]);
const AGAIN_APPS = `+apps+`
const harnessLabel = (k, raw) => ({ opencode: "OpenCode" })[k] || raw || "—";
function cellBackText(`+part+`
function noProgramText(`+noProgram+`
const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) { console.log(what, "got", got, "want", want); process.exit(1); } };
const whole = (b) => b && [b.text + (b.folder ? " " + b.folder + ":" : ""), b.line || ""];
const v = { name: "a", folder: "/w", program: "Claude Desktop" };
const t = { name: "a", kind: "terminal", state: "closed", folder: "/w", command: "x" };
eq("A", whole(cellBackText(t)), [said("cellBackTerminal", v), "x"]);
eq("A stopped", whole(cellBackText({ ...t, stopped: true })), [said("cellBackTerminal", v), "x"]);
eq("B", whole(cellBackText({ ...t, folder: "" })), [said("cellBackNoFolder", v), "x"]);
eq("F", whole(cellBackText({ ...t, state: "unknown" })), ["a4sx can't tell whether it's open.", ""]);
const c = { name: "a", kind: "chat", state: "closed", folder: "/w", command: "y" };
eq("C", whole(cellBackText(c)), [said("cellBackChat", v) + " " + said("cellBackChatHere", v), "y"]);
eq("C without a command", whole(cellBackText({ ...c, folder: "", command: "" })), [said("cellBackChat", v), ""]);
eq("D", whole(cellBackText({ ...c, folder: "", stopped: true, command: "z" })), [said("cellBackStopped", v), "z"]);
const p = { name: "a", kind: "program", app: "claude-desktop", state: "unknown", command: "" };
eq("E", whole(cellBackText(p)), [said("cellBackProgram", v), ""]);
eq("D program", whole(cellBackText({ ...p, stopped: true, command: "z" })), [said("cellBackStopped", v), "z"]);
for (const [what, row, cell] of [["no row", null], ["open", { ...t, state: "open" }], ["button", { ...c, connect: true }], ["connected", { ...c, running: true }], ["runs", t, { running: true }]]) eq(what, cellBackText(row, cell), null);
for (const k of ["", "claude", "opencode", "browser"]) { // the list guesses the program from the name too: no proof
  eq("not known, " + k, whole(cellBackText({ ...t, folder: "", command: "" }, { harness_kind: k })), [said("cellBackNoProgramChat", v), "a4sx cell attach --as a"]);
  eq("known, " + k, whole(cellBackText(t, { harness_kind: k })), [said("cellBackTerminal", v), "x"]);
}
const cli = { entrypoint: "cli" }, code = { entrypoint: "claude-vscode" };
for (const [what, row, sessions, want] of [["nothing known", null, [], true], ["launched", t, [], false], ["launched, can't tell", { ...t, state: "unknown" }, [], true],
  ["launched, open", { ...t, state: "open" }, [], true], ["program", { ...p, state: "closed" }, [], false], ["program, can't tell", p, [], true], ["its program runs", t, [cli, { ...cli, live: true }], true],
  ["chat in a terminal", c, [cli], false], ["chat, never seen", c, [], true], ["chat in VS Code", c, [cli, code], true], ["chat, an older entry", c, [{}], true]])
  eq("window: " + what, cellWindowMayBe(row, { sessions }), want);
eq("program of the chat, not of the name", whole(cellBackText({ ...p, app: "other" }, { harness_kind: "opencode" })), [said("cellBackProgram", { name: "a", program: "other" }), ""]);
`)
}
