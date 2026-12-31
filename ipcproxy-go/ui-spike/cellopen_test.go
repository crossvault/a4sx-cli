package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// fakeOpener opens nothing.
type fakeOpener struct {
	noTerminals bool
	err         error
	calls       []string
}

func (*fakeOpener) OpensPrograms(kind string) bool { return kind == cli.ClaudeDesktopHarness }
func (f *fakeOpener) OpensTerminals() bool         { return !f.noTerminals }
func (f *fakeOpener) OpenProgram(kind string) error {
	f.calls = append(f.calls, "program "+kind)
	return f.err
}
func (f *fakeOpener) OpenInTerminal(dir string, args []string) error {
	f.calls = append(f.calls, filepath.Base(dir)+" "+strings.Join(args, " "))
	return f.err
}

// openUI is an app with the switch on, over a4sx's real files.
func openUI(t *testing.T) (*UI, *fakeOpener, *time.Time) {
	t.Helper()
	isolateAgain(t)
	f, now := &fakeOpener{}, time.Unix(1_800_000_000, 0)
	ui := newUI(status.Amdx{}, nil, false)
	ui.clicks = newOpenCells(f)
	ui.clicks.now = func() time.Time { return now }
	return ui, f, &now
}

func openRow(t *testing.T, ui *UI) CellBack {
	t.Helper()
	rows := ui.CellsBack()
	if len(rows) != 1 {
		t.Fatalf("%+v", rows)
	}
	return rows[0]
}

func TestOpenIsOffByDefault(t *testing.T) {
	ui, f, _ := openUI(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, folder)
	againSnapshot(t, "worker", againMesh, 77)
	if !openRow(t, ui).CanOpen {
		t.Fatal("no button with the switch on")
	}
	ui.clicks = nil
	if openRow(t, ui).CanOpen || ui.OpenCell(backID).Status != backNotNow || len(f.calls) != 0 {
		t.Errorf("the switch is off: %q", f.calls)
	}
	if newOpenCells(nil) != nil {
		t.Error("a system without a part of its own")
	}
}

// A terminal cell starts with the command that stands in the window, whatever else the last start had.
func TestOpenATerminalCell(t *testing.T) {
	ui, f, now := openUI(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, folder)
	againRecord(t, "worker", backID, func(r *launch.StartRecord) {
		r.Folder, r.Mode, r.ModeFlag, r.Sandbox = folder, "bypassPermissions", "bypassPermissions", false
		r.Flags = []string{"--local-login", "--no-sandbox"}
	})
	if res := ui.OpenCell(backID); !res.OK || res.Cell != "worker" || res.Action != "open" {
		t.Fatalf("%+v", res)
	}
	want := []string{filepath.Base(folder) + " launch --cell worker --mesh " + againMesh + " --hold-window --local-login"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("%q", f.calls)
	}
	if openRow(t, ui).CanOpen || ui.OpenCell(backID).Status != backNotNow || len(f.calls) != 1 {
		t.Errorf("a second click at once: %q", f.calls)
	}
	if *now = now.Add(openCellPause); !openRow(t, ui).CanOpen {
		t.Error("it didn't come up, and there is no button any more")
	}
	if *now = now.Add(-time.Hour); !openRow(t, ui).CanOpen {
		t.Error("the clock was put back, and there is no button any more")
	}
	for text, err := range map[string]error{openCellOlder: errAgainOlder, openCellNot: errAgainNoFolder} {
		*now = now.Add(time.Hour)
		f.err = err
		if res := ui.OpenCell(backID); res.OK || res.Status != text || (res.Error == "no_folder") != (text == openCellNot) {
			t.Errorf("%s: %+v", text, res)
		}
	}
}

// Each of these has no button, and a click that comes too late starts nothing.
func TestNoOpenWhereItCantBringTheCellBack(t *testing.T) {
	for what, change := range map[string]func(t *testing.T, f *fakeOpener, folder string){
		"another program ran there last": func(t *testing.T, _ *fakeOpener, _ string) { againPython(t, "worker") },
		"its folder is gone": func(t *testing.T, _ *fakeOpener, folder string) {
			if err := os.Remove(folder); err != nil {
				t.Fatal(err)
			}
		},
		"it runs": func(t *testing.T, _ *fakeOpener, _ string) {
			lock, err := launch.AcquireLaunchLock("worker", "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(lock.Release)
		},
		"nobody can say whether it runs": func(t *testing.T, _ *fakeOpener, _ string) {
			if err := os.MkdirAll(filepath.Join(launch.AgentStateDir("worker"), "launch-x.lock"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"no whole a4sx here":         func(_ *testing.T, f *fakeOpener, _ string) { f.noTerminals = true },
		"now a chat of Claude Code":  func(t *testing.T, _ *fakeOpener, folder string) { backBind(t, backSID, cli.CellAttachHarness, folder) },
		"now a chat a4sx can't open": func(t *testing.T, _ *fakeOpener, folder string) { backBind(t, backSID, cli.CursorHarness, folder) },
	} {
		t.Run(what, func(t *testing.T) {
			ui, f, _ := openUI(t)
			folder := againFolder(t)
			againStore(t, "worker", backID, folder)
			againSnapshot(t, "worker", againMesh, 77)
			if !openRow(t, ui).CanOpen {
				t.Fatal("no button before")
			}
			change(t, f, folder)
			if openRow(t, ui).CanOpen || ui.OpenCell(backID).Status != backNotNow || len(f.calls) != 0 {
				t.Errorf("%+v, opened %q", openRow(t, ui), f.calls)
			}
		})
	}
}

func TestOpenAProgram(t *testing.T) {
	ui, f, _ := openUI(t)
	closed := CellBack{Cell: "ins_1", Name: "a", Kind: backProgram, App: cli.ClaudeDesktopHarness, State: chatClosed}
	row := closed
	ui.cellsBack = func() []CellBack {
		rows := []CellBack{row}
		ui.clicks.mark(rows)
		return rows
	}
	for what, change := range map[string]func(*CellBack){
		"open":            func(b *CellBack) { b.State = chatOpen },
		"can't tell":      func(b *CellBack) { b.State = chatUnknown },
		"stopped":         func(b *CellBack) { b.Stopped = true },
		"not one of ours": func(b *CellBack) { b.App = cli.CursorHarness },
	} {
		row = closed
		if change(&row); ui.OpenCell("ins_1").Status != backNotNow || len(f.calls) != 0 {
			t.Errorf("%s: %q", what, f.calls)
		}
	}
	row = closed
	if ui.OpenCell("ins_2").Status != backNotNow || len(f.calls) != 0 {
		t.Errorf("another cell: %q", f.calls)
	}
	ui.clicks.mu.Lock()
	if ui.OpenCell("ins_1").Status != backNotNow || len(f.calls) != 0 {
		t.Errorf("another click is under way: %q", f.calls)
	}
	ui.clicks.mu.Unlock()
	if res := ui.OpenCell("ins_1"); !res.OK || !reflect.DeepEqual(f.calls, []string{"program " + cli.ClaudeDesktopHarness}) {
		t.Errorf("%+v %q", res, f.calls)
	}
}

// Between the look and the start the person can have started something else there.
func TestOpenLooksOnceMore(t *testing.T) {
	ui, f, _ := openUI(t)
	folder := againFolder(t)
	againStore(t, "worker", backID, folder)
	againSnapshot(t, "worker", againMesh, 77)
	row := openRow(t, ui)
	againPython(t, "worker")
	if err := ui.clicks.open(row); !errors.Is(err, errAgainGone) || len(f.calls) != 0 {
		t.Errorf("%v %q", err, f.calls)
	}
}

func TestOpenCellWords(t *testing.T) {
	src := appJS(t)
	for _, want := range []string{
		`back && back.open ? inspActionBtn("insp-btn primary", { insp: "open", cell: name }, "Open", "↗") : null,`,
		`...(back && back.open ? [{ label: "Open", onClick: () => runCellAction("open", name, { meshID, instanceID: iid }) }]`,
		`else if (act === "open") runCellAction("open", btn.dataset.cell, cellRefOf(btn));`,
		`open: { method: "OpenCell", busy: "Opening…", title: "Open", byID: true },`,
	} {
		if strings.Count(src, want) != 1 {
			t.Errorf("assets/app.js: %q", want)
		}
	}
	wordsPath := filepath.Join("testdata", "words-cell-back.json")
	words, err := os.ReadFile(wordsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("repo-root approval texts absent in this checkout (%s)", wordsPath)
		}
		t.Fatal(err)
	}
	cut := func(from, to string) string {
		_, rest, ok := strings.Cut(src, "\n"+from)
		part, _, ok2 := strings.Cut(rest, "\n"+to)
		if !ok || !ok2 {
			t.Fatalf("assets/app.js: %q", from)
		}
		return from + part + "\n"
	}
	runPageCode(t, `
const approved = (`+string(words)+`).texts;
`+cut("function openCellSaid(", "async function runCellAction(")+cut("function againSaid(", "function againErrorText(")+`
const eq = (got, want) => { if (got !== want) { console.log("got", got, "want", want); process.exit(1); } };
eq(openCellSaid({ ok: true, status: "ok" }), approved["approved:cellOpenStarted"]);
eq(openCellSaid({ status: "older" }), approved["approved:cellOpenTooOld"]);
eq(openCellSaid({ status: "not_opened", error: "no_folder" }), "Couldn't open it: its folder isn't there any more.");
eq(openCellSaid({ status: "error", error: "made up by the system" }), "Couldn't open it: the system refused it.");
`)
}
