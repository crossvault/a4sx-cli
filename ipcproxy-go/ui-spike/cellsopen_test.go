package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// openRig is one computer: its file of open cells, and an app that can start anew in the same or another sign-in.
type openRig struct {
	t       *testing.T
	session string
	ending  bool
	app     *cellsOpen
}

func newOpenRig(t *testing.T) *openRig {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	r := &openRig{t: t}
	r.start("1/100")
	return r
}

func (r *openRig) start(session string) {
	r.session, r.ending = session, false
	r.app = newCellsOpen(func() string { return r.session }, func() bool { return r.ending })
}

// line is what the window names when the cells are in these states, "a:open b:closed+stopped".
func (r *openRig) line(cells string) string {
	r.t.Helper()
	rows := []CellBack{}
	for _, c := range strings.Fields(cells) {
		name, state, _ := strings.Cut(c, ":")
		state, stopped := strings.CutSuffix(state, "+stopped")
		rows = append(rows, CellBack{Cell: "ins_" + name, State: state, Stopped: stopped})
	}
	r.app.see(rows)
	out := []string{}
	for _, b := range rows {
		if b.Before {
			out = append(out, strings.TrimPrefix(b.Cell, "ins_"))
		}
	}
	return strings.Join(out, " ")
}

func (r *openRig) want(what, cells, want string) {
	r.t.Helper()
	if got := r.line(cells); got != want {
		r.t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func (r *openRig) file() string {
	raw, _ := os.ReadFile(filepath.Join(cli.StateA4sx(), cellsOpenFile))
	return string(raw)
}

func TestCellsThatWereOpenBeforeTheSignIn(t *testing.T) {
	r := newOpenRig(t)
	r.want("the first time ever", "a:open b:open c:open d:closed e:open f:unknown", "")
	r.want("one closed, one stopped", "a:open b:open c:closed d:closed e:open+stopped f:unknown", "")
	r.start("1/100")
	r.want("the app starts anew in the same sign-in", "a:open b:open c:closed d:closed e:closed+stopped f:unknown", "")

	r.start("1/200")
	r.want("the next sign-in", "a:closed b:closed c:closed d:closed e:closed+stopped f:closed", "a b")
	r.want("nobody knows about one", "a:closed b:unknown c:closed", "a")
	r.want("it's known again", "a:closed b:closed c:closed", "a b")
	r.start("1/200")
	r.want("the app starts anew", "a:closed b:closed", "a b")
	r.want("one is open again", "a:open b:closed", "b")
	r.want("and closed by the person", "a:closed b:closed", "b")
	r.want("one is stopped", "a:closed b:closed+stopped", "")
	r.want("and not any more", "a:closed b:closed", "")

	r.start("1/300")
	r.want("nothing was open before this one", "a:closed b:closed", "")
}

// While Windows signs the person out it closes the programs, maybe before a4sx: that isn't the person closing them.
func TestCellsClosedByTheSignOutStillCount(t *testing.T) {
	r := newOpenRig(t)
	r.line("a:open b:open")
	r.ending = true
	r.want("the sign-out", "a:closed b:open", "")
	r.start("1/200")
	r.want("the next sign-in", "a:closed b:closed", "a b")
}

// Once the person has quit the app it doesn't see any more what they close.
func TestNoLineAfterAQuitOfTheApp(t *testing.T) {
	r := newOpenRig(t)
	r.line("a:open")
	r.start("1/200")
	r.line("a:closed b:open")
	r.app.quit()
	r.line("a:closed b:open") // a look that was under way
	r.start("1/200")
	r.want("the app is opened again", "a:closed b:closed", "a")
	r.line("a:closed b:open")
	r.app.quit()
	r.line("a:closed b:open")
	r.start("1/300")
	r.want("the next sign-in", "a:closed b:closed", "")
}

func TestTheClosedLineStaysClosedUntilTheNextSignIn(t *testing.T) {
	r := newOpenRig(t)
	r.line("a:open b:open")
	r.start("1/200")
	r.want("the line", "a:closed b:closed", "a b")
	ui := newUI(status.Amdx{}, nil, false)
	ui.open = r.app
	ui.CloseCellsBefore()
	r.want("closed", "a:closed b:closed", "")
	r.start("1/200")
	r.want("the app starts anew", "a:open b:closed", "")
	r.start("1/300")
	r.want("the next sign-in", "a:closed b:closed", "a")
}

// The file holds the ids and the number of the sign-in, only as they are now, and is private.
func TestTheFileOfOpenCells(t *testing.T) {
	r := newOpenRig(t)
	r.line("a:open b:open")
	if want := `{"v":1,"session":"1/100","open":["ins_a","ins_b"]}` + "\n"; r.file() != want {
		t.Errorf("%s", r.file())
	}
	r.start("1/200")
	r.line("a:closed b:closed c:open")
	if want := `{"v":1,"session":"1/200","open":["ins_c"],"before":["ins_a","ins_b"]}` + "\n"; r.file() != want {
		t.Errorf("%s", r.file())
	}
	r.line("b:closed") // two were forgotten
	if want := `{"v":1,"session":"1/200","open":[],"before":["ins_b"]}` + "\n"; r.file() != want {
		t.Errorf("%s", r.file())
	}
	path := filepath.Join(cli.StateA4sx(), cellsOpenFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if r.line("b:closed"); r.file() != "" {
		t.Error("written although nothing changed")
	}
}

func TestNoLineWhenInDoubt(t *testing.T) {
	r := newOpenRig(t)
	path := filepath.Join(cli.StateA4sx(), cellsOpenFile)
	r.start("")
	if r.line("a:open"); r.file() != "" {
		t.Error("the sign-in isn't known, and something was written")
	}
	r.start("1/100")
	r.line("a:open")
	r.session = "1/150"
	if before := r.file(); r.line("a:closed") != "" || r.file() != before {
		t.Errorf("another sign-in under the running app: %s", r.file())
	}
	for what, text := range map[string]string{"damaged": `{"v":1,"session":"1/1","open":["ins_a"`, "not ours": `{"session":"1/1","open":["ins_a"]}`, "another shape": `{"v":1,"session":"1/1","open":["ins_a",5]}`} {
		if err := cli.WritePrivate(path, []byte(text)); err != nil {
			t.Fatal(err)
		}
		r.start("1/200")
		r.want(what, "a:closed b:open", "")
		if want := `{"v":1,"session":"1/200","open":["ins_b"]}` + "\n"; r.file() != want {
			t.Errorf("%s: %s", what, r.file())
		}
	}
	newer := `{"v":2,"session":"1/1","open":["ins_a"]}`
	if err := cli.WritePrivate(path, []byte(newer)); err != nil {
		t.Fatal(err)
	}
	r.start("1/200")
	r.want("a newer a4sx wrote it", "a:closed b:open", "")
	if r.app.quit(); r.file() != newer {
		t.Errorf("changed a newer a4sx's file: %s", r.file())
	}
}

// From a4sx's real files to the row, and to a system without this part.
func TestTheRowSaysThatItWasOpenBefore(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	ui := newUI(status.Amdx{}, nil, false)
	if rows := ui.CellsBack(); len(rows) != 1 || rows[0].Before {
		t.Fatalf("%+v", rows)
	}
	ui.watchCells() // must not fail
	ui.CloseCellsBefore()
	ui.open.quit()
	doc, _ := json.Marshal(cellsOpenDoc{V: 1, Session: "1/100", Open: []string{backID, "ins_gone"}})
	if err := cli.WritePrivate(filepath.Join(cli.StateA4sx(), cellsOpenFile), doc); err != nil {
		t.Fatal(err)
	}
	ui.open = newCellsOpen(func() string { return "1/200" }, func() bool { return false })
	if rows := ui.CellsBack(); len(rows) != 1 || !rows[0].Before {
		t.Errorf("%+v", rows)
	}
	if slices.Contains(ui.open.doc.Before, "ins_gone") {
		t.Error("a cell that isn't stored here any more")
	}
}

func TestCellsBeforeWords(t *testing.T) {
	src := appJS(t)
	if strings.Count(src, "\n  renderCellsBefore();\n") != 1 {
		t.Error("render doesn't show the line")
	}
	wordsPath := filepath.Join("testdata", "words-cell-back.json")
	words, err := os.ReadFile(wordsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("repo-root approval texts absent in this checkout (%s)", wordsPath)
		}
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(src, "\nfunction cellsBeforeEl(")
	part, _, ok2 := strings.Cut(rest, "\nfunction render() {")
	if !ok || !ok2 {
		t.Fatal("assets/app.js: cellsBeforeEl wasn't found")
	}
	runPageCode(t, `
const approved = (`+string(words)+`).texts, said = (id, cells) => approved["approved:" + id].replace("{cells}", cells);
const words = () => text(shown).replace(/ +/g, " ").replace(/ ,/g, ",").trim();
const domEl = (tag, attrs, ...kids) => ({ tag, ...attrs, kids: kids.flat().filter((k) => k != null), remove() { shown = null; }, insertAdjacentElement(_, el) { shown = el; } });
const text = (n) => typeof n === "string" ? n : n.tag === "button" ? "" : (n.text || "") + n.kids.map(text).join(" ");
const buttons = (n) => typeof n === "string" ? [] : n.tag === "button" ? [n] : n.kids.flatMap(buttons);
let shown = null, cellsBack = new Map(), called = [], selected = [], ran = [];
const anchor = domEl("div", {}), $ = (id) => id === "#cells-before" ? shown : anchor;
const call = async (m) => { called.push(m); }, selectEntity = (e, open) => selected.push([e.kind, e.id, open]), runCellAction = (...x) => ran.push(x);
function cellsBeforeEl(`+part+`
const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) { console.log(what, "got", got, "want", want); process.exit(1); } };
const show = (...rows) => { cellsBack = new Map(rows.map((r) => [r.name, r])); renderCellsBefore(); };
const click = (b) => shown.onclick({ target: { closest: (s) => b.dataset[{ "[data-before-cell]": "beforeCell", "[data-before-open]": "beforeOpen", "[data-before-close]": "beforeClose" }[s]] ? b : null } });
const [a, b, c] = ["a", "b", "c"].map((name) => ({ name, before: name !== "c" }));
show(c); eq("nothing to say", shown, null);
show(a, b, c);
eq("words", words(), said("cellsBefore", "«a», «b»"));
eq("buttons", buttons(shown).map((x) => x.text), ["How to open", "How to open", "Close"]);
eq("their names", buttons(shown).slice(0, 2).map((x) => x["aria-label"]), ["How to open «a»", "How to open «b»"]);
const was = shown; show(a, b, c); eq("the same line stays, with its focus", shown === was, true);
click(buttons(shown)[1]); eq("how", [selected, called, shown === was], [[["cell", "b", true]], [], true]);
show(b, c); eq("one left", [words(), buttons(shown).length], [said("cellsBeforeOne", "«b»"), 2]);
click(buttons(shown)[1]); eq("closed", [shown, called], [null, ["CloseCellsBefore"]]);
a.before = b.before = true;
show({ ...a, open: true }, b);
eq("one can be opened", buttons(shown).map((x) => [x.text, x["aria-label"]]), [["Open", "Open «a»"], ["How to open", "How to open «b»"], ["Close", undefined]]);
click(buttons(shown)[0]); eq("Open", [ran, selected.length], [[["open", "a"]], 1]);
show({ ...a }, b); eq("not any more", buttons(shown)[0].text, "How to open");
show({ ...a }); eq("a later sign-in", !!shown, true);
`)
}
