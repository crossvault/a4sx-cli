package openagain

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	cellA = "ins_aaaaaaaa"
	cellB = "ins_bbbbbbbb"
	cellC = "ins_cccccccc"
)

// world is a made-up computer with its own clock.
type world struct {
	t        *testing.T
	dir      string
	now      time.Time
	session  string
	signIn   bool
	asked    int
	away     bool
	ownStart map[string]bool // the program's own start setting isn't surely off
	stopped  map[string]bool
	held     map[string]string
	way      map[string]string // the way each target would be started
	refused  map[string]string // the last start that a4sx refused itself
	onLook   func()
	askedFor []string
	state    map[string]Look
	refuse   error
	comes    bool // an opened program runs at once, with a window
	opened   []string
	onOpen   func()
	cells    map[string][]string
	order    []string
}

func newWorld(t *testing.T) *world {
	return &world{t: t, dir: filepath.Join(t.TempDir(), "a4sx"), now: time.Unix(1_800_000_000, 0), session: "s1", signIn: true, comes: true,
		ownStart: map[string]bool{}, stopped: map[string]bool{}, held: map[string]string{}, way: map[string]string{}, refused: map[string]string{}, state: map[string]Look{},
		cells: map[string][]string{"term": {cellA}, "app": {cellB, cellC}}, order: []string{"term", "app"}}
}

func (w *world) SessionKey() string    { return w.session }
func (w *world) StartedBySignIn() bool { w.asked++; return w.signIn }
func (w *world) Away() bool            { return w.away }
func (w *world) Look(t Target) Look {
	if w.onLook != nil {
		w.onLook()
	}
	if l, ok := w.state[t.Key]; ok {
		return l
	}
	return Look{State: Missing}
}
func (w *world) OwnStartOff(t Target) bool { return !w.ownStart[t.Key] }
func (w *world) Targets(cells []string) []Target {
	var out []Target
	for _, k := range w.order {
		var have []string
		for _, c := range w.cells[k] {
			for _, x := range cells {
				if x == c {
					have = append(have, c)
				}
			}
		}
		if have != nil {
			out = append(out, Target{Key: k, Cells: have, Stopped: w.stopped[k], Held: w.held[k], Start: w.way[k], Refused: w.refused[k]})
		}
	}
	return out
}
func (w *world) Open(t Target) error {
	w.opened = append(w.opened, t.Key)
	if t.Asked {
		w.askedFor = append(w.askedFor, t.Key)
	}
	if w.onOpen != nil {
		w.onOpen()
	}
	if w.refuse != nil {
		return w.refuse
	}
	if w.comes {
		w.state[t.Key] = Look{State: Running, Window: true}
	}
	return nil
}

// start is a4sx starting (again).
func (w *world) start() *Engine {
	return New(w.dir, filepath.Dir(w.dir), w, func() time.Time { return w.now })
}

func (w *world) on(cells ...string) *Engine {
	w.t.Helper()
	if err := w.start().SetChoice(true, cells, w.seen(cells...)); err != nil {
		w.t.Fatal(err)
	}
	return w.start()
}

// seen is what stood at these cells when the person ticked them.
func (w *world) seen(cells ...string) map[string]string {
	out := map[string]string{}
	for _, c := range cells {
		for key, in := range w.cells {
			if strings.Contains(strings.Join(in, " "), c) {
				out[c] = w.way[key]
			}
		}
	}
	return out
}

// pass lets time go by, with a look every 5 seconds as in the app.
func (w *world) pass(e *Engine, d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); w.now = w.now.Add(5 * time.Second) {
		e.Tick()
	}
}

func (w *world) want(opened string) {
	w.t.Helper()
	if got := strings.Join(w.opened, " "); got != opened {
		w.t.Errorf("opened %q, want %q", got, opened)
	}
}

func rowOf(e *Engine, cell string) Row { return e.List([]string{cell})[0] }

func TestOpensWhatIsMissingOnceAfterTheSignIn(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA, cellB, cellC)
	w.pass(e, 85*time.Second)
	w.want("")
	if r := rowOf(e, cellA); r.State != RowWaiting || !r.Ticked {
		t.Errorf("before: %+v", r)
	}
	w.pass(e, time.Hour)
	w.want("term app") // the program with two cells once
	if r := rowOf(e, cellC); r.State != RowOpen {
		t.Errorf("after: %+v", r)
	}
}

func TestOpensNothing(t *testing.T) {
	for name, set := range map[string]func(*world) *Engine{
		"never chosen":          func(w *world) *Engine { return w.start() },
		"switched off":          func(w *world) *Engine { _ = w.start().SetChoice(false, []string{cellA}, nil); return w.start() },
		"started by hand":       func(w *world) *Engine { w.signIn = false; return w.on(cellA) },
		"session not known":     func(w *world) *Engine { w.session = ""; return w.on(cellA) },
		"somebody else is here": func(w *world) *Engine { w.away = true; return w.on(cellA) },
		"stopped by the person": func(w *world) *Engine { w.stopped["term"] = true; return w.on(cellA) },
		"runs already":          func(w *world) *Engine { w.state["term"] = Look{State: Running}; return w.on(cellA) },
		"can't be told":         func(w *world) *Engine { w.state["term"] = Look{State: Unknown}; return w.on(cellA) },
		"is being updated":      func(w *world) *Engine { w.state["term"] = Look{State: Updating}; return w.on(cellA) },
		"unknown cell":          func(w *world) *Engine { return w.on("ins_zzzzzzzz") },
		"ticked only now": func(w *world) *Engine {
			e := w.on()
			e.Tick()
			_ = e.SetChoice(true, []string{cellA}, nil)
			return e
		},
		"the tick was taken away": func(w *world) *Engine {
			e := w.on(cellA)
			e.Tick()
			_ = e.SetChoice(true, nil, nil)
			return e
		},
		"switched off meanwhile": func(w *world) *Engine {
			e := w.on(cellA)
			e.Tick()
			_ = e.SetChoice(false, []string{cellA}, nil)
			return e
		},
		"broken choice": func(w *world) *Engine {
			w.on(cellA)
			w.write(choiceFile, `{"v":1,"on":true,"cells":[`)
			return w.start()
		},
		"choice of a newer a4sx": func(w *world) *Engine {
			w.on(cellA)
			w.write(choiceFile, `{"v":2,"on":true,"cells":["`+cellA+`"]}`)
			return w.start()
		},
		"another session under a running a4sx": func(w *world) *Engine {
			e := w.on(cellA)
			e.Tick()
			w.session = "s2"
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.pass(set(w), time.Hour)
			w.want("")
		})
	}
}

func (w *world) write(name, text string) {
	w.t.Helper()
	if err := cli.WritePrivate(filepath.Join(w.dir, name), []byte(text)); err != nil {
		w.t.Fatal(err)
	}
}

func TestWaitsLongerWhenTheProgramMayStartByItself(t *testing.T) {
	w := newWorld(t)
	w.ownStart["app"] = true
	e := w.on(cellB)
	w.pass(e, 175*time.Second)
	w.want("")
	w.pass(e, 10*time.Second)
	w.want("app")
}

func TestTheWaitBeginsWhenThePersonIsThere(t *testing.T) {
	w := newWorld(t)
	w.away = true
	e := w.on(cellA)
	w.pass(e, time.Hour)
	w.away = false
	w.pass(e, 85*time.Second)
	w.want("")
	w.pass(e, 10*time.Second)
	w.want("term")
}

// Three tries at most, with growing pauses, for each way to fail.
func TestThreeTriesThenItStops(t *testing.T) {
	for _, c := range []struct {
		name, why string
		set       func(*world)
	}{
		{"refused", WhyError, func(w *world) { w.refuse = errors.New("no such program") }},
		{"never comes", WhyNoStart, func(w *world) { w.comes = false }},
		{"ends at once", WhyEnded, func(w *world) {
			w.comes = false
			w.onOpen = func() { w.state["term"] = Look{State: Running} }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			c.set(w)
			e := w.on(cellA)
			var at []time.Duration
			begin, n := w.now, 0
			for i := 0; i < 2000; i++ {
				e.Tick()
				if len(w.opened) > n {
					n = len(w.opened)
					at = append(at, w.now.Sub(begin))
				} else if w.state["term"].State == Running { // it runs for one look only
					delete(w.state, "term")
				}
				w.now = w.now.Add(5 * time.Second)
			}
			if len(at) != 3 || at[1]-at[0] < time.Minute || at[2]-at[1] < 5*time.Minute {
				t.Fatalf("tries at %v", at)
			}
			r := rowOf(e, cellA)
			if r.State != RowFailed || r.Why != c.why || r.Tries != 3 || (r.Said == "no such program") != (c.why == WhyError) {
				t.Errorf("row %+v", r)
			}
			w.pass(w.start(), time.Hour) // a4sx again, same session
			if len(w.opened) != 3 {
				t.Errorf("more tries after a restart of a4sx: %v", w.opened)
			}
		})
	}
}

// a4sx itself ends in the middle of every try: still three at most, because each was written down before.
// A start that a4sx refuses itself would be refused again: one try in each session, and the reason stays.
func TestARefusedStartIsTriedOnce(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	n := 0
	w.comes = false
	w.refused["term"] = "mode:0" // from an earlier session
	w.onOpen = func() {
		n++
		w.refused["term"] = "mode:" + strings.Repeat("1", n)
	}
	w.pass(e, time.Hour)
	w.want("term")
	if r := e.List([]string{cellA})[0]; r.State != RowFailed || r.Why != WhyRefused || r.Tries != 1 {
		t.Errorf("%+v", r)
	}
	e = w.start() // a4sx starts again
	w.pass(e, time.Hour)
	w.want("term")
	if r := e.List([]string{cellA})[0]; r.State != RowFailed || r.Why != WhyRefused {
		t.Errorf("after a new start of a4sx: %+v", r)
	}
	w.session = "s2"
	e = w.start()
	w.pass(e, time.Hour)
	w.want("term term")

	w.onOpen, w.comes = func() { w.refused["term"] = "" }, true
	if err := e.OpenNow(cellA); err != nil {
		t.Fatal(err)
	}
	w.pass(e, time.Minute)
	if r := e.List([]string{cellA})[0]; r.State != RowOpen || r.Why != "" {
		t.Errorf("opened by the person: %+v", r)
	}
}

// A refusal from before says nothing about the start that a4sx makes now.
func TestAnEarlierRefusalDoesNotCount(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	w.refused["term"] = "mode:1"
	w.onOpen, w.comes = func() { w.state["term"] = Look{State: Running} }, false
	w.pass(e, time.Hour)
	w.want("term")
	if r := e.List([]string{cellA})[0]; r.State != RowOpen || r.Why != "" || !r.Opened {
		t.Errorf("%+v", r)
	}
}

// It was seen for a moment, and was refused just between the two questions about it.
func TestARefusalBetweenTwoLooks(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	w.comes = false
	looks := 0
	w.onOpen = func() {
		w.state["term"] = Look{State: Running}
		w.onLook = func() {
			if looks++; looks == 2 {
				w.refused["term"] = "folder:1"
				delete(w.state, "term")
			}
		}
	}
	w.pass(e, time.Hour)
	w.want("term")
	if r := e.List([]string{cellA})[0]; r.Why != WhyRefused {
		t.Errorf("%+v", r)
	}
}

func TestACrashOfA4sxAddsNoTry(t *testing.T) {
	w := newWorld(t)
	w.comes = false
	w.onOpen = func() { panic("a4sx ends here") }
	w.on(cellA)
	for i := 0; i < 20; i++ {
		func() {
			defer func() {
				if r := recover(); r != nil && r != "a4sx ends here" {
					panic(r)
				}
			}()
			w.pass(w.start(), 20*time.Minute)
		}()
	}
	w.want("term term term")
	if w.asked != 1 {
		t.Errorf("asked %d times how a4sx was started", w.asked)
	}
}

func TestWhatThePersonClosedStaysClosed(t *testing.T) {
	w := newWorld(t)
	w.state["term"] = Look{State: Running} // came back by itself
	e := w.on(cellA)
	w.pass(e, 10*time.Second)
	delete(w.state, "term")
	w.pass(e, time.Hour)
	w.pass(w.start(), time.Hour)
	w.want("")
	if r := rowOf(e, cellA); r.State != RowClosed {
		t.Errorf("row %+v", r)
	}
	w.session = "s2" // the next sign-in
	w.pass(w.start(), time.Hour)
	w.want("term")
}

// Closed soon after a4sx opened it: with a window it was the person, not a crash.
func TestAWindowClosedAtOnceIsNotOpenedAgain(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	w.pass(e, 100*time.Second)
	delete(w.state, "term")
	w.pass(e, time.Hour)
	w.want("term")
}

func TestLooksAgainRightBeforeOpening(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	w.pass(e, 85*time.Second)
	w.now = w.now.Add(10 * time.Second)
	s := &lateSystem{world: w, then: Running}
	e.sys = s
	e.Tick()
	w.want("")
	if r := rowOf(e, cellA); s.looks < 2 || r.State != RowOpen {
		t.Errorf("%d looks, row %+v", s.looks, r)
	}
}

// lateSystem: the program comes up between the first look and the second.
type lateSystem struct {
	*world
	looks int
	then  State
}

func (s *lateSystem) Look(Target) Look {
	if s.looks++; s.looks == 1 {
		return Look{State: Missing}
	}
	return Look{State: s.then}
}

// Its update begins between the two looks: a4sx waits, and no try is used.
func TestAnUpdateUsesNoTry(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	w.pass(e, 85*time.Second)
	w.now = w.now.Add(10 * time.Second)
	e.sys = &lateSystem{world: w, then: Updating}
	e.Tick()
	w.want("")
	if r := rowOf(w.start(), cellA); r.Tries != 0 {
		t.Errorf("row %+v", r)
	}
}

// It updates itself right after its start: that isn't a failed try, however long it takes.
func TestAnUpdateAfterTheStartIsNoFailure(t *testing.T) {
	w := newWorld(t)
	w.comes = false
	w.onOpen = func() { w.state["term"] = Look{State: Updating} }
	e := w.on(cellA)
	w.pass(e, 20*time.Minute)
	delete(w.state, "term")
	w.pass(e, 30*time.Second)
	if r := rowOf(e, cellA); r.State != RowOpening || r.Why != "" {
		t.Errorf("right after the update: %+v", r)
	}
	w.state["term"] = Look{State: Running, Window: true}
	w.pass(e, 20*time.Second)
	w.want("term")
	if r := rowOf(e, cellA); r.State != RowOpen {
		t.Errorf("row %+v", r)
	}
}

// Once opened it can't be seen any more: no second try, and the next program gets its turn.
func TestOpenedButNotToBeSeen(t *testing.T) {
	w := newWorld(t)
	w.comes = false
	w.onOpen = func() { w.state["term"] = Look{State: Unknown} }
	w.pass(w.on(cellA, cellB), 3*time.Minute)
	w.want("term app")
}

func TestOneProgramAtATime(t *testing.T) {
	w := newWorld(t)
	w.comes = false
	e := w.on(cellA, cellB)
	w.pass(e, 120*time.Second)
	w.want("term")
	w.state["term"] = Look{State: Running}
	w.pass(e, 25*time.Second)
	w.want("term") // not sure yet that it stays
	w.pass(e, 15*time.Second)
	w.want("term app")
}

// failIfNotFile mirrors cli.WritePrivate failing immediately when a directory
// stands at path, avoiding Windows' 2s retry loop per failing tick in tests.
func failIfNotFile(path string, data []byte) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return os.ErrPermission
	}
	return cli.WritePrivate(path, data)
}

// A try that can't be written down isn't made: after a crash it wouldn't count.
func TestNoTryWithoutItsNote(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	e.files.write = failIfNotFile
	e.Tick()
	if err := os.Remove(filepath.Join(w.dir, runFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(w.dir, runFile, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	w.pass(e, waitOwnStart+30*time.Second) // a few tries: Windows waits 2 seconds at each file that is in the way
	w.want("")
	if err := os.RemoveAll(filepath.Join(w.dir, runFile)); err != nil {
		t.Fatal(err)
	}
	w.pass(e, 10*time.Second)
	w.want("term")
}

// What is learned while the file can't be written is written later.
func TestWhatWasSeenIsWrittenLater(t *testing.T) {
	w := newWorld(t)
	e := w.on(cellA)
	e.files.write = failIfNotFile
	e.Tick()
	file := filepath.Join(w.dir, runFile)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(file, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	w.state["term"] = Look{State: Running}
	e.Tick()
	if err := os.RemoveAll(file); err != nil {
		t.Fatal(err)
	}
	e.Tick()
	w.state["term"] = Look{State: Missing}
	w.pass(w.start(), time.Hour)
	w.want("")
}

// Only the person may open it: nothing happens by itself, the list says why, "Open now" works.
func TestHeldForThePerson(t *testing.T) {
	w := newWorld(t)
	w.held["term"] = HeldChanged
	e := w.on(cellA)
	w.pass(e, time.Hour)
	w.want("")
	if r := rowOf(e, cellA); r.State != RowHeld || r.Why != HeldChanged || !r.Ticked {
		t.Errorf("row %+v", r)
	}
	if err := e.OpenNow(cellA); err != nil {
		t.Fatal(err)
	}
	w.want("term")
	w.state["term"] = Look{State: Running}
	if r := rowOf(e, cellA); r.State == RowHeld {
		t.Errorf("open: %+v", r)
	}
}

// The computer stops hard while everything runs, and the file of tries may be damaged by it.
func TestAfterAHardStopItComesBack(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		w := newWorld(t)
		w.state["term"] = Look{State: Running}
		w.pass(w.on(cellA), time.Minute)
		if damaged {
			w.write(runFile, "\x00\x00\x00")
		}
		w.session, w.state = "s2", map[string]Look{}
		w.pass(w.start(), 100*time.Second)
		w.want("term")
	}
}

func TestOpenNow(t *testing.T) {
	w := newWorld(t)
	w.signIn = false // started by hand, nothing ticked, stopped before
	w.stopped["term"] = true
	e := w.start()
	if r := rowOf(e, cellA); r.State != RowStopped || r.Ticked {
		t.Errorf("before: %+v", r)
	}
	if err := e.OpenNow(cellA); err != nil {
		t.Fatal(err)
	}
	e.Tick()
	if err := e.OpenNow(cellA); err != nil { // runs already
		t.Error(err)
	}
	w.want("term")
	if r := rowOf(e, cellA); r.State != RowOpen || r.Opened {
		t.Errorf("not opened by itself: %+v", r)
	}
	if err := e.OpenNow("ins_zzzzzzzz"); !errors.Is(err, ErrNoTarget) {
		t.Errorf("unknown cell: %v", err)
	}
	w.refuse = errors.New("gone")
	if err := e.OpenNow(cellB); err == nil {
		t.Error("a refused start isn't said")
	}
	w.pass(e, time.Hour)
	w.want("term app") // nothing follows by itself
	if r := rowOf(e, cellB); r.State != RowFailed || r.Tries != 0 || r.Said != "gone" {
		t.Errorf("row %+v", r)
	}
	w.session = ""
	if err := w.start().OpenNow(cellA); !errors.Is(err, ErrNoSession) {
		t.Errorf("no session: %v", err)
	}
}

func TestOpenNowWhileSomethingIsBeingOpened(t *testing.T) {
	w := newWorld(t)
	w.comes = false
	e := w.start()
	if err := e.OpenNow(cellA); err != nil {
		t.Fatal(err)
	}
	if r := rowOf(e, cellA); r.State != RowOpening {
		t.Errorf("row %+v", r)
	}
	if err := e.OpenNow(cellB); !errors.Is(err, ErrBusy) {
		t.Errorf("second: %v", err)
	}
	w.pass(e, 70*time.Second)
	if r := rowOf(e, cellA); r.State != RowFailed || r.Why != WhyNoStart {
		t.Errorf("row %+v", r)
	}
	if err := e.OpenNow(cellB); err != nil {
		t.Error(err)
	}
}

// Its tick is taken away while a4sx opens it: the next one still gets its turn.
func TestATickTakenAwayMeanwhileBlocksNothing(t *testing.T) {
	w := newWorld(t)
	w.comes = false
	e := w.on(cellA, cellB)
	w.pass(e, 100*time.Second)
	if err := e.SetChoice(true, []string{cellB}, nil); err != nil {
		t.Fatal(err)
	}
	w.pass(e, 80*time.Second)
	w.want("term app")
}

func TestTheClockIsPutBack(t *testing.T) {
	w := newWorld(t)
	w.refuse = errors.New("no")
	e := w.on(cellA)
	w.pass(e, 100*time.Second)
	w.now = w.now.Add(-48 * time.Hour)
	w.pass(w.start(), 3*time.Hour)
	w.want("term term term")
}

func TestTheChoiceIsKept(t *testing.T) {
	w := newWorld(t)
	w.on(cellA, cellA, "../x", "ins_ no", cellB)
	on, cells, err := w.start().Choice()
	if !on || strings.Join(cells, " ") != cellA+" "+cellB || err != nil {
		t.Errorf("%v %v %v", on, cells, err)
	}
	raw, err := os.ReadFile(filepath.Join(w.dir, choiceFile))
	if err != nil || string(raw) != `{"v":1,"on":true,"cells":["`+cellA+`","`+cellB+`"],"picks":{"`+cellA+`":{"at":1800000000},"`+cellB+`":{"at":1800000000}}}`+"\n" {
		t.Errorf("%s %v", raw, err)
	}
	w.write(choiceFile, "broken")
	e := w.start()
	if _, _, err := e.Choice(); err == nil {
		t.Error("a broken file isn't said")
	}
	if err := e.SetChoice(true, []string{cellA}, nil); err != nil { // the person chooses anew
		t.Error(err)
	}
	w.write(choiceFile, `{"v":2,"more":1}`)
	if err := w.start().SetChoice(true, nil, nil); !errors.Is(err, ErrNewer) {
		t.Errorf("a newer file was overwritten: %v", err)
	}
}

func TestACellNobodyCanOpen(t *testing.T) {
	if r := rowOf(newWorld(t).start(), "ins_zzzzzzzz"); r.State != RowCant {
		t.Errorf("row %+v", r)
	}
}

// The tick was given for one way of starting. Another one waits, until the person ticks again or goes back to it.
func TestOnlyTheWayThatWasTicked(t *testing.T) {
	w := newWorld(t)
	w.way["term"] = "asks first"
	w.on(cellA, cellB)
	next := func() *Engine {
		w.session, w.state, w.opened = w.session+"+", map[string]Look{}, nil
		w.now = w.now.Add(time.Hour)
		e := w.start()
		w.pass(e, 10*time.Minute)
		return e
	}
	next()
	w.want("term app")
	w.way["term"] = "asks nothing" // the person started it like that by hand
	e := next()
	w.want("app")
	if r := rowOf(e, cellA); r.State != RowHeld || r.Why != HeldChanged || !r.Ticked || r.Start != "asks first" {
		t.Errorf("row %+v", r)
	}
	if err := e.SetChoice(true, []string{cellA, cellB}, w.seen(cellB)); err != nil { // another tick doesn't renew this one
		t.Fatal(err)
	}
	next()
	w.want("app")
	w.way["term"] = "asks first"
	next()
	w.want("term app")
	w.way["term"] = "asks nothing"
	if err := w.start().SetChoice(true, []string{cellA}, w.seen(cellA)); err != nil {
		t.Fatal(err)
	}
	e = next()
	w.want("term")
	if r := rowOf(e, cellA); !r.Opened || r.State != RowOpen {
		t.Errorf("opened by itself: %+v", r)
	}
	if err := w.start().SetChoice(true, nil, nil); err != nil {
		t.Fatal(err)
	}
	if r := rowOf(w.start(), cellA); r.State == RowHeld || r.Start != "" {
		t.Errorf("without a tick: %+v", r)
	}
	if len(w.askedFor) != 0 {
		t.Errorf("nobody asked for %v", w.askedFor)
	}
	delete(w.state, "term")
	if err := e.OpenNow(cellA); err != nil || len(w.askedFor) != 1 {
		t.Errorf("asked for: %v %v", w.askedFor, err)
	}
}

// A computer that goes down each time the cell comes back: after the third time within ten minutes a4sx leaves it.
func TestOpenedTooOftenStaysClosed(t *testing.T) {
	w := newWorld(t)
	w.on(cellA)
	again := func() *Engine {
		w.session, w.state = w.session+"+", map[string]Look{}
		e := w.start()
		w.pass(e, 2*time.Minute)
		return e
	}
	for range 3 {
		again()
	}
	w.want("term term term")
	e := again()
	if r := rowOf(e, cellA); r.State != RowHeld || r.Why != HeldOften {
		t.Errorf("row %+v", r)
	}
	w.now = w.now.Add(24 * time.Hour) // it isn't forgotten by waiting
	e = again()
	w.want("term term term")
	if err := e.SetChoice(true, []string{cellA}, nil); err != nil {
		t.Fatal(err)
	}
	e = again()
	w.want("term term term") // the old tick
	if err := e.OpenNow(cellA); err != nil {
		t.Fatal(err)
	}
	again()
	w.want("term term term term term")

	w = newWorld(t) // and a new tick
	w.on(cellA)
	for range 4 {
		again()
	}
	w.want("term term term")
	if err := w.start().SetChoice(true, []string{cellA}, map[string]string{cellA: ""}); err != nil {
		t.Fatal(err)
	}
	again()
	w.want("term term term term")
}

// Three sign-ins on three days are nothing unusual.
func TestOpenedOnceADayGoesOn(t *testing.T) {
	w := newWorld(t)
	w.on(cellA)
	for range 5 {
		w.session, w.state = w.session+"+", map[string]Look{}
		w.pass(w.start(), 2*time.Minute)
		w.now = w.now.Add(24 * time.Hour)
	}
	w.want("term term term term term")
}
