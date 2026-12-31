// Package openagain opens the chats a person ticked again after a restart of the computer. It holds the rules only: what
// macOS or Windows can do comes in as a System, the time as a function, so every rule is tested with made-up ones.
//
// The rules:
//   - Off until the person switches it on. A tick counts from the next sign-in on.
//   - Only after a start of a4sx by the sign-in. Whoever starts a4sx by hand is there and can press "Open now".
//   - First wait: most programs come back by themselves. Look again right before opening. One program at a time.
//   - At most three tries per program and sign-in session (one when a4sx refuses the start itself), counted on disk before each try, so neither a crash of a4sx nor
//     its restart adds one.
//   - What was seen running and is gone again was closed by the person: never opened again in this session. The same for a
//     cell the person stopped.
//   - Only the way it was started when the person ticked it: anything else, or a last start that nobody knows, is held for
//     the person ("Open now", or a new tick). Never into a question that nobody sees.
//   - What a4sx opened three times within ten minutes, also across sign-ins, stays closed until the person opens or ticks it.
//   - Anything unknown means: open nothing.
package openagain

import (
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	maxTries = 3

	waitOwnStartOff = 90 * time.Second // after the sign-in or the unlock
	waitOwnStart    = 3 * time.Minute  // the program's own start setting is on, or nobody can say
	startsWithin    = 60 * time.Second // no process by then: the try failed
	oftenIn         = 10 * time.Minute // maxTries openings within this time: enough
	staysFor        = 30 * time.Second // gone again before that, and no window was seen: the try failed
)

// pauses[n] is the pause after the nth try failed.
var pauses = [maxTries]time.Duration{1: time.Minute, 2: 5 * time.Minute}

// Target is one thing to open: a desktop program, for all its ticked cells, or one cell in a terminal.
type Target struct {
	Key     string   // names it in the file of tries; always the same for the same thing
	Cells   []string // the cells (instance ids) it brings back
	Stopped bool     // the person stopped it with a4sx
	Held    string   // why only the person may open it now; "": a4sx may by itself
	Start   string   // the way it would be started, as text; "" for a desktop program, or when it isn't known
	Asked   bool     // the person asked for it just now
	Refused string   // names the last start that a4sx refused itself; "": none since it last ran
}

// Why a target is held for the person.
const (
	HeldUnknown = "unknown" // how it was started last isn't known
	HeldChanged = "changed" // it was last started in another way than when the person ticked it
	HeldAsks    = "asks"    // the start would stop at a question
	HeldOff     = "off"     // the person set this connection not to come back after a restart
	HeldFolder  = "folder"  // the folder of the last start isn't there
	HeldOlder   = "older"   // the a4sx that would start it can't check how it starts
	HeldSwapped = "swapped" // another folder stands in its place, or nobody can tell
	HeldOften   = "often"   // a4sx opened it three times within ten minutes
	HeldChat    = "chat"    // a4sx can't tell which conversation ran there last

	// Another start in the same way changes nothing about these.
	HeldPolicy     = "policy"     // an organization's settings may decide its mode, and a4sx can't tell how
	HeldSettings   = "settings"   // its settings don't say clearly in which mode it starts
	HeldDamaged    = "damaged"    // one of its settings files can't be read, and Claude Code would ask about it at the start
	HeldExtras     = "extras"     // it was started with something that a4sx doesn't write down
	HeldNoNumber   = "no_number"  // the drive gives its folder nothing to recognize it by
	HeldBackground = "background" // it was started without a terminal window
)

// Look is what the system sees of a target now.
type Look struct {
	State  State
	Window bool // it surely shows a window; false also when nobody can say
}

type State int

const (
	Unknown  State = iota // can't be told: nothing is opened
	Missing               // not running in this sign-in session
	Running               // running for this person, in this session
	Updating              // not running, but being updated: wait, no try is used
)

// System is what macOS or Windows does. Targets and Look may be called from several goroutines at once.
type System interface {
	// SessionKey names this sign-in session: the same after a restart of a4sx, another one after each sign-in. "": not
	// known, or a4sx may open nothing here (no desktop, or it runs with administrator rights).
	SessionKey() string
	// StartedBySignIn is asked once per session, at the first start of a4sx in it.
	StartedBySignIn() bool
	// Away: the screen is locked or another person is at it.
	Away() bool
	// Targets looks up what brings these cells back, in the order of opening. A cell a4sx doesn't know or can't open is
	// left out. Program and folder are looked up fresh each time and never come from the files of this package.
	Targets(cells []string) []Target
	Look(t Target) Look
	// OwnStartOff: the program surely doesn't start by itself.
	OwnStartOff(t Target) bool
	// Open starts the target once and doesn't wait until it is ready.
	Open(t Target) error
}

// LookPass is an optional extension of System allowing a single Tick or List pass
// to reuse an expensive OS snapshot (e.g. Windows process enumeration) across
// multiple Look calls.
type LookPass interface {
	LookPass() func(Target) Look
}

func (e *Engine) lookFn() func(Target) Look {
	if lp, ok := e.sys.(LookPass); ok {
		return lp.LookPass()
	}
	return e.sys.Look
}

// Why a target couldn't be opened.
const (
	WhyError   = "error"    // the system refused the start
	WhyNoStart = "no_start" // no process within a minute
	WhyEnded   = "ended"    // it ended again at once
	WhyRefused = "refused"  // a4sx refused its own start: it wouldn't have been the one that was ticked
)

var (
	ErrBusy      = errors.New("busy")
	ErrNoSession = errors.New("no_session")
	ErrNoTarget  = errors.New("no_target")
)

// Engine applies the rules. Tick is called every few seconds.
type Engine struct {
	sys   System
	now   func() time.Time
	files files

	act  sync.Mutex // one Tick or OpenNow at a time; the system calls run under it only
	pick sync.Mutex // one SetChoice at a time
	mu   sync.Mutex // the fields below, never held during a system call or while a file is written

	choice    choice
	choiceErr error
	run       *run // nil: the session isn't known yet; changed under act as well
	unsaved   bool // run has changed since it was written
	opening   *opening
	front     time.Time // since when the person is at the screen
	said      map[string]string
}

type opening struct {
	key   string
	since time.Time
	up    time.Time // first seen running
	extra bool      // "Open now"

	refused string // Target.Refused before it
}

// New reads the person's choice from a4sx's folder dir (below base, which may have to be made).
func New(dir, base string, sys System, now func() time.Time) *Engine {
	e := &Engine{sys: sys, now: now, files: files{dir: dir, base: base}, said: map[string]string{}}
	e.choice, e.choiceErr = e.files.loadChoice()
	return e
}

// begin finds out which session this is. It reports whether a4sx may work in it.
func (e *Engine) begin() bool {
	key := e.sys.SessionKey()
	if e.run != nil {
		return key == e.run.Session
	}
	if key == "" {
		return false
	}
	r, err := e.files.loadRun()
	if err != nil || r.Session != key { // the first start in this session, or a file that a hard stop damaged
		r = run{Session: key, SignIn: e.sys.StartedBySignIn(), Targets: r.carry(e.now())}
		e.mu.Lock()
		if e.choice.On {
			r.Cells = slices.Clone(e.choice.Cells)
		}
		e.mu.Unlock()
		_ = e.files.saveRun(r) // a try that can't be written down isn't made
	}
	e.mu.Lock()
	e.run = &r
	e.mu.Unlock()
	return true
}

// Tick looks once and opens at most one thing.
func (e *Engine) Tick() {
	e.act.Lock()
	defer e.act.Unlock()
	if !e.begin() {
		return
	}
	defer e.save()
	away := e.sys.Away()
	e.mu.Lock()
	now := e.now()
	if away {
		e.front = time.Time{}
	} else if e.front.IsZero() {
		e.front = now
	}
	front, cells := e.front, e.wanted()
	busy := e.opening
	e.mu.Unlock()
	if len(cells) == 0 {
		if busy != nil {
			e.watch(busy)
		}
		return
	}
	lookAt := e.lookFn()
	var next *Target
	followed := false
	for _, t := range e.sys.Targets(cells) {
		t, look := e.lookWith(lookAt, t)
		e.observe(t, look)
		followed = followed || busy != nil && busy.key == t.Key
		if next == nil && !away && look.State == Missing && !t.Stopped && e.heldFor(t) == "" && e.due(t, front) {
			next = &t
		}
	}
	if busy != nil && !followed { // "Open now" for a cell without a tick, or its tick was taken away meanwhile
		e.watch(busy)
	}
	if next != nil {
		_ = e.try(*next, false)
	}
}

// wanted are the cells to bring back in this session: ticked when it began, and still.
func (e *Engine) wanted() []string {
	if e.run == nil || !e.run.SignIn || !e.choice.On || e.choiceErr != nil {
		return nil
	}
	var out []string
	for _, c := range e.run.Cells {
		if slices.Contains(e.choice.Cells, c) {
			out = append(out, c)
		}
	}
	return out
}

// heldFor is why a4sx leaves t to the person; "": it may open it.
func (e *Engine) heldFor(t Target) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.held(t)
}

func (e *Engine) held(t Target) string {
	if t.Held != "" {
		return t.Held
	}
	ticked, same, since := false, false, int64(0)
	for _, c := range t.Cells {
		if slices.Contains(e.choice.Cells, c) {
			p := e.choice.Picks[c]
			ticked, same, since = true, same || p.Start == t.Start, max(since, p.At)
		}
	}
	if ticked && !same {
		return HeldChanged
	}
	if e.run != nil {
		if n := e.run.Targets[t.Key]; n != nil && n.Off != 0 && n.Off >= since {
			return HeldOften
		}
	}
	return ""
}

func (e *Engine) due(t Target, front time.Time) bool {
	wait := waitOwnStart
	if e.sys.OwnStartOff(t) {
		wait = waitOwnStartOff
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if e.opening != nil || front.IsZero() || now.Sub(front) < wait {
		return false
	}
	n := e.run.of(t.Key)
	if n.Done != "" || n.Tries >= maxTries {
		return false
	}
	last := time.Unix(n.Last, 0)
	if n.Tries != 0 && !last.After(now) && now.Sub(last) < pauses[n.Tries] { // after now: the clock was put back
		return false
	}
	if len(n.lately(now)) >= maxTries {
		n.Off, n.Opens, e.unsaved = now.Unix(), nil, true
		return false
	}
	return true
}

// watch follows an opening to its end that Tick doesn't look at otherwise.
func (e *Engine) watch(o *opening) {
	for _, t := range e.sys.Targets(e.cellsOf(o.key)) {
		if t.Key == o.key {
			e.observe(e.look(t))
			return
		}
	}
	e.observe(Target{Key: o.key, Refused: o.refused}, Look{})
}

// look looks at t. What is being opened and isn't there can have been refused since t was looked up: it is asked for anew.
func (e *Engine) look(t Target) (Target, Look) { return e.lookWith(e.sys.Look, t) }

// lookWith is look with one snapshot of the system for several targets (LookPass).
func (e *Engine) lookWith(lookAt func(Target) Look, t Target) (Target, Look) {
	look := lookAt(t)
	e.mu.Lock()
	opening := e.opening != nil && e.opening.key == t.Key
	e.mu.Unlock()
	if opening && look.State == Missing {
		for _, now := range e.sys.Targets(t.Cells) {
			if now.Key == t.Key {
				return now, look
			}
		}
	}
	return t, look
}

func (e *Engine) cellsOf(key string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.run.of(key).Cells)
}

// observe draws the conclusions from one look at a target.
func (e *Engine) observe(t Target, look Look) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := t.Key
	now, n := e.now(), e.run.of(key)
	o := e.opening
	if o == nil || o.key != key {
		if look.State == Running && n.Done != doneSeen {
			e.settle(key, doneSeen, "")
		}
		return
	}
	if t.Refused != "" && t.Refused != o.refused { // the next try would end the same way
		e.settle(key, doneFailed, WhyRefused)
		return
	}
	switch look.State {
	case Running:
		if o.up.IsZero() {
			o.up = now
		}
		if look.Window || now.Sub(o.up) >= staysFor {
			n.Opened = !o.extra
			e.settle(key, doneSeen, "")
		}
	case Missing:
		if !o.up.IsZero() {
			e.failed(WhyEnded)
		} else if now.Sub(o.since) >= startsWithin {
			e.failed(WhyNoStart)
		}
	case Updating:
		o.since = now
	case Unknown: // never try again what can't be seen
		if now.Sub(o.since) >= startsWithin {
			e.settle(key, doneSeen, "")
		}
	}
}

// settle ends the matter for this session.
func (e *Engine) settle(key, done, why string) {
	n := e.run.of(key)
	n.Done, n.Why = done, why
	if e.opening != nil && e.opening.key == key {
		e.opening = nil
	}
	e.unsaved = true
}

// save writes what a look has changed; what can't be written now is tried again with the next look.
func (e *Engine) save() {
	e.mu.Lock()
	r, todo := e.run.clone(), e.unsaved
	e.mu.Unlock()
	if todo && e.files.saveRun(r) == nil {
		e.mu.Lock()
		e.unsaved = false
		e.mu.Unlock()
	}
}

// failed ends the try that is under way.
func (e *Engine) failed(why string) {
	o := e.opening
	n := e.run.of(o.key)
	if n.Tries >= maxTries || o.extra {
		e.settle(o.key, doneFailed, why)
		return
	}
	n.Why, n.Last = why, e.now().Unix()
	e.opening = nil
	e.unsaved = true
}

// try opens t. extra: the person asked for it; that isn't one of the three tries.
func (e *Engine) try(t Target, extra bool) error {
	e.mu.Lock()
	before, r := *e.run.of(t.Key), e.run.clone()
	e.mu.Unlock()
	n := r.of(t.Key)
	if extra {
		n.Off, n.Opens = 0, nil
	} else {
		n.Tries++
		n.Opens = append(n.lately(e.now()), e.now().Unix())
	}
	n.Last, n.Cells = e.now().Unix(), slices.Clone(t.Cells)
	if err := e.files.saveRun(r); err != nil {
		return err
	}
	e.mu.Lock()
	e.run, e.unsaved = &r, false
	e.mu.Unlock()

	switch look := e.sys.Look(t); { // once more: it may have come by itself meanwhile
	case look.State == Running:
		e.observe(t, look)
		return nil
	case look.State != Missing && !extra:
		e.mu.Lock()
		defer e.mu.Unlock()
		*n = before
		e.unsaved = true
		return nil
	}
	e.mu.Lock()
	e.opening = &opening{key: t.Key, since: e.now(), extra: extra, refused: t.Refused}
	delete(e.said, t.Key)
	e.mu.Unlock()
	err := e.sys.Open(t)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.opening.since = e.now()
	if err != nil {
		e.said[t.Key] = err.Error()
		e.failed(WhyError)
	}
	return err
}

// OpenNow opens what brings this cell back because the person asked for it, also when it was closed, stopped, given up or
// never ticked. It is one start, and nothing follows by itself when it fails.
func (e *Engine) OpenNow(cell string) error {
	e.act.Lock()
	defer e.act.Unlock()
	if !e.begin() {
		return ErrNoSession
	}
	defer e.save()
	e.mu.Lock()
	busy := e.opening != nil
	e.mu.Unlock()
	if busy {
		return ErrBusy
	}
	for _, t := range e.sys.Targets([]string{cell}) {
		if slices.Contains(t.Cells, cell) {
			t.Asked = true
			return e.try(t, true)
		}
	}
	return ErrNoTarget
}

// Choice is what the person chose. err: the file can't be read, and until it is saved anew nothing is opened.
func (e *Engine) Choice() (on bool, cells []string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.choice.On, slices.Clone(e.choice.Cells), e.choiceErr
}

// SetChoice saves it. Taking a tick away counts at once, a new one from the next sign-in on. fresh are the cells the person
// ticked just now, each with the Target.Start that they saw; the others keep what they were ticked for.
func (e *Engine) SetChoice(on bool, cells []string, fresh map[string]string) error {
	e.pick.Lock()
	defer e.pick.Unlock()
	if _, _, err := e.Choice(); errors.Is(err, ErrNewer) {
		return ErrNewer
	}
	c := choice{On: on, Cells: goodCells(cells), Picks: map[string]pick{}}
	e.mu.Lock()
	for _, id := range c.Cells {
		if start, ok := fresh[id]; ok {
			c.Picks[id] = pick{Start: start, At: e.now().Unix()}
		} else if p, ok := e.choice.Picks[id]; ok {
			c.Picks[id] = p
		}
	}
	e.mu.Unlock()
	if err := e.files.saveChoice(c); err != nil {
		return err
	}
	e.mu.Lock()
	e.choice, e.choiceErr = c, nil
	e.mu.Unlock()
	return nil
}

// How a cell stands, for the window.
const (
	RowOpen    = "open"     // its program runs; that doesn't say that the cell is connected
	RowOpening = "opening"  //
	RowWaiting = "waiting"  // a4sx will look and open it
	RowClosed  = "closed"   // it ran in this session, and the person closed it
	RowStopped = "stopped"  // the person stopped it with a4sx
	RowHeld    = "held"     // only the person may open it; Why says why: HeldUnknown, HeldChanged, HeldAsks
	RowFailed  = "failed"   // given up; Why says why
	RowNotOpen = "not_open" // and a4sx won't open it by itself now
	RowUnknown = "unknown"
	RowCant    = "cant" // a4sx can't open this kind of cell
)

type Row struct {
	Cell   string
	Ticked bool
	State  string
	Tries  int
	Why    string // WhyError, WhyNoStart, WhyEnded, WhyRefused; with RowHeld: why it's held
	Said   string // the error of a refused start
	Start  string // what the tick was given for
	Opened bool   // a4sx opened it by itself in this session
}

// List looks at these cells now.
func (e *Engine) List(cells []string) []Row {
	e.mu.Lock()
	known := e.run != nil
	e.mu.Unlock()
	if !known { // else don't wait for a program that is just being opened
		e.act.Lock()
		known = e.begin()
		e.act.Unlock()
	}
	if len(cells) == 0 {
		return []Row{}
	}
	rows := make([]Row, len(cells))
	at := map[string]Target{}
	looks := map[string]Look{}
	lookAt := e.lookFn()
	for _, t := range e.sys.Targets(cells) {
		looks[t.Key] = lookAt(t)
		for _, c := range t.Cells {
			at[c] = t
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	wanted := e.wanted()
	for i, c := range cells {
		rows[i] = Row{Cell: c, Ticked: slices.Contains(e.choice.Cells, c), State: RowCant, Start: e.choice.Picks[c].Start}
		t, ok := at[c]
		if !ok {
			continue
		}
		var n tries
		if known {
			if have := e.run.Targets[t.Key]; have != nil {
				n = *have
			}
		}
		t.Cells = []string{c}
		held := e.held(t)
		rows[i].Tries, rows[i].Opened = n.Tries, n.Opened
		rows[i].State = e.rowState(t, held, looks[t.Key], n, known && slices.Contains(wanted, c))
		if rows[i].State == RowHeld {
			rows[i].Why = held
		} else if n.Why != "" && rows[i].State != RowOpen {
			rows[i].Why, rows[i].Said = n.Why, e.said[t.Key]
		}
	}
	return rows
}

func (e *Engine) rowState(t Target, held string, look Look, n tries, wanted bool) string {
	switch {
	case e.opening != nil && e.opening.key == t.Key:
		return RowOpening
	case look.State == Running:
		return RowOpen
	case look.State == Unknown:
		return RowUnknown
	case t.Stopped:
		return RowStopped
	case n.Done == doneSeen:
		return RowClosed
	case held != "" && n.Done == "":
		return RowHeld
	case n.Done == doneFailed || n.Tries >= maxTries:
		return RowFailed
	case wanted:
		return RowWaiting
	}
	return RowNotOpen
}
