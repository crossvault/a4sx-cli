package main

import (
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// tryOpenCellEnv switches on the button "Open" of a cell that is closed. Off until it was tried once for real on Windows
// and on a Mac. It doesn't need "Open again after a restart", and saves nothing.
const tryOpenCellEnv = "A4SX_TRY_OPEN_CELL"

// openCellPause: so long after a click the cell has no button again, as its program may need a moment to be seen.
const openCellPause = 20 * time.Second

// cellOpener is what a system does for the button. nil: it has no part of its own yet.
type cellOpener interface {
	OpensPrograms(kind string) bool
	OpensTerminals() bool
	OpenProgram(kind string) error
	// OpenInTerminal runs the app's own a4sx with args in a new terminal window in the folder dir.
	OpenInTerminal(dir string, args []string) error
}

// openCells is nil while the switch is off.
type openCells struct {
	sys  cellOpener
	now  func() time.Time
	mu   sync.Mutex // one click at a time
	at   map[string]time.Time
	atMu sync.Mutex
}

func newOpenCells(sys cellOpener) *openCells {
	if sys == nil {
		return nil
	}
	return &openCells{sys: sys, now: time.Now, at: map[string]time.Time{}}
}

// mark says which of these cells have the button: closed ones that a4sx can bring back whole. For a terminal cell that is
// the very command that stands in the window. A chat in Claude Code, and one the person stopped, need more than that.
func (o *openCells) mark(rows []CellBack) {
	if o == nil {
		return
	}
	terminals := o.sys.OpensTerminals()
	for i := range rows {
		b := &rows[i]
		if b.State != chatClosed || o.justOpened(b.Cell) {
			continue
		}
		switch b.Kind {
		case backTerminal:
			b.CanOpen = terminals && b.Folder != "" // the folder is there, and Claude Code ran in it last
		case backProgram:
			b.CanOpen = !b.Stopped && o.sys.OpensPrograms(b.App)
		}
	}
}

func (o *openCells) justOpened(id string) bool {
	o.atMu.Lock()
	defer o.atMu.Unlock()
	at, ok := o.at[id]
	since := o.now().Sub(at)
	return ok && since >= 0 && since < openCellPause
}

func (o *openCells) opened(id string) {
	o.atMu.Lock()
	defer o.atMu.Unlock()
	o.at[id] = o.now()
}

// open makes the one start that the person asked for.
func (o *openCells) open(b CellBack) error {
	o.opened(b.Cell) // also when it fails: a second click at once would do the same
	if b.Kind == backProgram {
		return o.sys.OpenProgram(b.App)
	}
	cs := againCells([]string{b.Cell})
	if len(cs) != 1 || cs[0].Program != "" || !cs[0].Claude {
		return errAgainGone
	}
	c := cs[0]
	return o.sys.OpenInTerminal(c.Folder, launch.OpenByClickArgs(c.Name, c.MeshID, c.localLogin()))
}

// localLogin: the last start used the person's own sign-in.
func (c againCell) localLogin() bool {
	return c.Last != nil && c.Last.LocalLogin() || c.Partly != nil && c.Partly.LocalLogin()
}

const (
	openCellOlder = "older"      // the a4sx on this computer is too old
	openCellNot   = "not_opened" // Error is a code: the page says what it means (againSaid in assets/app.js)
)

// OpenCell opens a closed cell because the person clicked "Open". It looks again first: what the window shows can be some
// seconds old.
func (u *UI) OpenCell(id string) status.ActionResult {
	res := status.ActionResult{Action: "open", Status: backNotNow}
	if u.clicks == nil || !u.clicks.mu.TryLock() {
		return res
	}
	defer u.clicks.mu.Unlock()
	rows := u.CellsBack()
	i := slices.IndexFunc(rows, func(b CellBack) bool { return b.Cell == id && b.CanOpen })
	if i < 0 {
		return res
	}
	res.Cell = rows[i].Name
	switch err := u.clicks.open(rows[i]); {
	case errors.Is(err, errAgainOlder):
		res.Status = openCellOlder
	case err != nil:
		res.Status, res.Error = openCellNot, status.SanitizeOutputWithLimit(err.Error(), 256)
	default:
		res.OK, res.Status = true, status.ActionStatusOK
	}
	return res
}
