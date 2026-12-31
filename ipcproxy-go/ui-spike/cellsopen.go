package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Which cells are open is written down, so that the window can say after the next sign-in which of them aren't any more.
// It opens nothing, and doesn't belong to "Open again after a restart".

const (
	cellsOpenFile    = "open-cells.json"
	cellsOpenVersion = 1
	cellsOpenEvery   = 10 * time.Second
)

// cellsOpenDoc is the whole file: ids of cells and the number of a sign-in, only as it is now.
type cellsOpenDoc struct {
	V       int      `json:"v"`
	Session string   `json:"session"`
	Open    []string `json:"open"`             // open now
	Before  []string `json:"before,omitempty"` // open before this sign-in and not since; empty once the person closed the line
}

// cellsOpen keeps that file. nil on a system where a4sx can't tell one sign-in from another, or a sign-out from the person's
// own quit of the app: the line could be wrong there.
type cellsOpen struct {
	dir, base string
	session   func() string // names this sign-in; "": not known
	ending    func() bool   // the person is being signed out: programs close now without the person closing them

	mu    sync.Mutex
	begun string // the session of doc; "" before the first look
	off   bool   // the person has quit the app
	doc   cellsOpenDoc
	saved string
}

func newCellsOpen(session func() string, ending func() bool) *cellsOpen {
	return &cellsOpen{dir: cli.StateA4sx(), base: cli.StateHome(), session: session, ending: ending}
}

// see takes in how the cells are now, and marks those that were open before the sign-in and are closed.
func (n *cellsOpen) see(rows []CellBack) {
	if n == nil {
		return
	}
	key := n.session()
	n.mu.Lock()
	defer n.mu.Unlock()
	if key == "" || n.off || !n.begin(key) || n.ending() { // ending is asked after the rows were looked up
		return
	}
	open, before := []string{}, []string{}
	for i := range rows {
		b := &rows[i]
		switch {
		case b.Stopped: // the person didn't want it any more
		case b.State == chatOpen:
			open = append(open, b.Cell)
		case slices.Contains(n.doc.Before, b.Cell):
			before = append(before, b.Cell)
			b.Before = b.State == chatClosed
		}
	}
	n.doc.Open, n.doc.Before = open, before // a cell that isn't stored here any more is in neither
	n.save()
}

// begin reads the file at the first look. It reports whether this is still the session that was found then.
func (n *cellsOpen) begin(key string) bool {
	if n.begun != "" {
		return key == n.begun
	}
	var doc cellsOpenDoc
	raw, err := cli.ReadSmall(filepath.Join(n.dir, cellsOpenFile))
	if err == nil {
		err = json.Unmarshal([]byte(raw), &doc)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false // perhaps at the next look
	}
	if doc.V > cellsOpenVersion { // a newer a4sx's file stays as it is
		return false
	}
	if err != nil || doc.V != cellsOpenVersion {
		doc = cellsOpenDoc{}
	}
	if n.saved = raw; doc.Session != key {
		doc = cellsOpenDoc{Before: doc.Open}
	}
	doc.V, doc.Session = cellsOpenVersion, key
	n.begun, n.doc = key, doc
	return true
}

// save writes the file when something in it is new. What couldn't be written is tried again at the next look.
func (n *cellsOpen) save() {
	b, err := json.Marshal(n.doc)
	text := string(b) + "\n"
	if err != nil || text == n.saved || cli.EnsurePrivateDir(n.dir, n.base) != nil {
		return
	}
	if cli.WritePrivate(filepath.Join(n.dir, cellsOpenFile), []byte(text)) == nil {
		n.saved = text
	}
}

// closeLine: the person doesn't want to see the line until the next sign-in.
func (n *cellsOpen) closeLine() {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.begun != "" && !n.off {
		n.doc.Before = nil
		n.save()
	}
}

// quit: the person ends the app. From now on it doesn't see which cells they close, so none counts as open.
func (n *cellsOpen) quit() {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.begun != "" && !n.off {
		n.doc.Open = []string{}
		n.save()
	}
	n.off = true
}

// CloseCellsBefore closes the line about the cells that were open before the last sign-in.
func (u *UI) CloseCellsBefore() { u.open.closeLine() }

// watchCells looks every few seconds from now on, also while no window is there.
func (u *UI) watchCells() {
	if u.open == nil {
		return
	}
	go func() {
		for u.CellsBack(); ; u.CellsBack() {
			time.Sleep(cellsOpenEvery)
		}
	}()
}
