package openagain

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Two small private files in a4sx's folder, written by the app only. They hold ids, numbers and, for each ticked cell, the
// way of starting it that the person saw at the tick. A cell without a sandbox can change them, as it can change anything
// of this person; the window says so before the tick.
const (
	choiceFile = "open-again.json"
	runFile    = "open-again-run.json"
	version    = 1
	maxCells   = 200

	doneSeen   = "seen"
	doneFailed = "failed"
)

// ErrNewer: a newer a4sx wrote the choice; this one leaves it alone and opens nothing.
var ErrNewer = errors.New("newer")

type choice struct {
	V     int      `json:"v"`
	On    bool     `json:"on"`
	Cells []string `json:"cells"`
	// Picks: what a tick was given for, and when.
	Picks map[string]pick `json:"picks,omitempty"`
}

type pick struct {
	Start string `json:"start,omitempty"` // Target.Start at the tick
	At    int64  `json:"at"`
}

// run is what happened in one sign-in session.
type run struct {
	V       int               `json:"v"`
	Session string            `json:"session"`
	SignIn  bool              `json:"sign_in"` // a4sx was started by the sign-in
	Cells   []string          `json:"cells"`   // ticked when the session began
	Targets map[string]*tries `json:"targets"`
}

type tries struct {
	Tries int      `json:"tries"`
	Last  int64    `json:"last,omitempty"` // when the last try began or failed
	Done  string   `json:"done,omitempty"`
	Why   string   `json:"why,omitempty"`
	Cells []string `json:"cells,omitempty"`

	Opened bool    `json:"opened,omitempty"` // a4sx opened it by itself in this session, and it ran
	Opens  []int64 `json:"opens,omitempty"`  // when a4sx opened it by itself lately; these two outlast the session
	Off    int64   `json:"off,omitempty"`    // since when a4sx leaves it closed because it was opened too often
}

// lately are the openings that still count at now.
func (n *tries) lately(now time.Time) []int64 {
	var out []int64
	for _, at := range n.Opens {
		if ago := now.Sub(time.Unix(at, 0)); ago >= 0 && ago < oftenIn {
			out = append(out, at)
		}
	}
	return out
}

// carry is what a new session still has to know of the last one.
func (r *run) carry(now time.Time) map[string]*tries {
	out := map[string]*tries{}
	for k, n := range r.Targets {
		if opens := n.lately(now); n.Off != 0 || opens != nil {
			out[k] = &tries{Cells: n.Cells, Opens: opens, Off: n.Off}
		}
	}
	return out
}

func (r *run) of(key string) *tries {
	if r.Targets == nil {
		r.Targets = map[string]*tries{}
	}
	if r.Targets[key] == nil {
		r.Targets[key] = &tries{}
	}
	return r.Targets[key]
}

// clone is a copy that shares nothing.
func (r *run) clone() run {
	c := *r
	c.Cells, c.Targets = slices.Clone(r.Cells), make(map[string]*tries, len(r.Targets))
	for k, n := range r.Targets {
		t := *n
		t.Cells, t.Opens = slices.Clone(n.Cells), slices.Clone(n.Opens)
		c.Targets[k] = &t
	}
	return c
}

type files struct {
	dir, base string
	write     func(path string, data []byte) error // nil uses cli.WritePrivate
}

func (f files) loadChoice() (choice, error) {
	var c choice
	err := f.load(choiceFile, &c)
	if errors.Is(err, os.ErrNotExist) {
		return choice{}, nil
	}
	if err == nil && c.V > version {
		err = ErrNewer
	}
	if err == nil && c.V != version {
		err = errors.New("not ours")
	}
	if err != nil {
		return choice{}, err
	}
	c.Cells = goodCells(c.Cells)
	if c.Picks == nil {
		c.Picks = map[string]pick{}
	}
	return c, nil
}

func (f files) loadRun() (run, error) {
	var r run
	if err := f.load(runFile, &r); err != nil {
		return run{}, err
	}
	if r.V != version || r.Session == "" {
		return run{}, errors.New("not ours")
	}
	for k, n := range r.Targets {
		if n == nil || n.Tries < 0 {
			delete(r.Targets, k)
		}
	}
	r.Cells = goodCells(r.Cells)
	return r, nil
}

func (f files) saveChoice(c choice) error { c.V = version; return f.save(choiceFile, c) }
func (f files) saveRun(r run) error       { r.V = version; return f.save(runFile, r) }

func (f files) load(name string, into any) error {
	raw, err := cli.ReadSmall(filepath.Join(f.dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), into)
}

func (f files) save(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := cli.EnsurePrivateDir(f.dir, f.base); err != nil {
		return err
	}
	write := f.write
	if write == nil {
		write = cli.WritePrivate
	}
	return write(filepath.Join(f.dir, name), append(b, '\n'))
}

// goodCells keeps what looks like a cell's id, each once.
func goodCells(in []string) []string {
	out := []string{}
	for _, c := range in {
		if len(out) < maxCells && cli.MeshInsIDRE.MatchString(c) && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}
