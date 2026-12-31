package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// CellLastStartFile says how a cell was started last (internal/launch writes it, readable by the person alone). It goes
// away with its cell and with a4sx.
const CellLastStartFile = "cell-last-start.json"

// ForgetLastStart takes the entry of this cell out of the file of its name, and the file with the last one. A file that
// can't be read whole goes as well: nobody can say whose folder stands in it, and the next start writes it anew.
func ForgetLastStart(stateHome, name, instanceID string) error {
	dir, ok := agentState(stateHome, name)
	if !ok {
		return nil
	}
	path := filepath.Join(dir, CellLastStartFile)
	raw, err := ReadRegularNoFollow(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var doc struct {
		V     int                        `json:"v"`
		Cells map[string]json.RawMessage `json:"cells"`
	}
	if err == nil && json.Unmarshal([]byte(raw), &doc) == nil && doc.V == 1 {
		if _, there := doc.Cells[instanceID]; !there && len(doc.Cells) > 0 {
			return nil
		}
		if delete(doc.Cells, instanceID); len(doc.Cells) > 0 {
			data, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return err
			}
			return WritePrivate(path, append(data, '\n'))
		}
	}
	return removeIfThere(path)
}

// ForgetAllLastStarts removes these files of all cells.
func ForgetAllLastStarts(stateHome string) error {
	agents, err := os.ReadDir(filepath.Join(stateHome, BrandSlug, "agents"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, a := range agents {
		if dir, ok := agentState(stateHome, a.Name()); ok {
			err = errors.Join(err, removeIfThere(filepath.Join(dir, CellLastStartFile)))
		}
	}
	return err
}

// agentState is the state folder of a cell's name; not ok when it isn't there, or when a link leads elsewhere.
func agentState(stateHome, name string) (string, bool) {
	if stateHome == "" || name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return "", false
	}
	dir := filepath.Join(stateHome, BrandSlug)
	for _, part := range []string{"", "agents", name, "state"} {
		dir = filepath.Join(dir, part)
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
			return "", false
		}
	}
	return dir, true
}

// removeIfThere removes a file or a link, never what a link leads to.
func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
