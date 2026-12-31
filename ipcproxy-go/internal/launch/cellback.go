package launch

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// What the desktop app asks to say how a cell comes back.

// FolderThere reports whether the folder p is there now. One that doesn't answer (a drive that is away) isn't.
func FolderThere(p string) bool {
	return filepath.IsAbs(p) && lookBounded(func() bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() })
}

// ChatThere reports whether `claude --resume sid`, typed in the folder cwd, finds that conversation: it looks only among
// those of this folder, in the person's own Claude Code folder.
func ChatThere(sid, cwd string) bool {
	if !cellSIDRE.MatchString(sid) || !filepath.IsAbs(cwd) {
		return false
	}
	p := filepath.Join(evalSymlinksBestEffort(UserClaudeDir()), "projects", projectNonAlnum.ReplaceAllString(cwd, "-"), sid+".jsonl")
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// RanClaudeLast reports whether it's known that the last program started in this cell is Claude Code. Every start writes the
// program into the cell's entry, in Python and in Go; without it, an older a4sx was the last, and only a start of Go's proves it.
func RanClaudeLast(name, meshID, instanceID string) bool {
	if cells, _ := readLastSessions(name); instanceID != "" && cells[instanceID].Program != "" {
		return cells[instanceID].Program == programClaude
	}
	return ThisLaunchWasLast(name, meshID)
}

// ThisLaunchWasLast reports whether it's known that Go's launch made the last start of this cell, so that LastStart is about
// that one: the Python a4sx starts Claude Code and other programs too, and leaves this record as it is. Both write the
// cell's snapshot at every start, each in its own form: one in this launch's form, with the number of the started program,
// means that nothing was started after it.
func ThisLaunchWasLast(name, meshID string) bool {
	if !cli.MeshCellNameRE.MatchString(name) {
		return false
	}
	raw, err := cli.ReadRegularNoFollow(filepath.Join(cli.StateA4sx(), "harness", name, "claude", DiagFile), 1<<20)
	var doc struct {
		DiagnoseSnapshot
		At     json.RawMessage `json:"at"` // only the Python a4sx writes these two
		Launch json.RawMessage `json:"launch"`
	}
	return err == nil && json.Unmarshal([]byte(raw), &doc) == nil && doc.At == nil && doc.Launch == nil &&
		doc.Cell == name && doc.MeshID == meshID && doc.HarnessPID > 0 && doc.Updated != ""
}

// OpenByClickArgs are the arguments for a click on "Open": the command that the app shows for this cell, and at its end the
// window waits, so that the last words can be read. Neither names a mode or other options of the last start, as the person
// wouldn't see them before the click.
func OpenByClickArgs(name, meshID string, localLogin bool) []string {
	args := append(OpenArgs(name, meshID), holdWindowFlag)
	if localLogin {
		args = append(args, localLoginFlag)
	}
	return args
}

// CellWhere is what --mesh takes for this mesh; "" is a cell without one.
func CellWhere(meshID string) string { return cellWhere(meshID) }
