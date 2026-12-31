package launch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// folderNotesFile, in the cell's own state, names the folders the person was told about already (sayOwnFolders).
const (
	folderNotesFile = "cell-folder-notes.json"
	folderNotesMax  = 64
)

// folderNotes are one cell's: a later cell of the same name has another instance id and starts with none.
type folderNotes struct {
	V       int               `json:"v"`
	Cell    string            `json:"cell"`
	Folders map[string]string `json:"folders"` // the folder -> whose files it held when the person was told
}

// whose says whose own folders are meant.
type whose struct{ a4sx, claude bool }

func (w whose) any() bool { return w.a4sx || w.claude }

func (w whose) text() string {
	switch {
	case w.a4sx && w.claude:
		return TextWhoseBoth
	case w.a4sx:
		return TextWhoseA4sx
	case w.claude:
		return TextWhoseClaude
	}
	return ""
}

// ownFoldersAt says of which own folders dir is one or lies inside one (in), and which it is, lies inside or holds (all).
func ownFoldersAt(dir string) (in, all whose) {
	dir = resolvedFolder(dir)
	look := func(top string) (inside, holds bool) {
		top = resolvedFolder(top)
		return atOrUnder(dir, top), atOrUnder(top, dir)
	}
	stateIn, stateHeld := look(cli.StateA4sx())
	cfgIn, cfgHeld := look(cli.CfgDir())
	claudeIn, claudeHeld := look(UserClaudeDir())
	in = whose{a4sx: stateIn || cfgIn, claude: claudeIn}
	return in, whose{a4sx: in.a4sx || stateHeld || cfgHeld, claude: claudeIn || claudeHeld}
}

// atOrUnder reports whether p is top or lies below it; both are resolved. The names are compared, and the folders
// themselves too: one folder can have two names (a drive made with subst, a disk that ignores upper and lower case).
func atOrUnder(p, top string) bool {
	t, terr := os.Stat(top)
	for {
		if samePath(p, top) {
			return true
		}
		if fi, err := os.Stat(p); err == nil && terr == nil && os.SameFile(fi, t) {
			return true
		}
		up := filepath.Dir(p)
		if up == p {
			return false
		}
		p = up
	}
}

// sayOwnFolders tells the person, before the agent runs, that cwd is, lies in or holds a4sx's or Claude Code's own
// folders. For a folder that only holds them (the home folder) once per cell and folder; when the note about that
// can't be read or written, the person is told again. It never stops the start.
func sayOwnFolders(w io.Writer, cell *cli.Cell, cwd string) {
	in, all := ownFoldersAt(cwd)
	if !all.any() {
		return
	}
	path, key := filepath.Join(AgentStateDir(cell.Name), folderNotesFile), normCase(resolvedFolder(cwd))
	var notes folderNotes
	if !in.any() {
		notes = readFolderNotes(path, cell.InstanceID)
		if notes.Folders[key] == all.text() {
			return
		}
	}
	text := map[whose]string{{a4sx: true}: TextFolderHoldsA4sxFmt, {claude: true}: TextFolderHoldsClaudeFmt, {a4sx: true, claude: true}: TextFolderHoldsBothFmt}[all]
	if _, err := fmt.Fprintf(w, "%s: %s\n", cli.Prog, cli.Format(text, "folder", shownFolder(cwd), "example", projectFolderExample(cell.Name))); err != nil || in.any() {
		return
	}
	if len(notes.Folders) >= folderNotesMax {
		notes.Folders = map[string]string{}
	}
	notes.Folders[key] = all.text()
	data, _ := json.MarshalIndent(notes, "", "  ")
	_ = cli.WritePrivate(path, append(data, '\n'))
}

func readFolderNotes(path, instanceID string) folderNotes {
	var n folderNotes
	raw, err := cli.ReadRegularNoFollow(path, 1<<20)
	if err != nil || json.Unmarshal([]byte(raw), &n) != nil || n.V != 1 || n.Cell != instanceID || n.Folders == nil {
		return folderNotes{V: 1, Cell: instanceID, Folders: map[string]string{}}
	}
	return n
}

// projectFolderExample is the commands that make a project folder and enter it (PowerShell on Windows).
func projectFolderExample(name string) string {
	return cli.Format(map[bool]string{true: TextProjectFolderWinFmt, false: TextProjectFolderFmt}[cli.Win()], "name", name)
}
