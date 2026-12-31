package ccattach

import (
	"path/filepath"
	"strconv"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// WindowWaits: the Claude Code of the cell that row runs in a window waits for its person (a permission question, a
// dialog). It says so itself in its session record in the cell's folder; only the record of the process that runs now
// counts, and what it waits for is never read. It can go on working meanwhile (a helper of it asked). Busy or silent for
// long says nothing: that can be work.
func WindowWaits(name string, row cli.RunningCell) bool {
	if row.Attached || row.LauncherPid <= 0 || row.HarnessPid <= 0 || !cli.MeshCellNameRE.MatchString(name) {
		return false
	}
	rec := Read(filepath.Join(cli.StateA4sx(), "harness", name, "claude", "sessions", strconv.Itoa(row.HarnessPid)+".json"))
	if rec == nil || cli.GetStr(rec, "status") != "waiting" {
		return false
	}
	p := cli.Proc(row.HarnessPid)
	return p != nil && CCRecordMatches(rec, p.Start)
}
