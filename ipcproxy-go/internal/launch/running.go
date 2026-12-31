package launch

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Running reports whether a launch of this agent holds its lock now, in any island. known is false when a lock can't be
// looked at. It writes nothing; the moment it holds a free lock itself is shorter than a starting launch waits for it.
func Running(name string) (running, known bool) {
	if !cli.MeshCellNameRE.MatchString(name) {
		return false, false
	}
	dir := AgentStateDir(name)
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return false, true
	}
	if err != nil {
		return false, false
	}
	known = true
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "launch-") || !strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		f, err := pf.OpenNoFollow(filepath.Join(dir, e.Name()), os.O_RDWR, 0)
		if err != nil {
			known = false
			continue
		}
		held := pf.LockNB(f.Fd()) != nil
		_ = f.Close() // gives the lock back
		if held {
			return true, true
		}
	}
	return false, known
}
