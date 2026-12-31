package cellcmd

import (
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) { os.Exit(testiso.Main(m)) }

// #3342 round 3 point 5: no test here reaches the person's real a4sx or Claude Code folders.
func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir(), ccattach.Root(), ccattach.UserClaudeDir())
}
