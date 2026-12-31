package cdplugin

import (
	"fmt"
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	stopClaudeDesktopProxyFunc = func(attachDir, iid string) {
		panic(fmt.Sprintf("cdplugin test guard: real stopClaudeDesktopProxyFunc(%q, %q) blocked; stub it", attachDir, iid))
	}
	os.Exit(testiso.Main(m))
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome())
}
