package attachcmd

import (
	"context"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// #3342 round 3 point 5: no test here reaches the person's real a4sx or Claude Code folders.
func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir(), cli.StateA4sx(), ccattach.Root(), ccattach.UserClaudeDir())
}

// realRegisterWithClaude is the package's default, kept for TestCCPluginUsesCCPluginsRegistration; every test of
// this package runs with registerWithClaude guarded: a test that hasn't replaced it panics instead of running a
// real `claude` (which would register a test folder in the person's Claude Code, #3342 round 3).
var realRegisterWithClaude = registerWithClaude

func init() {
	sockPathMax = 4096 // the test folders are long; longstate_test.go sets the systems' limits
	registerWithClaude = func(_ context.Context, dir string, _ bool) (bool, bool, string, error) {
		panic("attachcmd test: RegisterWithClaude would run a real claude for " + dir)
	}
}

// The guard is in place: an unreplaced registration panics, never reaching `claude`.
func TestRegistrationIsGuardedInTests(t *testing.T) {
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "real claude") {
			t.Fatalf("registerWithClaude isn't guarded: %v", r)
		}
	}()
	registerWithClaude(context.Background(), t.TempDir(), false)
}
