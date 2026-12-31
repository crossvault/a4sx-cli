package logincmd

import (
	"os"
	"os/exec"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// TestMain isolates the tests and refuses every real process start (a browser, osascript, qrencode): a test that
// doesn't stub one fails loudly instead of opening a page on the person's desktop (#3379 review 5).
func TestMain(m *testing.M) {
	refuse := func(what string) { panic("logincmd test: a real " + what + " would start; stub it") }
	startCmd = func(c *exec.Cmd) error { refuse(c.Path); return nil }
	runStdin = func(exe, _ string, _ []string) bool { refuse(exe); return false }
	runWait = func(argv, _ []string) bool { refuse(argv[0]); return false }
	shellOpen = func(string) bool { refuse("ShellExecute"); return false }
	qrOutput = func(c *exec.Cmd) ([]byte, error) { refuse(c.Path); return nil, nil }
	wslpathOutput = func(c *exec.Cmd) ([]byte, error) { refuse(c.Path); return nil, nil }
	noRegistry() // no test reads the person's real default browser
	os.Exit(testiso.Main(m))
}

// #3342 round 3 point 5: no test here reaches the person's real a4sx or Claude Code folders (isolate narrows it
// per test on top).
func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), cli.CfgDir())
}
