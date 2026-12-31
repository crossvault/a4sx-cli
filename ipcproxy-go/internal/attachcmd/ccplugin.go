package attachcmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// CCPlugin is the Plugin of M2a's ccplugin (#3342): Ensure writes or refreshes the plugin's files with
// ccplugin.InstallClaudeCode (idempotent: AlreadyInstalled when nothing changed), then registers the marketplace with
// Claude Code through ccplugin.RegisterWithClaude, as Python's _cell_attach_plugin does through
// _cc_plugin_install_run. A failure never blocks the attach: its line (the path refusal, P-NO-CLAUDE,
// P-CLAUDE-FAILED) goes into the answer's `say`. Status says "installed" once the files are written in this run.
//
// The registration is bounded by the budget Ensure is given (ccplugin.CellAttachPluginBudget, Python's 15 s;
// RegisterWithClaudeCtx kills claude's process tree when it runs out), and the marketplace is updated first when
// the install rewrote a stale plugin (InstallResult.Reinstalled). Not yet like Python: it runs on every attach
// (`claude` answers "already"), as ccplugin doesn't export its install record's "registered" (Python skips then),
// and that record isn't written here (`a4sx plugin install claude-code` writes it).
type CCPlugin struct{}

var ccInstalled, ccReinstalled bool

// installClaudeCode and registerWithClaude are ccplugin's (tests replace them: no test may reach a real `claude`).
var (
	installClaudeCode  = ccplugin.InstallClaudeCode
	registerWithClaude = ccplugin.RegisterWithClaudeCtxErr
	// exitFn ends the process (tests replace it)
	exitFn = os.Exit
)

// Ensure installs or refreshes the plugin and registers it within budget (0: CellAttachPluginBudget); its failure
// line, or "".
func (CCPlugin) Ensure(budget time.Duration) string {
	ccInstalled, ccReinstalled = false, false
	if budget <= 0 {
		budget = ccplugin.CellAttachPluginBudget
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	res, err := installClaudeCode(ccplugin.InstallOptions{})
	if err != nil {
		var pre *ccplugin.PathRefusedError
		if errors.As(err, &pre) {
			return pre.Error()
		}
		return cli.Clean(err.Error(), 300)
	}
	ccInstalled = true
	shown := res.MarketplaceDir
	if runtime.GOOS == "windows" {
		shown = strings.ReplaceAll(shown, `\`, "/")
	}
	ok, reinstalled, why, err := registerWithClaude(ctx, res.MarketplaceDir, res.Reinstalled)
	if errors.Is(err, ccplugin.ErrRegisterInterrupted) {
		// Ctrl-C (or SIGTERM) while `claude` registers: as Python's uncaught KeyboardInterrupt, a blank line and 130.
		// Checked FIRST: an interrupt comes with an empty detail, which below would read as "no claude"
		fmt.Fprintln(os.Stderr)
		exitFn(130)
		return ""
	}
	ccReinstalled = reinstalled
	switch {
	case ok:
		return ""
	case why == "":
		return cli.Format(ccplugin.TextPluginNoClaude, "dir", shown)
	default:
		return cli.Format(ccplugin.TextPluginClaudeFailed, "dir", shown, "why", why)
	}
}

// Status is "installed" after a successful Ensure, else "not_installed".
func (CCPlugin) Status() string {
	if ccInstalled {
		return "installed"
	}
	return "not_installed"
}

// Reinstalled says whether the last Ensure updated a stale marketplace with Claude Code first.
func (CCPlugin) Reinstalled() bool { return ccReinstalled }

// WatchCommand is this binary's watch command.
func (CCPlugin) WatchCommand() (string, bool) { return WatchCommand() }
