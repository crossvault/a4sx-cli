package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

// TestE4SubHelpPluginMatchesCommandHelp verifies cli.SubHelpPlugin stays in sync with mcpplugin.TextPluginCommandHelp
// (all 8 harnesses and the status subcommand).
func TestE4SubHelpPluginMatchesCommandHelp(t *testing.T) {
	if cli.SubHelpPlugin != mcpplugin.TextPluginCommandHelp {
		t.Fatalf("cli.SubHelpPlugin drifted from mcpplugin.TextPluginCommandHelp:\ngot:\n%s\nwant:\n%s",
			cli.SubHelpPlugin, mcpplugin.TextPluginCommandHelp)
	}
}

// TestE4SubHelpAgyPluginIncludesStatus verifies `a4sx agy-plugin --help` lists status alongside hook, mcp, and attach.
func TestE4SubHelpAgyPluginIncludesStatus(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"agy-plugin", "--help"}); rc != 0 || errb.Len() != 0 {
		t.Fatalf("agy-plugin --help: rc=%d err=%q", rc, errb.String())
	}
	for _, want := range []string{"hook", "mcp", "attach", "status"} {
		if !strings.Contains(out.String(), "  "+want+" ") {
			t.Errorf("agy-plugin --help missing %q:\n%s", want, out.String())
		}
	}
}

// TestE4InstallPluginMessagesGiveNextSteps verifies InstallTextPluginUnsupported and InstallTextPluginNotRegistered
// tell the user what to do next.
func TestE4InstallPluginMessagesGiveNextSteps(t *testing.T) {
	unsup := cli.Format(cli.InstallTextPluginUnsupported, "prog", cli.Prog, "plugin", "antigravity")
	if !strings.Contains(unsup, "a4sx plugin install antigravity") {
		t.Errorf("InstallTextPluginUnsupported missing next step: %q", unsup)
	}
	if !strings.Contains(unsup, "Nothing was written.") {
		t.Errorf("InstallTextPluginUnsupported missing safety guarantee: %q", unsup)
	}

	notReg := cli.Format(cli.InstallTextPluginNotRegistered, "prog", cli.Prog)
	if !strings.Contains(notReg, "a4sx plugin install claude-code") {
		t.Errorf("InstallTextPluginNotRegistered missing next step: %q", notReg)
	}
}

// TestE4CCPluginTextsListAllEightHarnesses verifies TextPluginHelp and TextPluginUnknownHarness list all 8 harnesses
// and TextPluginUnknownHarness does not falsely say "not installed" when used by uninstall.
func TestE4CCPluginTextsListAllEightHarnesses(t *testing.T) {
	harnesses := []string{
		"claude-code", "antigravity", "claude-desktop",
		"codex", "cursor", "opencode", "grok", "chatgpt",
	}
	for _, h := range harnesses {
		if !strings.Contains(ccplugin.TextPluginHelp, h) {
			t.Errorf("ccplugin.TextPluginHelp missing harness %q: %q", h, ccplugin.TextPluginHelp)
		}
		if !strings.Contains(ccplugin.TextPluginUnknownHarness, h) {
			t.Errorf("ccplugin.TextPluginUnknownHarness missing harness %q: %q", h, ccplugin.TextPluginUnknownHarness)
		}
	}
	if strings.Contains(ccplugin.TextPluginUnknownHarness, "not installed:") {
		t.Errorf("ccplugin.TextPluginUnknownHarness still says 'not installed:' (misleading on uninstall): %q", ccplugin.TextPluginUnknownHarness)
	}
	if !strings.Contains(ccplugin.TextPluginUnknownHarness, "plugin --help") {
		t.Errorf("ccplugin.TextPluginUnknownHarness missing --help hint: %q", ccplugin.TextPluginUnknownHarness)
	}
}
