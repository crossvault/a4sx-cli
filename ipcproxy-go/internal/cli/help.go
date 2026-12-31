package cli

import (
	"runtime"
	"strings"
)

const (
	pyPluginHelpLine = "    plugin                install the a4sx plugin for a harness (claude-code): hooks, a message monitor and the a4sx_mesh tools, built from this signed a4sx\n"
	goPluginHelpLine = "    plugin                install, uninstall, or inspect the a4sx plugin for a harness (claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, chatgpt)\n"

	pyHostHelpLine = "    host                  (experimental/internal, outside 1.x SemVer) settings of this host for a4sx: a time-limited test pass for unattended test runs\n"
	goHostHelpAdd  = "    orchestrate           run the background host orchestrator (internal, outside 1.x SemVer)\n" +
		"    host-status           show read-only status of the background host orchestrator (internal, outside 1.x SemVer)\n"

	goBugreportHelpAdd = "    bugreport             build a privacy-verified, redacted support bundle (preview or zip)\n"

	pyUpdateHelpLine    = "    update                self-update: re-pull the a4sx CLI from the server\n"
	goInstallHelpLine   = "    install               install this a4sx binary for your user account (or turn autostart off with --no-autostart)\n"
	goUpdateHelpLine    = "    update                update this a4sx binary from a signed release\n"
	goUpdateHelpLineWin = "    update                on Windows, update through the desktop app (Settings \u2192 Host & Updates \u2192 Check for updates)\n"

	subHelpUpdateSummary    = "Update this a4sx binary from a signed release."
	subHelpUpdateSummaryWin = "On Windows, update through the desktop app (Settings \u2192 Host & Updates \u2192 Check for updates)."
)

// HelpTextForGo returns the top-level `a4sx --help` text for this native Go CLI build.
// It starts from cli.HelpText (generated verbatim from cli/amdx.py so gen_cli_texts.py
// stays in sync) and updates the lines that differ in the Go build:
//   - lists all supported `plugin` harness targets
//   - adds Go-registered `install`, `orchestrate`, and `host-status`
//   - describes `update` accurately for goos (on Windows native, desktop app updates apply)
func HelpTextForGo(goos string) string {
	out := HelpText
	out = strings.Replace(out, pyPluginHelpLine, goPluginHelpLine, 1)
	out = strings.Replace(out, pyHostHelpLine, pyHostHelpLine+goHostHelpAdd, 1)
	updateLine := goUpdateHelpLine
	if goos == "windows" {
		updateLine = goUpdateHelpLineWin
		out = strings.Replace(out, PyCompletionHelpLine, GoCompletionHelpLineWin, 1)
	}
	out = strings.Replace(out, pyUpdateHelpLine, goBugreportHelpAdd+goInstallHelpLine+updateLine, 1)
	return out
}

// GoHelpText returns HelpTextForGo(runtime.GOOS).
func GoHelpText() string {
	return HelpTextForGo(runtime.GOOS)
}

// SubHelpUpdateForGo returns `a4sx update --help` for goos.
// On Windows it replaces the signed-release summary line with desktop-app
// update guidance; on other OSes it returns the generated SubHelpUpdate verbatim.
func SubHelpUpdateForGo(goos string) string {
	if goos == "windows" {
		return strings.Replace(SubHelpUpdate, subHelpUpdateSummary, subHelpUpdateSummaryWin, 1)
	}
	return SubHelpUpdate
}

// GoSubHelpUpdate returns SubHelpUpdateForGo(runtime.GOOS).
func GoSubHelpUpdate() string {
	return SubHelpUpdateForGo(runtime.GOOS)
}
