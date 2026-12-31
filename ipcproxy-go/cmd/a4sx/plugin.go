package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cursorplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

// M2a's commands (`cc-plugin`, `plugin`, `agy-plugin`: internal/ccplugin, internal/agyplugin), wired into the a4sx
// binary as cmd/a4sx-ipc-proxy wires them. Per the M2 split this file is M2a's: it was added by M2b
// only because cmd/a4sx didn't exist on M2a's base.
func init() {
	ccplugin.PluginVersion = cli.Version
	agyplugin.PluginVersion = cli.Version
	cdplugin.PluginVersion = cli.Version
	mcpplugin.PluginVersion = cli.Version
	register("cc-plugin", func(s cli.Streams, argv []string) (int, error) {
		return ccplugin.RunCCPlugin(argv, os.Stdin, s.Out, s.Err), nil
	})
	register("plugin", func(s cli.Streams, argv []string) (int, error) {
		if len(argv) >= 2 && wantsHelp(argv[1:]) {
			switch argv[0] {
			case "install", "uninstall", "status":
				printPluginSubcommandHelp(argv[0], s.Out)
				return 0, nil
			}
		}
		if len(argv) >= 2 && argv[0] == "status" && hasStatusAllFlag(argv[1:]) {
			return runPluginStatusAll(argv[1:], s.Out, s.Err), nil
		}
		if len(argv) >= 2 && isClaudeCodePluginTarget(argv[1:]) {
			switch argv[0] {
			case "install", "uninstall":
				return ccplugin.RunPlugin(argv, s.Out, s.Err), nil
			case "status":
				return runSinglePluginStatus("claude-code", argv[1:], s.Out, s.Err), nil
			}
		}
		if len(argv) >= 2 && isAgyPluginTarget(argv[1:]) {
			switch argv[0] {
			case "install":
				return agyplugin.RunPluginInstall(argv[1:], s.Out, s.Err), nil
			case "uninstall":
				return agyplugin.RunPluginUninstall(argv[1:], s.Out, s.Err), nil
			case "status":
				return runSinglePluginStatus("antigravity", argv[1:], s.Out, s.Err), nil
			}
		}
		if len(argv) >= 2 && isClaudeDesktopPluginTarget(argv[1:]) {
			switch argv[0] {
			case "install":
				return cdplugin.RunPluginInstall(argv[1:], os.Stdin, s.Out, s.Err), nil
			case "uninstall":
				return cdplugin.RunPluginUninstall(argv[1:], os.Stdin, s.Out, s.Err), nil
			case "status":
				return runSinglePluginStatus(cdplugin.HarnessName, argv[1:], s.Out, s.Err), nil
			}
		}
		if len(argv) >= 2 && isCursorPluginTarget(argv[1:]) {
			switch argv[0] {
			case "install", "uninstall", "status":
				return runCursorPlugin(argv[0], argv[1:], s.Out, s.Err), nil
			}
		}
		if len(argv) >= 2 && isPullMCPPluginTarget(argv[1:]) {
			switch argv[0] {
			case "install", "uninstall", "status":
				return mcpplugin.RunPlugin(argv[0], argv[1:], s.Out, s.Err), nil
			}
		}
		if len(argv) >= 1 && argv[0] == "status" {
			usage := fmt.Sprintf("usage: %s %s %s [-h] [%s] (%s | <%s>)", cli.Prog, "plugin", "status", "--json", "--all", "harness")
			fmt.Fprintln(s.Err, usage)
			if len(argv) == 1 || (len(argv) == 2 && argv[1] == "--json") {
				fmt.Fprintln(s.Err, cli.Prog+" plugin status: error: "+fmt.Sprintf(cli.ArgRequiredText, "--all | <harness>"))
			} else {
				fmt.Fprintln(s.Err, cli.Prog+" plugin status: error: "+fmt.Sprintf(cli.ArgUnrecognizedText, strings.Join(argv[1:], " ")))
			}
			return 2, nil
		}
		if len(argv) == 0 || argv[0] != "install" {
			usage, _, _ := strings.Cut(pluginHelpText, "\n")
			fmt.Fprintln(s.Err, usage)
			if len(argv) > 0 {
				fmt.Fprintln(s.Err, cli.Prog+" plugin: error: "+fmt.Sprintf(cli.ArgUnrecognizedText, strings.Join(argv, " ")))
			}
			return 2, nil
		}
		return ccplugin.RunPlugin(argv, s.Out, s.Err), nil
	})
	register("agy-plugin", func(s cli.Streams, argv []string) (int, error) {
		return agyplugin.Run(argv, os.Stdin, s.Out, s.Err), nil
	})
	agyplugin.StartProxyFunc = attachcmd.StartForHookAgy
	agyplugin.AttachFunc = attachcmd.RunAgyAttach
	attachcmd.ThePlugin = attachcmd.CCPlugin{}
}

const pluginHelpText = mcpplugin.TextPluginCommandHelp

func printPluginSubcommandHelp(subcmd string, out io.Writer) {
	_, body, _ := strings.Cut(pluginHelpText, "\n")
	var usage string
	switch subcmd {
	case "install":
		usage = fmt.Sprintf("usage: %s %s %s [-h] <%s>", cli.Prog, "plugin", "install", "harness")
	case "uninstall":
		usage = fmt.Sprintf("usage: %s %s %s [-h] [%s] <%s>", cli.Prog, "plugin", "uninstall", "--json", "harness")
	case "status":
		usage = fmt.Sprintf("usage: %s %s %s [-h] [%s] (%s | <%s>)", cli.Prog, "plugin", "status", "--json", "--all", "harness")
	default:
		_, _ = io.WriteString(out, pluginHelpText)
		return
	}
	_, _ = fmt.Fprintf(out, "%s\n%s", usage, body)
}

type pluginStatusAllItem struct {
	Harness         string   `json:"harness"`
	Installed       bool     `json:"installed"`
	WakeMode        string   `json:"wake_mode"`
	ConfigPath      string   `json:"config_path"`
	SharedWithCodex bool     `json:"shared_with_codex,omitempty"`
	StaleExe        bool     `json:"stale_exe,omitempty"`
	NeedsUpdate     bool     `json:"needs_update,omitempty"`
	Issues          []string `json:"issues,omitempty"`
}

// antigravityWakeModeForOS reports Antigravity's honest wake capability on goos:
// push auto-wake is supported on Windows and Linux (matching HarnessWakeModeForOS and agyWakeModeForOS);
// macOS (pending real-Mac verification) and other OSes fail closed to pull_only.
func antigravityWakeModeForOS(goos string) string {
	if goos == "windows" || goos == "linux" {
		return "auto"
	}
	return "pull_only"
}

func runSinglePluginStatus(harness string, args []string, stdout, stderr io.Writer) int {
	var asJSON bool
	var pluginRoot string
	var configPath string
	var target string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case harness == "antigravity" && a == "--plugin-root":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgPrefixText, "--plugin-root", cli.ArgExpectedOneText))
				return 2
			}
			i++
			pluginRoot = args[i]
		case harness == "antigravity" && strings.HasPrefix(a, "--plugin-root="):
			v := strings.TrimPrefix(a, "--plugin-root=")
			if strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgPrefixText, "--plugin-root", cli.ArgExpectedOneText))
				return 2
			}
			pluginRoot = v
		case harness == cdplugin.HarnessName && a == "--config":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgPrefixText, "--config", cli.ArgExpectedOneText))
				return 2
			}
			i++
			configPath = args[i]
		case harness == cdplugin.HarnessName && strings.HasPrefix(a, "--config="):
			v := strings.TrimPrefix(a, "--config=")
			if strings.TrimSpace(v) == "" {
				_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgPrefixText, "--config", cli.ArgExpectedOneText))
				return 2
			}
			configPath = v
		case strings.HasPrefix(a, "-"):
			_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgUnrecognizedText, a))
			return 2
		default:
			if target != "" {
				_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgUnrecognizedText, a))
				return 2
			}
			target = a
		}
	}

	var item pluginStatusAllItem
	switch harness {
	case "claude-code":
		item = checkClaudeCodePluginStatus()
	case "antigravity":
		item = checkAntigravityPluginStatusAt(pluginRoot)
	case cdplugin.HarnessName:
		item = checkClaudeDesktopPluginStatusAt(configPath)
	default:
		return 2
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(pluginStatusSingleReport{V: 1, pluginStatusAllItem: item})
	} else {
		cfg := item.ConfigPath
		if cfg == "" {
			cfg = "-"
		}
		_, _ = fmt.Fprintf(stdout, "harness: %s\n", item.Harness)
		_, _ = fmt.Fprintf(stdout, "installed: %t\n", item.Installed)
		_, _ = fmt.Fprintf(stdout, "wake_mode: %s\n", item.WakeMode)
		_, _ = fmt.Fprintf(stdout, "config: %s\n", cfg)
		if len(item.Issues) > 0 {
			_, _ = fmt.Fprintf(stdout, "issues: %s\n", strings.Join(item.Issues, ", "))
		}
	}
	if !item.Installed {
		return 1
	}
	return 0
}

type pluginStatusSingleReport struct {
	V int `json:"v"`
	pluginStatusAllItem
}

type pluginStatusAllReport struct {
	V         int                   `json:"v"`
	Harnesses []pluginStatusAllItem `json:"harnesses"`
}

func hasStatusAllFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--all" {
			return true
		}
	}
	return false
}

func runPluginStatusAll(args []string, stdout, stderr io.Writer) int {
	var asJSON bool
	for _, a := range args {
		switch {
		case a == "--all":
			continue
		case a == "--json":
			asJSON = true
		case strings.HasPrefix(a, "-"):
			_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgUnrecognizedText, a))
			return 2
		default:
			_, _ = fmt.Fprintf(stderr, "%s plugin status: error: %s\n", cli.Prog, fmt.Sprintf(cli.ArgUnrecognizedText, a))
			return 2
		}
	}

	rows := collectAllPluginStatuses()
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(pluginStatusAllReport{V: 1, Harnesses: rows})
		return 0
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", "harness", "installed", "wake", "config")
	for _, item := range rows {
		inst := "no"
		if item.Installed {
			inst = "yes"
		}
		cfg := item.ConfigPath
		if cfg == "" {
			cfg = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", item.Harness, inst, item.WakeMode, cfg)
	}
	_ = tw.Flush()
	return 0
}

func collectAllPluginStatuses() []pluginStatusAllItem {
	return []pluginStatusAllItem{
		checkClaudeCodePluginStatus(),
		checkAntigravityPluginStatus(),
		checkClaudeDesktopPluginStatus(),
		checkCursorPluginStatus(),
		checkPullMCPPluginStatus(mcpplugin.HarnessCodex),
		checkPullMCPPluginStatus(mcpplugin.HarnessOpenCode),
		checkPullMCPPluginStatus(mcpplugin.HarnessChatGPT),
		checkPullMCPPluginStatus(mcpplugin.HarnessGrok),
	}
}

func isDirNoSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0
}

func isRegularFileNoSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

func checkClaudeCodePluginStatus() pluginStatusAllItem {
	item := pluginStatusAllItem{
		Harness:  "claude-code",
		WakeMode: "auto",
	}
	stateDir := strings.TrimSpace(ccplugin.StateHome())
	if stateDir == "" {
		return item
	}
	mktDir := filepath.Join(filepath.Clean(stateDir), "a4sx", "claude-code-plugin")
	cfgPath := filepath.Join(mktDir, "a4sx-mesh", ".mcp.json")
	item.ConfigPath = cfgPath
	if isDirNoSymlink(mktDir) &&
		isDirNoSymlink(filepath.Join(mktDir, "a4sx-mesh")) &&
		isRegularFileNoSymlink(filepath.Join(mktDir, "a4sx-install.json")) &&
		isRegularFileNoSymlink(cfgPath) {
		item.Installed = true
	}
	return item
}

func checkAntigravityPluginStatus() pluginStatusAllItem {
	return checkAntigravityPluginStatusAt("")
}

func checkAntigravityPluginStatusAt(pluginRoot string) pluginStatusAllItem {
	item := pluginStatusAllItem{
		Harness:  "antigravity",
		WakeMode: antigravityWakeModeForOS(runtime.GOOS),
	}
	st, err := agyplugin.CheckStatus(agyplugin.StatusOpts{PluginRoot: pluginRoot})
	if err != nil {
		return item
	}
	item.ConfigPath = filepath.Join(st.PluginDir, "mcp_config.json")
	if len(st.Issues) > 0 {
		item.Issues = st.Issues
	}
	item.StaleExe = st.MCPEntryPresent && !st.CommandMatchesCurrent
	item.NeedsUpdate = st.MCPEntryPresent && (!st.CommandMatchesCurrent || !st.InstallRecordPresent || !st.FilesDigestMatch)
	item.Installed = st.PluginDirExists &&
		!st.SymlinkDetected &&
		st.InstallRecordPresent &&
		st.ManifestValid &&
		st.MCPConfigValid &&
		st.MCPEntryPresent &&
		st.MCPArgsValid &&
		st.ZeroSecretsOK &&
		st.HooksRegistered
	return item
}

func checkClaudeDesktopPluginStatus() pluginStatusAllItem {
	return checkClaudeDesktopPluginStatusAt("")
}

func checkClaudeDesktopPluginStatusAt(configPath string) pluginStatusAllItem {
	item := pluginStatusAllItem{
		Harness:  cdplugin.HarnessName,
		WakeMode: "pull_only",
	}
	st, err := cdplugin.CheckStatus(cdplugin.StatusOpts{ConfigPath: configPath})
	item.ConfigPath = st.ConfigPath
	if err == nil && !st.SymlinkDetected && st.EntryPresent && st.ArgsValid && st.ZeroSecretsOK {
		item.Installed = true
	}
	return item
}

func checkCursorPluginStatus() pluginStatusAllItem {
	item := pluginStatusAllItem{
		Harness:  cursorplugin.HarnessName,
		WakeMode: "pull_only",
	}
	st, err := cursorplugin.Status(cursorplugin.StatusOpts{})
	item.ConfigPath = st.ConfigPath
	if err == nil {
		if len(st.Issues) > 0 {
			item.Issues = st.Issues
		}
		item.StaleExe = st.EntryPresent && !st.CommandMatchesCurrentEx
		item.NeedsUpdate = st.EntryPresent && (!st.CommandMatchesCurrentEx || !st.ManifestPresent || !st.CommandSHA256Matches)
		if !st.SymlinkDetected && st.EntryPresent && st.ArgsValid && st.ZeroSecretsOK {
			item.Installed = true
		}
	}
	return item
}

func checkPullMCPPluginStatus(harness string) pluginStatusAllItem {
	item := pluginStatusAllItem{
		Harness:  harness,
		WakeMode: "pull_only",
	}
	if harness == mcpplugin.HarnessChatGPT && mcpplugin.ChatGPTUsesSharedCodexConfig(runtime.GOOS) {
		item.SharedWithCodex = true
	}
	st, err := mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{Harness: harness})
	item.ConfigPath = st.ConfigPath
	if err == nil {
		if len(st.Issues) > 0 {
			item.Issues = st.Issues
		}
		item.StaleExe = st.EntryPresent && !st.CommandMatchesCurrentEx
		item.NeedsUpdate = st.EntryPresent && (!st.CommandMatchesCurrentEx || !st.ManifestPresent || !st.CommandSHA256Matches)
		if !st.SymlinkDetected && st.EntryPresent && st.ArgsValid && st.ZeroSecretsOK {
			item.Installed = true
		}
	}
	return item
}

func runCursorPlugin(subcmd string, args []string, stdout, stderr io.Writer) int {
	parsed, err := mcpplugin.ParseCLIArgs(subcmd, args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, mcpplugin.FormatCLIArgErrorForHarness(subcmd, cursorplugin.HarnessName, err))
		return 2
	}
	switch subcmd {
	case "install":
		res, err := cursorplugin.InstallConfig(cursorplugin.InstallOpts{
			ConfigPath: parsed.ConfigPath,
			Version:    cli.Version,
			Force:      parsed.Force,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, mcpplugin.FormatPluginError(cursorplugin.HarnessName, err))
			if errors.Is(err, mcpplugin.ErrPathRefused) || errors.Is(err, mcpplugin.ErrInvalidHarness) {
				return 2
			}
			return 1
		}
		mcpplugin.FormatInstallOutput(cursorplugin.HarnessName, res, parsed.JSON, stdout)
		return 0
	case "uninstall":
		res, err := cursorplugin.UninstallConfig(cursorplugin.UninstallOpts{
			ConfigPath: parsed.ConfigPath,
			Restore:    parsed.Restore,
			Force:      parsed.Force,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, mcpplugin.FormatPluginError(cursorplugin.HarnessName, err))
			if errors.Is(err, mcpplugin.ErrPathRefused) || errors.Is(err, mcpplugin.ErrInvalidHarness) {
				return 2
			}
			return 1
		}
		mcpplugin.FormatUninstallOutput(cursorplugin.HarnessName, res, parsed.JSON, stdout)
		return 0
	case "status":
		st, err := cursorplugin.Status(cursorplugin.StatusOpts{
			ConfigPath: parsed.ConfigPath,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, mcpplugin.FormatPluginError(cursorplugin.HarnessName, err))
			if errors.Is(err, mcpplugin.ErrPathRefused) || errors.Is(err, mcpplugin.ErrInvalidHarness) {
				return 2
			}
			return 1
		}
		mcpplugin.FormatStatusOutput(st, parsed.JSON, stdout)
		if st.SymlinkDetected || !st.EntryPresent || !st.ArgsValid || !st.ZeroSecretsOK {
			return 1
		}
		return 0
	default:
		return 2
	}
}

func isClaudeCodePluginTarget(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" || args[i] == "--source" || args[i] == "--url" || args[i] == "--plugin-root" {
			i++
			continue
		}
		if args[i] == "claude-code" {
			return true
		}
	}
	return false
}

func isAgyPluginTarget(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" || args[i] == "--source" || args[i] == "--url" || args[i] == "--plugin-root" {
			i++
			continue
		}
		if args[i] == "antigravity" || args[i] == "agy" {
			return true
		}
	}
	return false
}

func isClaudeDesktopPluginTarget(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" || args[i] == "--source" || args[i] == "--url" || args[i] == "--plugin-root" {
			i++
			continue
		}
		if args[i] == cdplugin.HarnessName {
			return true
		}
	}
	return false
}

func isCursorPluginTarget(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" || args[i] == "--source" || args[i] == "--url" || args[i] == "--plugin-root" {
			i++
			continue
		}
		if args[i] == "cursor" || args[i] == "cursor-ide" {
			return true
		}
	}
	return false
}

func isPullMCPPluginTarget(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" || args[i] == "--source" || args[i] == "--url" || args[i] == "--plugin-root" {
			i++
			continue
		}
		switch args[i] {
		case "codex", "codex-cli", "codex-desktop",
			"opencode", "open-code",
			"chatgpt", "chatgpt-desktop",
			"grok", "grok-cli", "grok-desktop", "grok-build":
			return true
		}
	}
	return false
}
