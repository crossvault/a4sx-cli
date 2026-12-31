package main

import (
	"fmt"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// subcommandHelpTexts holds concise usage help for top-level command groups and
// registered subcommands in this Go build (generated into internal/cli/texts_gen.go
// from gen/cli_texts_subhelp.py). Keeping this side-effect-free (before
// logincmd.Startup) ensures `a4sx <cmd> --help` never mutates config or calls the network.
var subcommandHelpTexts = map[string]string{
	"mesh":                   cli.SubHelpMesh,
	"mesh create":            cli.SubHelpMeshCreate,
	"mesh list":              cli.SubHelpMeshList,
	"mesh show":              cli.SubHelpMeshShow,
	"mesh invite":            cli.SubHelpMeshInvite,
	"mesh join":              cli.SubHelpMeshJoin,
	"mesh peers":             cli.SubHelpMeshPeers,
	"mesh members":           cli.SubHelpMeshMembers,
	"mesh me":                cli.SubHelpMeshMe,
	"mesh usage":             cli.SubHelpMeshUsage,
	"mesh cells":             cli.SubHelpMeshCells,
	"mesh cell create":       cli.SubHelpMeshCellCreate,
	"mesh cell stop":         cli.SubHelpMeshCellStop,
	"cell":                   cli.SubHelpCell,
	"cell attach":            attachcmd.Help(),
	"cell autostart":         cli.SubHelpCellAutostart,
	"cell detach":            cli.SubHelpCellDetach,
	"cell diagnose":          cli.SubHelpCellDiagnose,
	"cell wake":              "usage: a4sx cell wake <name> [on|off|unset] [--mesh MESH_ID|standalone]\n\nShow or change whether new messages start work in this chat by themselves. Works at once, without a restart.\n",
	"cell slow-down-replies": "usage: a4sx cell slow-down-replies <name> [on|off|unset] [--mesh MESH_ID|standalone]\n\nShow or change whether endless replies between two cells are slowed down. On by default.\n",
	"plugin":                 pluginHelpText,
	"agy-plugin":             cli.SubHelpAgyPlugin,
	"login":                  cli.SubHelpLogin,
	"logout":                 cli.SubHelpLogout,
	"orchestrate":            cli.SubHelpOrchestrate,
	"host-status":            cli.SubHelpHostStatus,
	"install":                cli.SubHelpInstall,
	"update":                 cli.GoSubHelpUpdate(),
	"docs":                   cli.SubHelpDocs,
	"doctor":                 cli.SubHelpDoctor,
	"launch":    cli.SubHelpLaunch,
	"uninstall": cli.SubHelpUninstall,
	"backup":    subHelpBackup,
	"backups":   subHelpBackups,
	"restore":   subHelpRestore,
	"bugreport": subHelpBugreport,
}

// wantsHelp reports whether args contains -h or --help before any "--" separator.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// subcommandHelp prints concise usage help and returns (0, true) when argv asks
// for -h/--help anywhere behind a command group or a registered command.
// `plugin install -h/--help` is intentionally left to ccplugin's own exact argparse help.
func subcommandHelp(s cli.Streams, argv []string) (int, bool) {
	if len(argv) < 2 {
		return 0, false
	}
	if argv[0] == "plugin" && (argv[1] == "install" || argv[1] == "uninstall" || argv[1] == "status") {
		if wantsHelp(argv[2:]) {
			printPluginSubcommandHelp(argv[1], s.Out)
			return 0, true
		}
		return 0, false
	}
	// Match longest known command prefix (up to 3 words) followed by a help flag.
	for n := len(argv) - 1; n >= 1; n-- {
		if n > 3 {
			continue
		}
		key := strings.Join(argv[:n], " ")
		if text, ok := subcommandHelpTexts[key]; ok && !switchedOff(key) {
			rest := argv[n:]
			if wantsHelp(rest) {
				if key == "update" {
					text = cli.SubHelpUpdateForGo(targetOSFunc())
				}
				fmt.Fprint(s.Out, text)
				return 0, true
			}
			// If a more specific subcommand matched without a help flag, stop falling back
			// to its parent group unless the remaining args aren't a subcommand.
			return 0, false
		}
	}
	// the commands a4sx starts itself have no help of their own
	if h, _, rest := lookup(argv); h != nil && wantsHelp(rest) {
		fmt.Fprint(s.Out, cli.GoHelpText())
		return 0, true
	}
	return 0, false
}
