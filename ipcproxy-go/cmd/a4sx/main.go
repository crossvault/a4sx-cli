// Command a4sx is the Go a4sx CLI (M2 of the Windows package plan): the commands a Claude Code desktop session, the
// tray and the person need, with cli/amdx.py's outputs, files and exit codes, and no Python.
//
// Each command group registers itself from its own file (M2a: cc-plugin.go and plugin.go; M2b: cell.go, mesh.go,
// login.go), so the two sides never edit one file.
package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cellcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/logincmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/selfrepair"
)

// nothingFirst are the commands amdx's main hands over before the config migration ("nothing else first": a hook's
// stdout is Claude Code's context). agy-plugin is Go's own and is handled the same way.
var nothingFirst = map[string]bool{"cc-plugin": true, "agy-plugin": true, "launch-hook": true, "docs": true, "doctor": true, "bugreport": true}

// Handler runs one command with the arguments after its name; it returns the exit status, or an error that
// cli.Finish turns into one (a usage error: exit 2).
type Handler func(s cli.Streams, argv []string) (int, error)

var commands = map[string]Handler{}

// register adds a command by its words ("mesh list", "login"); a second registration of the same words panics
// (two files claiming one command).
func register(words string, h Handler) {
	if _, dup := commands[words]; dup {
		panic("a4sx: duplicate command: " + words)
	}
	commands[words] = h
}

// lookup finds the longest registered command that argv starts with.
func lookup(argv []string) (Handler, string, []string) {
	for n := len(argv); n > 0; n-- {
		if n > 3 {
			continue
		}
		w := strings.Join(argv[:n], " ")
		if h, ok := commands[w]; ok && !switchedOff(w) {
			return h, w, argv[n:]
		}
	}
	return nil, "", argv
}

func run(s cli.Streams, argv []string) int {
	defer cli.SetInvocationContext(argv, s.Err)()
	known := make([]string, 0, len(commands))
	for w := range commands {
		if strings.HasPrefix(w, "__") || switchedOff(w) {
			continue
		}
		known = append(known, w)
	}
	sort.Strings(known)
	cli.Has = known
	// As cli/amdx.py's argparse. A bare a4sx prints the help and exits 2 (print_help; return 2),
	// --help/-h prints it and exits 0, both on stdout and without the config migration; --version migrates first, as
	// amdx's main does before it parses anything
	if len(argv) == 0 {
		fmt.Fprint(s.Out, cli.GoHelpText())
		return 2
	}
	switch argv[0] {
	case "-h", "--help":
		fmt.Fprint(s.Out, cli.GoHelpText())
		return 0
	case "--version":
		if rc, done := versionExtra(s, argv[1:]); done {
			return rc
		}
		if err := logincmd.Startup(s); err != nil {
			return cli.Finish(s, 1, err)
		}
		agyplugin.CleanupLegacyPreToolGuardQuiet("")
		return printVersion(s)
	}
	if rc, done := subcommandHelp(s, argv); done {
		return rc
	}
	h, words, rest := lookup(argv)
	if h != nil {
		if rc, done := refusedInSession(s, words, rest); done {
			return rc
		}
	}
	if h != nil && !nothingFirst[argv[0]] && !wantsHelp(rest) {
		// amdx's main: _migrate_config, then _rewrite_legacy_base, before any command reads the config (#3351 N3);
		// only for a command this build runs (#3351 review N2: `a4sx frobnicate` changes nothing)
		if err := logincmd.Startup(s); err != nil {
			return cli.Finish(s, 1, err)
		}
		if argv[0] != "uninstall" && argv[0] != "install" && argv[0] != "update" {
			agyplugin.CleanupLegacyPreToolGuardQuiet("")
			selfrepair.HealQuiet(cli.StateA4sx(), cli.CfgDir())
		}
	}
	if h == nil {
		what := strings.Join(argv, " ")
		if len(argv) > 2 {
			what = strings.Join(argv[:2], " ")
		}
		if what == "cell list" {
			fmt.Fprintln(s.Err, cli.Prog+": `cell list` isn't in this a4sx build; use `"+cli.Prog+" mesh cells` to list the cells stored on this host. Nothing was read or changed.")
			return 2
		}
		if what == "status" {
			fmt.Fprintln(s.Err, cli.Prog+": "+fmt.Sprintf(cellcmd.StatusNotTopLevelHintText, cli.Prog, cli.Prog))
			return 2
		}
		return cli.NotInBuild(s, what)
	}
	rc, err := h(s, rest)
	var ue *cli.UsageError
	if errors.As(err, &ue) {
		fmt.Fprintln(s.Err, ue.Error())
		return 2
	}
	return cli.Finish(s, rc, err)
}

func main() {
	os.Exit(run(cli.Std, os.Args[1:]))
}
