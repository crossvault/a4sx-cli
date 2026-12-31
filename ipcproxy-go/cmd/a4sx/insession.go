package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// inSession says what a command does inside a mesh session (A4SX_MESH_SESSION=1). Refused is only what uses the
// person's own sign-in or gives a cell a new identity, and `uninstall`; amdx's _mesh_session_blocks refuses more.
type inSession int

const (
	sessionRuns    inSession = iota // everything else, also a command nobody has decided on
	sessionRefuses                  // refused before anything is read
	sessionShows                    // refused too, but it only reads: the line to run it elsewhere is shown (_RERUN_OK_MESH)
)

// inSessionOf has every registered command: one without a decision fails TestEveryCommandHasAnInSessionDecision.
var inSessionOf = map[string]inSession{
	"cc-plugin": sessionRuns, "agy-plugin": sessionRuns, "cd-plugin": sessionRuns, "launch-hook": sessionRuns,
	"mcp-plugin": sessionRuns, "__version-plain": sessionRuns, "__watchdog-sha256": sessionRuns, "version": sessionRuns,
	"cell diagnose": sessionRuns, "cell status": sessionRuns, "host-status": sessionRuns, "docs": sessionRuns, "doctor": sessionRuns, "bugreport": sessionRuns,
	// this computer only: no sign-in, no new identity
	"plugin": sessionRuns, "install": sessionRuns, "update": sessionRuns, "orchestrate": sessionRuns,
	"backup": sessionRuns, "backups": sessionRuns, "restore": sessionRefuses,
	"cell detach": sessionRuns, "cell autostart": sessionRuns, "cell who": sessionRuns,
	"cell wake": sessionRuns, "cell slow-down-replies": sessionRuns,
	"mesh cell stop": sessionRuns, "mesh cell forget": sessionRuns,
	"mesh cell default": sessionRuns, "mesh cell pin": sessionRuns, "mesh cell unpin": sessionRuns,
	"mesh cell local-login": sessionRuns, "mesh cell auto-allow": sessionRuns,
	"mesh cell self-guard": sessionRuns, "mesh cell follow": sessionRuns,

	"mesh list": sessionShows, "mesh show": sessionShows, "mesh peers": sessionShows, "mesh members": sessionShows, "mesh cells": sessionShows, "mesh requests": sessionShows,

	"launch": sessionRefuses, "login": sessionRefuses, "logout": sessionRefuses, "uninstall": sessionRefuses,
	"cell attach": sessionRefuses,
	"mesh me":     sessionRefuses, "mesh usage": sessionRefuses, "mesh create": sessionRefuses,
	"mesh settings": sessionRefuses, "mesh policy": sessionRefuses, "mesh permit": sessionRefuses,
	"mesh invite": sessionRefuses, "mesh approve": sessionRefuses, "mesh cell create": sessionRefuses,
	"mesh cell rename": sessionRefuses, "mesh cell approve": sessionRefuses, "mesh cell deny": sessionRefuses,
	"mesh cell revoke": sessionRefuses, "mesh join": sessionRefuses,
	"mesh leave": sessionRefuses, "mesh archive": sessionRefuses, "mesh restore": sessionRefuses,
	"mesh transfer": sessionRefuses, "mesh member": sessionRefuses, "mesh group": sessionRefuses,
}

// rerunFlags are the options of the sessionShows commands; a line with any other is shown without its arguments.
var rerunFlags = []string{"--json", "--no-browser", "--refresh", "--mine", "--joinable", "--protocol",
	"--protocol-version", "--workspace", "--status", "--withdraw", "--cell"}

// refusedInSession refuses the command inside a mesh session, with amdx main's words (§8.8 (a)).
func refusedInSession(s cli.Streams, words string, rest []string) (int, bool) {
	if !cli.InMeshSession() {
		return 0, false
	}
	d := inSessionOf[words]
	if words == "agy-plugin" && len(rest) > 0 && rest[0] == "attach" {
		d = sessionRefuses // `cell attach` for Antigravity
	}
	if d == sessionRuns {
		return 0, false
	}
	if wantsHelp(rest) { // printed here: the command itself could take --help as an option's value and run
		fmt.Fprint(s.Out, cli.GoHelpText())
		return 0, true
	}
	fix := cli.MeshTextInSessionPerson
	if d == sessionShows {
		fix = cli.Format(cli.MeshTextInSessionFix, "cmd", rerunLine(words, rest))
	}
	return cli.RefuseInSession(s, fix, cli.HasJSONFlag(rest)), true
}

// rerunLine is the command as typed; without its arguments when one could hold a secret (amdx masks those).
func rerunLine(words string, rest []string) string {
	line := cli.Prog + " " + words
	for _, a := range rest {
		name, _, _ := strings.Cut(a, "=")
		if strings.HasPrefix(a, "-") && !slices.Contains(rerunFlags, name) || strings.Contains(a, "://") || cli.SecretRE.MatchString(a) {
			return cli.Prog + " " + words
		}
		line += " " + cli.ShQuote(a)
	}
	return line
}
