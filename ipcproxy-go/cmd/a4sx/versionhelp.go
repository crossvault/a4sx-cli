package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// `a4sx --version`, `a4sx --help` and a bare `a4sx` as cli/amdx.py has them.

// versionExtra is what argparse does with words after --version (agy #3397 nit): a -h/--help before any command
// prints the help (exit 0); an option it doesn't know is "unrecognized arguments" (exit 2); a word that isn't a
// command of this build is answered as `a4sx <word> ...` is; a command, or more --version, prints the version. done
// is false when the version is to be printed.
func versionExtra(s cli.Streams, rest []string) (int, bool) {
	var extra []string
	for _, a := range rest {
		if a != "--version" {
			extra = append(extra, a)
		}
	}
	if len(extra) == 0 {
		return 0, false
	}
	if extra[0] == "-h" || extra[0] == "--help" {
		fmt.Fprint(s.Out, cli.GoHelpText())
		return 0, true
	}
	if strings.HasPrefix(extra[0], "-") {
		usage, _, _ := strings.Cut(cli.GoHelpText(), "\n")
		fmt.Fprintln(s.Err, usage)
		fmt.Fprintln(s.Err, cli.Prog+": error: "+fmt.Sprintf(cli.ArgUnrecognizedText, strings.Join(extra, " ")))
		return 2, true
	}
	if h, _, args := lookup(extra); h == nil || hasHelp(args) {
		return run(s, extra), true // `a4sx <word>`: not in this build; `<command> -h`: that command's help
	}
	return 0, false
}

func hasHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// releaseVersion is the version this a4sx says: the release build's stamp, else the amdx release it mirrors.
func releaseVersion() string {
	if cli.Version == "" || cli.Version == "0.0.0-go" {
		return cli.AmdxVersion
	}
	return cli.Version
}

// printVersion is amdx's cmd_version: "<prog> <version>", and "  (server <version>)" when the saved (or default)
// server's /healthz says one; any failure there just leaves it out. Exit 0.
func printVersion(s cli.Streams) int {
	line := cli.Prog + " " + releaseVersion()
	if base, err := cli.LoadLibBase(); err == nil {
		r := cli.Call(cli.Request{Method: "GET", Base: base, Path: "/healthz", Timeout: 1500 * time.Millisecond})
		if r.Status == 200 {
			if v, ok := cli.Get(r.Body, "version"); ok {
				if sv := serverVersion(v); sv != "" {
					line += "  (server " + sv + ")"
				}
			}
		}
	}
	fmt.Fprintln(s.Out, line)
	return 0
}

// serverVersion is f"{r['version']}" for a truthy value: a string as it is, a number as Python prints it.
func serverVersion(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return ""
	case nil:
		return ""
	}
	if n, ok := pyjson.Number(v); ok && n != 0 {
		return pyjson.Dumps(v)
	}
	return ""
}
