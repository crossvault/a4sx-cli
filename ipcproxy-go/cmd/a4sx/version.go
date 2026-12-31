package main

import (
	"fmt"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func init() {
	// Register dedicated hidden, side-effect-free self-check subcommands before config migration
	// (nothingFirst) so self-update (`a4sx __version-plain` and `a4sx __watchdog-sha256`) works
	// in a stripped env without touching any config dir and without colliding with `--version`.
	// `__version-plain` emits "<version> impl:go" so self-update verifies BOTH the version AND
	// that the staged binary is a Go build (never silently swapping into a PyInstaller-frozen CLI).
	nothingFirst["__version-plain"] = true
	nothingFirst["__watchdog-sha256"] = true

	register("__version-plain", func(s cli.Streams, _ []string) (int, error) {
		fmt.Fprintf(s.Out, "%s impl:go\n", cli.Version)
		return 0, nil
	})
	register("__watchdog-sha256", func(s cli.Streams, _ []string) (int, error) {
		fmt.Fprintln(s.Out, install.ExpectedWatchdogSHA256())
		return 0, nil
	})
	register("version", func(s cli.Streams, argv []string) (int, error) {
		if _, err := cli.Parse(cli.Spec{Prog: cli.Prog + " version"}, argv); err != nil {
			return 0, err
		}
		return printVersion(s), nil
	})
}
