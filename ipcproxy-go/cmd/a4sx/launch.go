package main

import (
	"fmt"
	"io"
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
)

// launchStdin and launchDeps default to real stdin/deps; cmd/a4sx tests swap them so
// CLI tests never read real stdin or invoke the real claude binary.
var (
	launchStdin io.Reader = os.Stdin
	launchDeps            = func() launch.Deps {
		return launch.Deps{Stdin: launchStdin, CellByCode: attachcmd.CellByCode, Terminal: attachcmd.AtTerminal}
	}
)

// M8-4: `launch` and Python-free `launch-hook` (write-ask, sender-notice, info-notice).
func init() {
	register("launch", func(s cli.Streams, argv []string) (int, error) {
		return launch.RunWithDeps(argv, s, launchDeps()), nil
	})
	register("launch-hook", func(s cli.Streams, argv []string) (int, error) {
		if len(argv) == 0 {
			return 2, nil
		}
		out, rc := launch.LaunchHook(argv[0], argv[1:], launchStdin, os.Environ())
		if out != "" && s.Out != nil {
			_, _ = fmt.Fprint(s.Out, out)
		}
		return rc, nil
	})
}
