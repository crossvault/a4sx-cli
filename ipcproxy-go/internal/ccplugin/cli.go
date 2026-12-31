package ccplugin

import (
	"io"
	"os"
)

// MainCCPlugin is the entry point wired from cmd/a4sx-ipc-proxy (and future cmd/a4sx) for `cc-plugin ...`.
func MainCCPlugin(args []string) {
	os.Exit(RunCCPlugin(args, os.Stdin, os.Stdout, os.Stderr))
}

// MainPlugin is the entry point wired from cmd/a4sx-ipc-proxy (and future cmd/a4sx) for `plugin ...`.
func MainPlugin(args []string) {
	os.Exit(RunPlugin(args, os.Stdout, os.Stderr))
}

// RunCCPlugin executes a `cc-plugin` subcommand and returns the process exit code.
func RunCCPlugin(args []string, stdin io.Reader, stdout, _ io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "hook":
		return RunHook(args[1:], stdin, stdout)
	case "watch":
		if len(args) != 1 {
			return 2
		}
		return RunWatch(stdout)
	case "mcp":
		if len(args) != 1 {
			return 2
		}
		return RunMCP(stdin, stdout)
	default:
		return 2
	}
}

// RunPlugin executes a `plugin` subcommand and returns the process exit code.
func RunPlugin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "install":
		return runPluginInstall(args[1:], stdout, stderr)
	case "uninstall":
		return runPluginUninstall(args[1:], stdout, stderr)
	default:
		return 2
	}
}
