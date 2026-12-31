// Command a4sx-ipc-proxy is the Go ipc-proxy: the same process interface as cli/ipc_proxy.py (subcommands, flags,
// --config test mode, exit codes, stdout/stderr shapes and files), so `a4sx launch` can run either.
//
//	a4sx-ipc-proxy run ...                 see ipc_proxy.py's usage
//	a4sx-ipc-proxy identity --agent NAME --island ISL [--state DIR]
//	a4sx-ipc-proxy mesh-capabilities
//	a4sx-ipc-proxy --stdio --link-peer NAME [--link-sock PATH]
//	a4sx-ipc-proxy connect LINK_SOCK
//	a4sx-ipc-proxy mirror NAME SESSIONS SOCKDIR [SID]   internal: one mirror process (the proxy re-executes itself)
package main

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mirror"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/selfrepair"
)

// version is stamped by tools/build_ipc_proxy_go.sh (-X main.version=...).
var version = "0.1.0"

func argAfter(args []string, flag string) (string, bool) {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			return args[i+1], true
		}
	}
	return "", false
}

// hasStdioFlag reports whether --stdio appears in args before any "--" terminator.
func hasStdioFlag(args []string) bool {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	return slices.Contains(args, "--stdio")
}

// helpText is what -h or --help anywhere in args (before a "--") prints; "" without one, and for `plugin install`,
// which has its own.
func helpText(args []string) string {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	if !slices.Contains(args, "-h") && !slices.Contains(args, "--help") {
		return ""
	}
	if args[0] != "plugin" {
		return proxy.UsageText
	}
	if args[1] == "install" {
		return ""
	}
	return cli.SubHelpPlugin
}

func main() {
	if version != "" {
		proxy.Version = version
		ccplugin.PluginVersion = version
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	stdio := hasStdioFlag(os.Args[1:])
	if text := helpText(os.Args[1:]); text != "" && !stdio {
		fmt.Print(text)
		return
	}
	switch {
	case stdio:
		args := os.Args[1:]
		peer, ok := argAfter(args, "--link-peer")
		if !ok || peer == "" {
			proxy.Die(proxy.ExitConfig, proxy.StdioNeedsPeerText)
		}
		sock, ok := argAfter(args, "--link-sock")
		if !ok {
			sock = proxy.DefaultLinkSock()
		}
		proxy.StdioMain(peer, sock)
	case cmd == "run":
		// Idle proxy cells are I/O-bound; capping GOMAXPROCS when the caller did not
		// set one avoids spawning 16+ OS threads and per-M heaps per idle cell.
		if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > 2 {
			runtime.GOMAXPROCS(2)
		}
		// Keep per-cell idle heap tight (default GOGC=100 holds ~2x live heap per cell).
		if os.Getenv("GOGC") == "" {
			debug.SetGCPercent(25)
		}
		if st, ok := argAfter(os.Args[2:], "--state"); ok && st != "" {
			selfrepair.HealQuiet(st, "")
		} else {
			selfrepair.HealQuiet(cli.StateA4sx(), cli.CfgDir())
		}
		proxy.MainRun(os.Args[2:])
	case cmd == "identity":
		proxy.MainIdentity(os.Args[2:])
	case cmd == "mirror":
		a := append(os.Args[2:], "", "", "", "")
		mirror.Main(a[0], a[1], a[2], a[3])
	case cmd == "connect" && len(os.Args) > 2:
		proxy.ConnectMain(os.Args[2])
	case cmd == "mesh-capabilities":
		// its own short-lived process: the self-test hardens the process that runs it (MeshSelfTest)
		fmt.Println(pyjson.Dumps(proxy.MeshCapabilitiesChecked()))
	case cmd == "agy-plugin":
		agyplugin.Main(os.Args[2:])
	case cmd == "agy-purge-store":
		proxy.MainAgyPurgeStore(os.Args[2:])
	case cmd == "cc-plugin":
		ccplugin.MainCCPlugin(os.Args[2:])
	case cmd == "plugin":
		ccplugin.MainPlugin(os.Args[2:])
	default:
		proxy.Die(proxy.ExitConfig, proxy.UsageText)
	}
}
