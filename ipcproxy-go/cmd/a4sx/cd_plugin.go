package main

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

// Plan 3 PR 3 (`cd-plugin mcp`) & G3 Part B (`mcp-plugin mcp`): pull-first 5-tool MCP server
// for mcp-attach cells, registered from its own file so it never conflicts with plugin.go.
func init() {
	nothingFirst["cd-plugin"] = true
	nothingFirst["mcp-plugin"] = true
	cdplugin.MCPVersion = cli.Version
	register("cd-plugin", func(s cli.Streams, argv []string) (int, error) {
		return cdplugin.Run(argv, os.Stdin, s.Out, s.Err), nil
	})
	register("mcp-plugin", func(s cli.Streams, argv []string) (int, error) {
		return cdplugin.Run(argv, os.Stdin, s.Out, s.Err), nil
	})
	cdplugin.StartProxyFunc = func(attachDir, iid string, scrubbedEnv []string) {
		attachcmd.StartForHookHarnessWithEnv(attachDir, iid, proxy.MCPAttachHarness, scrubbedEnv)
	}
}
