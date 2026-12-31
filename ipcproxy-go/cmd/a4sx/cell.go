package main

import (
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
)

// M2b: `cell attach` (§41.I).
func init() {
	register("cell attach", attachcmd.Cmd)
	// the plugin's hook and watch start a proxy through `cell attach`'s own start path (#3342 B1/B2)
	ccplugin.StartProxyFunc = attachcmd.StartForHook
	ccplugin.StartProxyFailed = attachcmd.StartFailed
}
