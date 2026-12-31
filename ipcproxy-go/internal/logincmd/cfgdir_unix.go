//go:build linux || darwin

package logincmd

import (
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// winCfgDir is Windows-only (POSIX makes CFG_DIR 0700 and the file itself 0600).
func winCfgDir(cli.Streams) error { return nil }

// cfgDirPrivate is amdx's _cfg_dir_private: tightens a4sx's own config dir via fd-based
// O_NOFOLLOW|O_DIRECTORY close-and-notify. Only the dir itself, never its parents or files.
func cfgDirPrivate(d string) {
	nw, old := cli.CfgDirs()
	_ = pf.CloseFolderAndNotifyWithOptions(d, cli.StateA4sx(), nil, pf.FolderPermOptions{
		RootDir:          d,
		FallbackNoteDirs: []string{nw, old},
		JSONOutput:       cli.IsJSONInvocation(),
	})
}
