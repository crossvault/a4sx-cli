//go:build darwin

package status

import (
	"os"
	"os/exec"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// selfHealDesktopAutostartOS handles the macOS LaunchAgent fallback plist
// (~/Library/LaunchAgents/a4sx-mesh.plist) written by Wails v3 on macOS < 13 or
// unbundled builds.
//
// On macOS 13+ bundled `a4sx Mesh.app` installs, Wails v3 uses
// SMAppService.mainAppService, which registers the Login Item by bundle identifier
// via LaunchServices rather than storing a hardcoded executable path on disk — so
// moving `a4sx Mesh.app` does not leave a stale path plist, and this check is a
// fast no-op when no LaunchAgent plist exists.
func selfHealDesktopAutostartOS(currentExe string) (bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return false, err
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", DesktopAutostartID+".plist")
	return healDarwinLaunchAgentAutostart(plistPath, DesktopAutostartID, currentExe, os.Stat, reloadDarwinLaunchAgent)
}

func reloadDarwinLaunchAgent(plistPath string) error {
	install.BlockRealInTests("launchctl")
	cmds := darwinLaunchctlReloadCommands(os.Getuid(), DesktopAutostartID, plistPath)
	_ = exec.Command(darwinLaunchctlPath, cmds[0]...).Run()
	return exec.Command(darwinLaunchctlPath, cmds[1]...).Run()
}
