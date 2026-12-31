//go:build linux

package status

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

func selfHealDesktopAutostartOS(currentExe string) (bool, error) {
	if appImg := install.AppImagePath(); appImg != "" {
		currentExe = appImg
	}
	desktopPath, err := linuxAutostartDesktopPath()
	if err != nil {
		return false, err
	}
	return healLinuxDesktopAutostart(desktopPath, currentExe, os.Stat)
}
