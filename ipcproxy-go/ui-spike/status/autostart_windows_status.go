//go:build windows

package status

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// ReadInstalledAutostartStatus checks HKCU\...\Run for a4sx (and Explorer\StartupApproved\Run)
// regardless of which folder the running app executable was opened from.
func ReadInstalledAutostartStatus() (enabled bool, path string, supported bool, err error) {
	store := hkcuRunStore{
		runSubKey:      windowsRunSubKey,
		approvedSubKey: windowsStartupApprovedSubKey,
	}
	enabled, path, err = readWindowsRunAutostartStatus(store, []string{install.RunValueName, DesktopAutostartID}, os.Stat)
	return enabled, path, true, err
}

// ReadSignInEntry looks at the same entries for install.SignInFlag. It changes nothing.
func ReadSignInEntry(installDir string) (SignInEntry, error) {
	installed, ok, _ := CheckInstalledNativeCLI(installDir)
	if !ok {
		installed = ""
	}
	store := hkcuRunStore{runSubKey: windowsRunSubKey, approvedSubKey: windowsStartupApprovedSubKey}
	return windowsSignInEntry(store, []string{install.RunValueName, DesktopAutostartID}, os.Stat, installed)
}
