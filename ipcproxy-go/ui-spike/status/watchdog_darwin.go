//go:build darwin

package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

func darwinWatchdogPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", internalErr("cannot resolve home directory")
	}
	return filepath.Join(home, "Library", "LaunchAgents", watchdogLaunchLbl+".plist"), nil
}

func invalidateOSWatchdogCache() {}

// queryOSWatchdog performs a strictly read-only os.Lstat check of the per-user LaunchAgent plist.
// It never writes plists or runs launchctl; toggling delegates to the canonical `a4sx install` CLI.
func queryOSWatchdog(_ context.Context) WatchdogStatus {
	p, err := darwinWatchdogPlistPath()
	if err != nil {
		return WatchdogStatus{
			Supported:    true,
			Error:        TextCouldntCheckRestartSetting,
			ErrorMessage: TextCouldntCheckRestartSetting,
			ErrorDetail:  SanitizeOutputWithLimit(err.Error(), 256),
		}
	}
	fi, statErr := os.Lstat(p)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return WatchdogStatus{Enabled: false, Supported: true, TaskName: watchdogLaunchLbl}
		}
		return WatchdogStatus{
			Enabled:      false,
			Supported:    true,
			TaskName:     watchdogLaunchLbl,
			Error:        TextCouldntCheckRestartSetting,
			ErrorMessage: TextCouldntCheckRestartSetting,
			ErrorDetail:  SanitizeOutputWithLimit(statErr.Error(), 256),
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return WatchdogStatus{
			Enabled:   false,
			Supported: true,
			TaskName:  watchdogLaunchLbl,
			Error:     TextMacStartSettingNotOurs,
		}
	}
	return WatchdogStatus{
		Enabled:   true,
		Supported: true,
		TaskName:  watchdogLaunchLbl,
	}
}
