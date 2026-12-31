//go:build windows

package status

import (
	"context"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

func winSchtasksPath() string {
	if dir, err := windows.GetSystemDirectory(); err == nil && dir != "" {
		return filepath.Join(dir, "schtasks.exe")
	}
	return `C:\Windows\System32\schtasks.exe`
}

func winCurrentUserSID() (string, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

func runSchtasksReadOnly(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, winSchtasksPath(), args...)
	hideConsole(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	buf := &limitedBuffer{limit: 64 * 1024}
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.Stdin = nil
	err := cmd.Run()
	return buf.buf.String(), err
}

var (
	winWatchdogCache     watchdogStatusCache
	queryOSWatchdogRawFn = queryOSWatchdogUncached
)

func invalidateOSWatchdogCache() {
	winWatchdogCache.invalidate()
}

// queryOSWatchdog performs a strictly read-only, locale-independent XML query of the per-user
// Windows Scheduled Task (\a4sx\host-watchdog-<12-hex>), cached for watchdogCacheTTL (60s) when
// clean so tray-idle polling does not spawn schtasks.exe every 20s. Invalidated on enable/disable/repair.
func queryOSWatchdog(ctx context.Context) WatchdogStatus {
	if st, ok := winWatchdogCache.get(watchdogCacheTTL); ok {
		return st
	}
	st := queryOSWatchdogRawFn(ctx)
	if st.Error == "" && (ctx == nil || ctx.Err() == nil) {
		winWatchdogCache.set(st)
	}
	return st
}

func queryOSWatchdogUncached(ctx context.Context) WatchdogStatus {
	sid, err := winCurrentUserSID()
	if err != nil {
		return WatchdogStatus{
			Supported:    true,
			Error:        TextCouldntCheckRestartSetting,
			ErrorMessage: TextCouldntCheckRestartSetting,
			ErrorDetail:  SanitizeOutputWithLimit(err.Error(), 256),
		}
	}
	taskName, err := WatchdogTaskNameForSID(sid)
	if err != nil {
		return WatchdogStatus{
			Supported:    true,
			Error:        TextCouldntCheckRestartSetting,
			ErrorMessage: TextCouldntCheckRestartSetting,
			ErrorDetail:  SanitizeOutputWithLimit(err.Error(), 256),
		}
	}
	if out, err := runSchtasksReadOnly(ctx, "/Query", "/TN", taskName, "/XML"); err != nil {
		return classifySchtasksQueryError(ctx, taskName, out, err)
	} else {
		enabled, ok := parseSchtasksXMLEnabled(out)
		if !ok {
			return WatchdogStatus{
				Enabled:   false,
				Supported: true,
				TaskName:  taskName,
				Error:     InternalError("couldn't parse watchdog task state"),
			}
		}
		return WatchdogStatus{
			Enabled:   enabled,
			Supported: true,
			TaskName:  taskName,
		}
	}
}
