//go:build !windows && !darwin

package status

import "context"

func invalidateOSWatchdogCache() {}

func queryOSWatchdog(_ context.Context) WatchdogStatus {
	return WatchdogStatus{Enabled: false, Supported: false}
}
