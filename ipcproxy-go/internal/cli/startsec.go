package cli

import (
	"runtime"
	"strconv"
	"strings"
	"time"
)

// startSeconds is the comparable form of a process start: the decimal on Linux and Windows, the seconds of macOS's
// `ps -o lstart=` text (pf_mac_start_seconds: "Wed Dec 18 10:00:00 2026", UTC).
func startSeconds(s string) (int64, bool) {
	if runtime.GOOS == "darwin" {
		t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.Join(strings.Fields(s), " "), time.UTC)
		if err != nil {
			t, err = time.ParseInLocation("Mon Jan 2 15:04:05 2006", strings.Join(strings.Fields(s), " "), time.UTC)
			if err != nil {
				return 0, false
			}
		}
		return t.Unix(), true
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}
